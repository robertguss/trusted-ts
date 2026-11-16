---
title: Mapping calls stall the whole engine behind a page-table walk
date: 2026-11-16
category: performance-issues
module: src/engine
problem_type: performance_issue
component: memory_region
symptoms:
  - A neighbour process waits 30 to 70 ms for a reply while 10,000 processes are spawned
  - Some neighbour replies are mailbox_full, and every later reply differs from the expected one
  - The stall comes back about once a second and only on some machines
root_cause: concurrency
resolution_type: code_fix
severity: high
tags: [memory-region, mmap, madvise, page-tables, latency, measurement]
---

# Mapping calls stall the whole engine behind a page-table walk

## Problem

Every spawn and every turn's commit made a fresh mapping with `mmap`, and every release ended with `munmap`. Both calls take the kernel's address-space lock for writing. Anything that reads `/proc/<pid>/smaps_rollup` holds the same lock for reading while it walks every page table of the process. While that walk runs, the engine's one thread waits in the mapping call and no process gets a turn.

## Symptoms

- On a 2-CPU hosted runner, a neighbour sent 1,000 requests a second waited up to 60 to 70 ms while 10,000 small processes were spawned. Its 99th percentile was 20 to 47 ms against a limit of 5 ms.
- In some runs thousands of neighbour replies were wrong. The first wrong reply was `{"error":"mailbox_full"}`. A stall longer than 64 ms at 1,000 requests a second leaves more than 64 messages waiting for one process, the mailbox limit in section 6 of `contract/contract.md`. The engine refuses the next message, as the contract says it must. The neighbour is a counter, so the lost message shifts every later reply.
- The stall came about every 1.05 s. The same runs on the development machine showed nothing clear.

## What Didn't Work

- The first measurement of this burst was taken only on the development machine. Its worst case was 5.1 ms against a 5 ms limit, and that was read as noise. The machine is faster than the hosted runner and has nothing that reads `smaps_rollup` once a second, so it could not show the fault. A figure that sits on a limit on a quieter, faster machine is a warning, not a pass.
- A Node harness could not measure this. Its own sends lagged by several milliseconds. A single-threaded Rust harness that waits with `ppoll` and nanosecond timeouts replaced it.
- Resident memory looked healthy, about 4,650 bytes per process. The cost was in a figure nobody looked at: `VmPTE` in `/proc/<pid>/status` was about 48 MB for about 46 MB of resident memory.
- CPU profiles showed nothing, because the engine was not running during the stall. It was blocked.

## Solution

Regions no longer get a mapping each.

- One range of 1 TiB is reserved on first use with `MAP_NORESERVE` (`RESERVE` and `map` in `src/engine/region.rs`). A buddy allocator hands out blocks of it, lowest address first (`Buddy::take` and `Buddy::give` in `src/engine/arena.rs`), so regions sit side by side and share page-table pages.
- A region is the cap plus only the stack room that its program's frames can use beyond what the meter charges (`Program::spare` in `src/engine/interp.rs`). That is zero for any program whose frames fit within what the meter charges. Before, every region had 8 MiB of spare address space after it, which gave each small process a page-table page of its own.
- A region is released with `madvise(MADV_DONTNEED)` (`clear` in `src/engine/region.rs`), in the same paced pieces of 256 KiB as before, and then its block goes back to the allocator. `madvise` with this advice needs the lock only for reading, so it does not wait behind another reader.
- `tts run` exits with a message when it cannot reserve the range, for example under `ulimit -v`. An earlier version then mapped each region with `mmap` and reported nothing, which brought the stall back unseen.
- `mmap` and `munmap` remain only for a region that the used-up range cannot hold, and the engine says so once on standard error. Refusing there would break section 4.2 of the contract: 65,536 processes with a cap of 1,024 bytes and wide frames take 16 MiB of the range each and use it up, far below `--total`.

Measured on the hosted runner, before and after:

| Figure | Before | After |
| --- | --- | --- |
| Neighbour's worst wait in the burst | 60 to 72 ms | about 4 ms |
| Wrong neighbour replies | 0 to 5,571 a run | 0 |
| `mmap` plus `munmap` calls for 10,000 spawns and one message each | about 30,000 | about 20 |
| `VmPTE` after 10,000 spawns | about 48 MB | about 1.3 MB |
| Voluntary context switches in a run | 1,400 to 3,090 | 1 |
| One read of the engine's `smaps_rollup` by the runner's monitor | 64 to 69 ms | about 4 ms |

## Why This Works

The stall needed two things at once: a writer of the address-space lock on the engine's hot path, and a slow reader of it outside the engine. The engine cannot remove the reader. The hosted runner's job monitor reads `stat`, `io`, `statm` and `smaps_rollup` of every process about once a second, and any monitoring tool may do the same. So the fix removes the writer from the hot path, and it also makes the reader's walk short by packing regions so that there are few page tables to walk.

The evidence that it was the lock and not CPU: traced loop iterations took 10 to 14 ms of wall time on 0.15 to 0.6 ms of thread CPU time, all of it inside two mapping calls. Samples of `/proc/<pid>/stack` caught the engine in `vm_mmap_pgoff` and `__vm_munmap`. `strace` on the monitor showed each `read` of the engine's `smaps_rollup` taking 28 to 69 ms, once a second, at the moments the engine was blocked. With the fix the same read takes about 4 ms and the engine is never caught blocked. What is left is a wait of 3 to 4 ms about once a second, which is the monitor's own CPU time on a machine with two processors.

## Prevention

- Keep `mmap`, `munmap`, `mprotect` and `brk` off any path that runs per spawn, per message or per turn. They take the address-space lock for writing, and one outside reader is enough to stall the thread.
- Watch page-table size as well as resident memory. A sparse layout costs page tables that resident memory does not show. The test `page_tables_stay_small_beside_many_small_processes` in `tests/turns.rs` holds `VmPTE` under 2 MB beside 2,000 small processes, and fails at about 8 MB if regions go back to one mapping each.
- Measure latency where the verdict is measured. A local figure proves nothing about a slower, busier machine, and a figure near its limit is a failure until the hosted figure says otherwise.
- When wall time is far above CPU time, the thread is blocked. Compare thread CPU time with wall time for each loop iteration, count voluntary context switches in `/proc/<pid>/status`, and sample `/proc/<pid>/stack` to see what it waits on. Then look for who holds that lock from outside the process.
- A timing test of the stall itself was left out on purpose. It depends on another program reading `smaps_rollup` at the right moment, so it cannot be deterministic.

## Related Issues

- [The heap can grow over words the stack used, and they are not zero](../runtime-errors/heap-grows-over-old-stack-words.md) covers why a block taken again must read zero, which `tests/reuse.rs` holds.
