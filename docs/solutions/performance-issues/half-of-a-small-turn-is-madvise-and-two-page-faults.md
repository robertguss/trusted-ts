---
title: Half of a small turn is one madvise and two page faults
date: 2026-12-01
category: performance-issues
module: crates/tts-engine/src/runtime
problem_type: performance_issue
component: memory_region
symptoms:
  - The engine spends more system time than user time on a handler that does almost nothing
  - strace counts one madvise, one write and one poll for every request the engine answers
  - A faster interpreter loop leaves the cost of a small turn almost unchanged
root_cause: unmeasured_assumption
resolution_type: code_fix
severity: medium
tags: [memory-region, madvise, page-faults, commit, density, measurement, strace]
---

# Half of a small turn is one madvise and two page faults

## Problem

Every commit copies the new state into a fresh region and releases the old one with `madvise(MADV_DONTNEED)`. The next turn then faults two pages back in: the heap page of the fresh region and the stack page of the region the handler runs in. For a handler that only returns a small reply, that kernel work cost more than the interpreter did.

## Symptoms

- Behind `tts-box serve` with one process answering every request, the engine used about 3.5 µs of user time and 6.6 µs of system time per request (`utime` and `stime` in `/proc/<pid>/stat`, divided by the request count).
- `strace -c -f -p <engine pid>` over 20,000 requests counted 20,000 `madvise`, 20,000 `write`, 19,848 `poll` and 14,657 `read`.
- The work before this had made the interpreter loop 1.2 to 1.6 times faster. Nobody had measured how small the interpreter's share of a short turn was.

## What Didn't Work

- **Zeroing every small old region with `memset` and giving its block back with the pages still resident.** As an experiment it took system time from 6.6 µs to 1.2 to 1.8 µs per request. It was rejected for memory. The next process to take that block inherits a resident stack page it does not need while idle, and a freed block keeps its pages until something takes it. Resident memory would stop following live state, which is the density figure the engine is built for.
- **Polling standard input less often.** The loop polls once between two turns. Skipping seven polls of eight changed nothing that could be measured.
- **Writing several replies in one `write`.** It saved about 1 µs per request at 64 connections. Section 4.3 of `contract/contract.md` says "Each reply is written whole and flushed at once", so this is the owner's decision and it was left out.
- **Throughput as the measure.** Other work held the machine at a load average of 4 to 15, and requests per second for one binary moved between 22,000 and 54,000. CPU time per request stayed within about 20 percent.

## Solution

Pending in the pull request for the branch `perf/engine-spare-region`.

- A process that still has a message waiting when its commit ends keeps the old region as a spare (`Process::spare` in `crates/tts-engine/src/runtime/sched.rs`). `Region::wipe` in `crates/tts-kernel/src/region.rs` zeroes the pages the region touched and leaves them resident. It refuses a region with more than `PIECE` (256 KiB) touched, and that region is released the old way.
- The next commit takes the spare as its fresh region (`Commit::begin` in `crates/tts-engine/src/runtime/commit.rs`), so the busy process makes no `madvise` call and takes no page fault between its messages.
- When a turn leaves the process with nothing to do, `Runtime::turn` drops the spare and calls `Region::cool`, which gives back the stack pages its region kept. An idle process holds the pages of its state and no others, as before.

Measured on the release build, `main` against the branch:

| Figure | Before | After |
| --- | --- | --- |
| Engine CPU per request, one process behind `tts-box serve`, 64 connections | 10.5 to 11.1 µs | 5.4 to 5.9 µs |
| The same at 16 connections | 11.4 to 12.2 µs | 8.8 to 9.4 µs |
| Engine CPU per turn, 10,000 processes, three messages queued for each | 10.8 µs | 8.4 to 8.9 µs |
| Engine CPU per turn, 10,000 processes, one message at a time | 10.5 µs | 10.5 µs |
| Resident memory per idle process, 10,000 processes, after one message each | 5.38 KiB | 5.43 KiB |
| Resident memory per idle process, 10,000 processes, after bursts of three | 5.54 KiB | 5.57 KiB |

The figures behind `tts-box serve` are three runs of 200,000 requests each. The machine's load average was 12 to 22 during them, so requests per second are not given.

## Why This Works

The page faults and the `madvise` call exist to keep an idle process small. A process with a message waiting is not idle, so nothing is gained by shrinking it between two of its turns. The cost moves from every turn to the one moment the process comes to rest.

A process that gets one message at a time comes to rest after every turn and gains nothing. Its cost per turn is still mostly kernel work, and it cannot fall while an idle process must hold only its state.

## Prevention

- Before tuning the interpreter for short handlers, split the engine's CPU time into user and system and count its system calls. `strace -c -p <pid>` and `/proc/<pid>/stat` are enough, and `perf` has no build for this machine's kernel.
- Any region a process keeps between turns must be given up when the process rests. `a_process_that_handled_a_burst_holds_no_more_memory_once_idle` in `tests/turns.rs` holds this for both the spare and the kept stack pages. With the drop of the spare removed it reads 16 MB over at 2,000 processes, and with the `cool` call removed 8 MB over.
- A region that is reused without `madvise` must be zeroed by hand, and `cool` must not clear above a heap that has grown into the old stack pages. `a_wiped_region_reads_zero_at_both_ends_and_keeps_a_heap_that_grows_over_them` in `tests/reuse.rs` holds both.

## Related Issues

- [Mapping calls stall the whole engine behind a page-table walk](mapping-calls-stall-behind-a-page-table-walk.md) explains why regions are blocks of one reserved range and are released with `madvise`.
- [Memory waiting to be cleared was owed by nobody](../runtime-errors/memory-waiting-to-be-cleared-was-owed-by-nobody.md) explains why a process clears its own old region and why 256 KiB is the size cleared at once.
- [A cache kept in the machine is memory every idle process holds](a-cache-in-the-machine-is-memory-every-idle-process-holds.md) covers the same rule for the interpreter's caches and how loop speed is measured here.
