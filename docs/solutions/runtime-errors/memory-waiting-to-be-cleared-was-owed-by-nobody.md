---
title: Memory waiting to be cleared was owed by nobody
date: 2026-11-16
category: runtime-errors
module: src/runtime
problem_type: runtime_error
component: memory_region
symptoms:
  - One process with a cap of 4 MiB takes the engine's resident memory past 1.5 GiB in half a second
  - A process that fails and is spawned again makes resident memory grow with every restart
  - Resident memory falls back to a few MiB once every process is idle
root_cause: unmetered_work
resolution_type: code_fix
severity: high
tags: [memory-region, release-queue, scheduling, isolation, caps]
---

# Memory waiting to be cleared was owed by nobody

## Problem

A commit replaces a process's region with a fresh one, and the old region must be cleared with `madvise` before its block can be used again. The engine put every old region on one shared queue and cleared 256 KiB of it on each pass of the main loop. One turn could add a whole cap to the queue. No cap and no `--total` counted the queue, so a process that filled its region on every message grew the engine's memory without limit.

## Symptoms

- A process whose handler recursed 800 calls deep with frames of 4.8 KB took the engine from 3 MiB to 1,501 MiB in 549 messages. Its cap was 4 MiB and `--total` was 1 GiB.
- With a busy neighbour, a process that ended with `memory` and was spawned again 400 times left 804 MiB resident.
- Five seconds after the last message, resident memory was 3 MiB again. The loop clears fast when no process is ready, which hides the fault from any check that looks after the load has stopped.

## What Didn't Work

- **Item 6 of the pass line did not see it.** That item measures a hog that fills one region and ends. The fault needs a process that stays alive and fills its region on every message, or one that is spawned again after it ends. A verdict of pass on a memory item covers the kind of hog it measures and no other.
- **Clearing down to a limit before each turn.** The council review suggested it. It stops the growth, but the clearing lands on whoever takes the next turn. A process with a cap of 1 GiB can queue 1 GiB in one commit, and clearing that at once stalls every neighbour for about as long as the commit that the 256 KiB pacing exists to avoid.
- **Refusing a spawn while garbage is queued.** Section 4.2 of `contract/contract.md` lists the only three reasons a spawn may answer `no_memory`, and queued garbage is not one of them.
- **Stopping every process from taking a new message while the queue is over a limit.** One runaway would then hold up the neighbours' messages, which is the starvation slice 1 exists to prevent.

## Solution

The process that made the garbage clears it, in its own turns.

- After a commit the process moves to `Phase::Releasing` (`src/runtime/sched.rs`). Each of its turns clears one piece of 256 KiB of its old region (`Release::step` in `src/engine/region.rs`), and it takes its next message only when the old region is clear. The reply to the message it just handled is written before the clearing starts.
- A region with at most 256 KiB touched is still cleared at once, so a small process never enters that phase.
- An ended process has no turns, so its regions still go to the shared queue (`Releases`), cleared one piece a pass. That queue now counts against `--total`. A new process starts in `Phase::Waiting` and takes its first message only when the caps of the live processes plus the queued bytes fit in `--total`.
- `stats` reports a process in either new phase as `idle` when no message waits for it, and as `ready` when one does.

Measured with the same probe on the release binary, before and after:

| Figure | Before | After |
| --- | --- | --- |
| Resident memory, one process filling 4 MiB a message | 1,501 MiB after 549 messages | 5 MiB after 97,002 messages |
| Peak resident memory, 60 messages, debug build | 176 MiB | under 32 MiB |
| Peak resident memory, 150 restarts with `--total=33554432`, debug build | 337 MiB | under 96 MiB |

## Why This Works

Clearing is work, and the old design gave that work to the main loop at a fixed pace while processes made it at any pace. Any deferred cost that no process pays for is a way around the caps. Once a process must clear its old region before it can dirty a new one, it can never hold more than its live region, the fresh copy during a commit, and one old region. Its neighbours pay nothing, because the clearing happens in the turns the process would have had anyway.

An ended process cannot pay, so its garbage is bounded the other way: by holding back the process that would replace it.

## Prevention

- When a process can cause work that happens after its turn, charge that work to the process, or count it against a limit a process must wait for. A queue that drains at a fixed pace is not a limit.
- Two tests in `tests/turns.rs` hold this: `a_busy_process_does_not_pile_up_memory_waiting_to_be_cleared` and `a_crash_loop_does_not_pile_up_memory_waiting_to_be_cleared`. Both read `VmHWM`, the peak, because resident memory read after the load has stopped looks healthy.
- A crash loop can still hold garbage up to `--total`. With the default of 1 GiB that is a lot for small processes. A tighter bound needs the contract to allow a spawn to wait or be refused for this reason, which is the owner's decision.
- A memory check that passes names the kind of hog it measured. Before trusting it for another kind, write the probe for that kind.

## Related Issues

- [Mapping calls stall the whole engine behind a page-table walk](../performance-issues/mapping-calls-stall-behind-a-page-table-walk.md) explains why a region is cleared in pieces of 256 KiB and why its block is reused, not unmapped.
