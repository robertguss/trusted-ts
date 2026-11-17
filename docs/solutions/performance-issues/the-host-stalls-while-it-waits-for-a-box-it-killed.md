---
title: The host stalls every strict process while it waits for a box it killed
date: 2026-11-17
category: performance-issues
module: tts-box
problem_type: performance_issue
component: host_loop
symptoms:
  - A neighbouring strict process waits 106 to 131 ms for a reply when the host ends a box that holds several gigabytes
  - Beside a box that only spins the processor the same neighbour waits 2 to 5 ms
  - A box that hangs, exits or floods shows nothing, so the tests of a bad box pass
root_cause: blocking_wait
resolution_type: code_fix
severity: high
tags: [tts-box, host, wait, zombie, latency, memory, poll]
---

# The host stalls every strict process while it waits for a box it killed

## Problem

`tts-box host` runs on one thread. When it ended a box it sent the kill and then called a blocking wait on the child. The kernel frees a dead process's memory before that wait returns. A box that had allocated for one second held several gigabytes, so the wait took over 100 ms, and for that time the host passed no message for any process.

Section 6 of the box contract says "The host never waits on one box". This wait broke it.

## Symptoms

- The slice 2 harness in the checks repository runs a strict process that is sent a message every 10 ms, beside a box that allocates memory until its ask times out after one second. Its slowest reply was 106 to 131 ms in five runs.
- Beside a box that spins the processor and is ended the same way, the slowest reply was 2 to 5 ms. The spin was not the cause. The memory was.
- The engine's own tests and the harness's item 13 saw nothing. They end a box that hangs, exits or floods, and such a box holds about 54 MiB when idle, too little for the wait to show.

## What Didn't Work

- Deleting the wait. The stall went away, and two tests in `tests/host.rs` failed: `a_box_that_misbehaves_is_ended_and_harms_only_its_asker` and `a_box_that_does_not_answer_in_time_is_ended`. A child that nobody waits for stays as an entry under `/proc`, and both tests check that the box's process id is gone within a second.
- The first gate run after that change printed "all gates passed" although the two tests had failed. The script piped each gate through `grep` and `tail`, and a pipeline's status is its last command's. A gate script needs `set -euo pipefail` and must test the gate's own exit status before it filters the output.

## Solution

Pending in the pull request for slice 2 (`src/bin/tts-box/host.rs`):

- `kill` sends the kill and no longer waits.
- Each turn of the host's loop calls `try_wait` on every box that is no longer alive. That reaps a box that has finished dying and returns at once for one that has not.
- While any killed box is still dying, the loop's `poll` is given a timeout of at most `REAP`, 5 ms, so the box is reaped soon after the kernel has finished with it even when no message arrives.
- `finish` still waits for every child when the host ends. A blocking wait is right there, because nothing is left to serve.

Measured with the same harness, on the same machine:

| Slowest reply of the neighbour | Before | After |
| --- | --- | --- |
| Beside a box that allocated for one second | 106 to 131 ms, five runs | 2 to 3 ms, three runs |
| Beside a box that spins | 2 to 5 ms | 2 to 4 ms |

## Why This Works

The kill itself is cheap. The cost is the kernel tearing down the dead process's address space, and that runs in the dying process, on another processor when there is one. The host only paid for it because it chose to sleep until it was over. `try_wait` asks whether it is over and never sleeps.

## Prevention

- Keep every blocking wait on a child out of the host's loop. A wait that looks instant for a small process takes as long as the kernel needs to free whatever the process held.
- A test of a bad neighbour needs a neighbour that is big, not only one that is rude. A box that hangs, exits or floods costs the kernel almost nothing to end.
- No engine test holds this, on purpose. A test would have to fill gigabytes and assert a time, and it would fail on a busy machine. The record that shows a return of the stall is the harness's figure "slowest reply beside a box that takes all memory", in `slices/2/harness/hosted.mjs` of the checks repository. That figure is recorded and not judged. Item 13 of slice 2's pass line judges the same box for one second with a limit of 50 ms. On the hosted runner the engine before the fix gave 133 to 146 ms there and the fixed engine 2 to 4 ms, so the hosted verdict catches a return of the stall. On the development machine the engine before the fix gave 60 to 131 ms, so a local run is weaker evidence.

## Related Issues

- [Mapping calls stall the whole engine behind a page-table walk](mapping-calls-stall-behind-a-page-table-walk.md) is the same kind of fault in `tts run`: one thread blocked in the kernel while every process waits.
