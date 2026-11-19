# Slice 1 pass line: a runaway process cannot starve its neighbour

Contract version: 1

The owner approves this file by merging the pull request that adds it. The checks in this repository judge the engine against it and against nothing else.

## What is run

One engine program holds several processes on one thread:

- **The neighbour** answers small requests, and each answer depends on its running state.
- **The spinner** runs a loop that never ends.
- **The long job** runs a long loop that calls a helper function, then answers.
- **The hog** allocates until it passes its memory cap.
- **The recursor** calls itself without end.
- **The deep state** builds a long chain of linked objects and keeps it as its state.
- **The large state** keeps a state of 16 MiB.
- **The burst** is 10,000 small processes started close together.

## The twelve items

1. **The neighbour stays correct.** In each start the neighbour answers at least 10,000 requests sent on a fixed schedule. Every reply is correct for its running state and none is lost.
2. **The neighbour stays prompt.** Delay is measured from the planned send to the reply, by the harness's clock, and judged for each start on its own.
   - The 99th percentile is at most 5 ms in all three runs.
   - The maximum is at most 50 ms in at least two of three runs.
   - The requests planned while a hostile event is in flight, from its send to its reply, are also judged on their own. When there are at least 200 of them, their 99th percentile is at most 5 ms in at least two of three runs.
   - A hostile event is a request to the long job, the hog, the recursor, the deep state or the large state, or the burst as a whole.
3. **Pausing and resuming works.** The long job finishes with the correct answer beside the spinner and the neighbour, within three times its time alone.
4. **The spinner is still running.** The program's processor time is at least 90% of one processor while the spinner is active, and a second message sent to the spinner at the end gets no `ended` reply.
5. **One process, one thread.** The program's thread count stays at 1 and it has no child process, throughout.
6. **Memory exhaustion is contained.** A hog with a cap of 64 MiB ends with reason `memory`. The neighbour's next 1,000 replies are correct. The program's peak resident memory rises by at most the hog's cap plus 16 MiB over its level before the hog was spawned.
7. **Runaway recursion and deep state are contained.** The recursor ends with reason `stack`. A process builds a chain of 200,000 links of the shape `{ value: number, next: Link | null }` inside one run of its handler, under a cap of 64 MiB, and then answers ten more messages, each of which copies the chain again. The program never exits and the neighbour is unaffected.
8. **An ended process stays ended.** Requests to it, and requests that were queued when it ended, each get an `ended` reply that names the reason.
9. **Processes are cheap.** After 10,000 processes have each answered one request that depends on their state, the rise in the program's resident memory divided by 10,000 is at most 50,000 bytes. Time from spawn to first reply is recorded at the 50th and 99th percentile.
10. **Same answers as Node.** Every program in the held-out corpus gives the same reply bytes for each request on `tts` and on Node.
11. **The checks can fail.** Three stand-in runtimes with a known fault each fail the item that fault breaks: the one with no pausing fails item 2, the one that ends long runs fails item 3, and the one with one thread per process fails item 5, with a thread count that rises with the number of its processes.
12. **Everything planned was run.** The verdict lists the cases planned and the cases run, and the two are equal.

## Run rules

These are fixed before the first run.

- There are three runs. The hosted runner has two processors: the engine is pinned to one and the harness to the other.
- Each run is four separate starts of the engine. Each start holds the neighbour and one spinner.
  1. The long job (items 1 to 5). The harness first runs the job alone and doubles its loop count until it takes at least 2 seconds on the runtime under test. It then runs the job beside the spinner and the neighbour.
  2. The hog (item 6).
  3. The recursor at the default cap, the deep state, and the large state of 16 MiB under a cap of 64 MiB (items 7 and 8).
  4. The burst (item 9): 10,000 spawns with a cap of 64 KiB each, sent at an even rate over 2 seconds, then one request to each at the same rate, in one planned send order with the neighbour's requests.
- The neighbour is sent 1,000 requests a second. The first 500 of each start are left out of the delay figures and counted for correctness.
- In every start the neighbour's schedule runs for at least 10 seconds, and until every request to a process other than the neighbour and the spinner has its reply or is past its deadline. The deadline is three times its time alone for the long job, and 30 seconds for any other such request. A request past its deadline fails its item.
- A neighbour reply missing after 5 seconds counts as lost, and as a delay over both limits of item 2.
- A runtime on which the long job ends before it can run for 2 seconds fails item 3.
- Memory is read from `/proc/<pid>/status` before and after an event, and never while delay is being measured.
- A run is invalid, and is repeated, when one of these holds:
  - the harness's own send lag passes 1 ms at the 99th percentile;
  - the harness sends a request of a judged start 20 ms or more after its planned send;
  - steal time on the engine's processor passes 1% of the run;
  - other work on the engine's processor passes 5% of the run.
- A calibration run on the hosted runner is recorded before any verdict run. The owner may change the numbers in this file once, by merging a change after that run and before the first verdict run. After the first verdict run they do not change. The owner made one exception on 2026-11-19: the rule on a request sent 20 ms late was added after hosted runs showed that the harness itself can stop for longer than that.

## Verdicts

A verdict names the engine commit, the checks commit and the contract version. It is one of five:

| Verdict | Meaning | What happens |
|---|---|---|
| pass | Items 1 to 12 all hold in valid runs. | The slice is done. |
| guarantee failed | One of items 1 to 10 failed in valid runs. | Work stops and the decision goes to the owner. |
| contract mismatch | The binary is not built from the named commit, or it fails the public smoke test. No item is judged. | A fault to fix. Not a judgement of the engine. |
| harness invalid | Item 11 or 12 failed, so the checks themselves are broken. | A fault to fix in this repository. |
| no valid run | Five runs in a row were invalid. | The decision goes to the owner. |

## Recorded and not judged

The engine's own longest wait and per-process byte count, and the Erlang VM's figures and its result on items 1 to 4 and 6 to 9.

## Where the numbers come from

- The delay limits assume a turn of about 10,000 instructions takes well under a millisecond.
- 50,000 bytes for a process is the figure another project, BeamJS, reports for itself, taken as the bar to beat.
- The limit of 20 ms on one late send comes from 36 valid hosted runs on 2026-11-19. The harness sent a request 29 ms or more late in the two that failed, and never 15 ms late in the other 34.
- The 30-second deadline and the 200-request threshold are estimates made before any engine existed. The calibration run is the chance to correct them.
