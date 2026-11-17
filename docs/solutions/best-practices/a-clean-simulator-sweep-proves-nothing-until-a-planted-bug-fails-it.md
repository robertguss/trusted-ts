---
title: A clean simulator sweep proves nothing until a planted bug fails it
date: 2026-11-16
last_updated: 2026-11-17
category: best-practices
module: sim
problem_type: best_practice
component: testing_framework
severity: medium
applies_when:
  - A change to sim/generate.mjs adds or removes what generated programs do
  - A sweep of the simulator passes and is about to be used as proof that an engine change is safe
  - A new kind of fault is found that the simulator should have caught
tags: [simulation-testing, differential-testing, mutation-testing, generated-programs]
---

# A clean simulator sweep proves nothing until a planted bug fails it

## Context

The simulator in `sim/` generates programs and message schedules from a seed and fails a seed on three checks: an honest reply differs from the reference's, the engine exits with an error or writes to standard error, or its peak resident memory passes the bound. Its first two versions passed every seed and saw nothing. Both times the sweep looked like proof.

- The engine from before pull request #4 held up to 1.5 GiB for one process with a cap of 4 MiB. The first simulator passed that engine on 150 seeds.
- A remainder operator made to return the wrong sign, planted in the interpreter, passed 40 of 40 seeds. The generated programs used the remainder operator in most seeds.

## Guidance

Before a sweep counts as evidence, plant a fault of the kind you care about and count the seeds that fail.

- For a wrong answer, change one operation in `src/engine/` in a throwaway build and run 40 seeds. If none fail, the generator is the problem.
- For a memory fault, run the sweep on a build from before the fix.
- Put the detection rate next to the sweep result when you report it. "2,000 seeds pass" means little without "a planted fault fails about one seed in twenty".

Two changes made the planted faults visible, and both are easy to undo by accident.

- **Computed values must reach a reply.** A generated handler computed many values and returned few of them. Most results fell into branches not taken, into state that no later reply showed, or into a truthiness test. Each handler branch now keeps a `seen` array, statements push computed values into it, and every reply carries it. After that the wrong-sign remainder failed 2 of 40 seeds and an array copied twice at commit failed 4 of 40.
- **A hostile role must have the shape of the fault.** The memory fault needed a process that fills its region on every message, or one that is spawned again after it ends. A hog that fills one region and ends does not show it. The `churn` role and the crash loop of the `hog` role exist for this. With them the old engine failed 7 of 200 seeds, with a peak up to 4 times the bound. Today's engine passed the same 200.

A planted fault must never outlive its run. On 2026-11-17 one stayed in `src/bin/tts-box/host.rs` after its sweep was stopped.

- **Commit before you plant.** With a clean tree, `git checkout -- <file>` removes the fault and nothing else. With uncommitted work in the same file, the same command destroys that work.
- **Restore in the same command that plants and runs.** Do not leave the restore to a second script. A stopped script restores nothing.
- **Do not stop a run by a name pattern.** `pkill -f` on the sweep's name also stopped the script that was to restore the file. Stop the one process by its id, then run `git status` and expect it empty.
- **A fault that loses a reply is slow.** Each seed waits out the driver's 60 seconds. Prefer a fault that gives a wrong reply, such as an answer delivered under another ask. That one failed 15 of the host sweep's seeds 1 to 30.

## Why This Matters

A generator explores the programs it can write. It says nothing about the programs it cannot write, and a passing sweep does not show which is which. The pass line's item 6 had the same gap. It measured one kind of hog and passed while another kind took the engine past its caps.

The detection rates are low, about one seed in ten to twenty for each planted fault. A sweep of 100 seeds will usually catch a fault of these kinds and can miss one. Raise the rate before trusting a smaller sweep.

## When to Apply

- After any change to what `sim/generate.mjs` emits, plant one wrong-answer fault and confirm a seed fails.
- When an engine fault is found by other means, first ask why no seed failed, and give the simulator the missing shape before fixing the engine.

## Examples

A generated handler branch before the change. A wrong `%` changes `r`, and the reply does not show it:

```ts
if (msg.k === 2) {
  const r = (state.n % 7);
  if (r > 100) { state.s = "big"; }
  return [state, state.last];
}
```

After the change the value is in the reply whatever the branches do:

```ts
if (msg.k === 2) {
  const seen: (number | string | boolean)[] = [];
  const r = (state.n % 7);
  seen.push(r);
  if (r > 100) { state.s = "big"; }
  return [state, [seen, state.last]];
}
```

## Related

- [Memory waiting to be cleared was owed by nobody](../runtime-errors/memory-waiting-to-be-cleared-was-owed-by-nobody.md) is the fault the first simulator missed.
