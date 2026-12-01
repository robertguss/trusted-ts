---
title: A new entry function that returns state is a new taint sink
date: 2026-12-01
category: security-issues
module: crates/tts-engine
problem_type: security_issue
component: taint_analysis
symptoms:
  - "`tts prove` reports VERIFIED with 0 taint violations for an actor whose `migrate` copies a labelled field into an unlabelled state field"
  - "The same copy written inside `handle` is refused with a taint violation on `state.<field>`"
root_cause: missing_validation
resolution_type: code_fix
severity: high
tags: [taint, labels, migrate, prove, entry-function, state]
---

# A new entry function that returns state is a new taint sink

## Problem

Engine Contract v22 added `export function migrate(old: PrevState): State`. The crossing-taint analysis did not look at it. A field with the label `pci` in `PrevState` could be copied into a plain `string` field of `State`. After that, `handle` could send the value to any crossing, because the analysis reads the labels of a state field from its declared type. A review found it on 2026-12-01 before the branch was pushed. The fix is on the branch `feat/phase2-time-machine` and is not merged yet.

## Symptoms

- This actor proved `VERIFIED (… 0 taint violations)`:

  ```ts
  type Card = string & { readonly __label?: "pci" };
  type PrevState = { card: Card };
  type State = { note: string };
  export function migrate(old: PrevState): State {
    return { note: old.card };
  }
  ```

- The same flow in `handle` (`return [{ note: msg.card }, "ok"]`) was refused: `label "pci" reaches unapproved crossing sink state.note`.

## What Didn't Work

- Trusting TypeScript. A branded string is assignable to `string`, so `tsc` accepts the copy. The label is a phantom, and only the taint analysis sees it.
- Trusting the Z3 obligations. `migrate_no_panic` and `migrate_preserves_invariant` say nothing about labels.
- Reading the diff that added `migrate`. It added `migrate` to the list of entry functions that the helper-summary loop in `crates/tts-engine/src/compiler/meta.rs` skips, next to `invariant`. That line looks like bookkeeping. It is the line that took `migrate` out of the analysis, because nothing else evaluates a skipped function.

## Solution

`TaintAnalyzer::analyze` in `crates/tts-engine/src/compiler/check/meta_taint.rs` now evaluates `migrate` with its parameter seeded from the `PrevState` schema. It records the taint of the returned value as a return site with no crossing effect. `tts prove` then checks that site against the `State` schema with the same `check_state` that checks every `handle` return, in the standalone and the manifest path.

The test `migrate_cannot_launder_labels_or_hide_a_diverging_invariant` in `tests/phase2_wal_chain_and_migrate.rs` holds the proof. The laundering `migrate` is refused, and a `migrate` that keeps the label on the state field still proves.

## Why This Works

The taint guarantee rests on one rule: a value may enter the state only in a field whose type carries its labels. `handle` was the only function that produced a state, so the rule was enforced at `handle` returns only. `migrate` is a second function that produces a state. The rule has to hold at every such function.

## Prevention

- When a contract change adds an exported function that the runtime calls, list every analysis that names `handle` or `invariant` and decide for each one what the new function owes it. The places today are the entry-function skip list and `TaintAnalyzer::analyze` call in `crates/tts-engine/src/compiler/meta.rs`, the obligations in `crates/tts-prove/src/symexec.rs`, and the spawn and send paths in `crates/tts-engine/src/runtime/server.rs`.
- A function that returns a state owes the taint check on its return. A function that the prover assumes or checks owes the same order as `inductive_invariant`: a reachable fault first, then a reachable unwind bound, then a result other than `true`. The first version of `migrate_preserves_invariant` skipped the unwind step and reported an invariant that never returns as proved.
- Test a new entry function with the planted flow that `handle` already refuses. If `handle` refuses it and the new function accepts it, the new function is a hole.
