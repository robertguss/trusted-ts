---
title: The coverage gate cannot see code that runs before exec
date: 2026-11-17
category: best-practices
module: tts-box
problem_type: best_practice
component: testing_framework
severity: low
applies_when:
  - The 85% line gate drops after code is added to src/bin/tts-box/lock.rs or src/bin/tts-box/filter.rs
  - A coverage report shows a launcher file at or near 0% although tests/lock.rs passes
  - A test needs a native helper program
tags: [coverage, llvm-cov, exec, launcher, test-helpers]
---

# The coverage gate cannot see code that runs before exec

## Context

`tts-box run` locks itself and then replaces itself with the program it was given. A process writes its coverage profile when it exits. A process that has replaced itself never exits as `tts-box`, so the lines it ran are never recorded.

On 2026-11-17 `cargo llvm-cov` reported `src/bin/tts-box/filter.rs` at 0% of lines and `src/bin/tts-box/lock.rs` at 58%. The tests in `tests/lock.rs` run every line of both files in each test that starts a box. The 58% is the part that runs when the launcher refuses and exits by itself. The total for the crate was 92.75%, so the gate passed.

The same run showed a second fact. `cargo llvm-cov` runs the tests and builds no cargo example. A native helper declared as an example was missing under the gate, and five tests failed with "No such file". The helper is now `tests/common/reach.c`, and the tests compile it with `cc` the first time one of them needs it.

## Guidance

- Read a low figure for `lock.rs` or `filter.rs` as a limit of the tool. It says nothing about the tests.
- The proof that those lines are tested is a planted fault. Remove one step of the lock in a throwaway copy and count the tests that fail. Five such faults each failed at least one test when the launcher was written.
- Do not add a hook that makes the launcher exit before it replaces itself so that a profile is written. It would be a second path through the lock that no box ever takes.
- If the total falls under 85% because the launcher grew, say so and bring it to the owner. More tests of the launcher cannot raise the figure.
- A helper program for a test is built by the test. Anything declared as a cargo example is absent under `cargo llvm-cov`.

## Why This Matters

A session that sees 0% beside a security-critical file will want to fix it. Every fix available makes the code worse: tests that add nothing, or a test-only branch in the one file where a branch is a risk. Knowing the cause removes the pull.

The host and the install are different. They are ordinary processes that exit, and their lines are recorded.

## When to Apply

- Before reacting to a coverage figure for any file under `src/bin/tts-box/`.
- Before adding a second binary that a test needs.

## Related

- [A clean simulator sweep proves nothing until a planted bug fails it](a-clean-simulator-sweep-proves-nothing-until-a-planted-bug-fails-it.md) gives the reason a planted fault is the proof.
