---
title: A cache kept in the machine is memory every idle process holds
date: 2026-12-01
category: performance-issues
module: crates/tts-engine/src/engine
problem_type: performance_issue
component: interpreter
symptoms:
  - The density benchmark shows about 0.1 KiB more per process at 10,000 processes after an interpreter speed-up
  - An inline cache for property reads measures 1.01x on a loop that reads fields
  - Wall-clock medians of 1 ms turns differ by 10 to 60 percent between builds that do the same work
root_cause: unmeasured_assumption
resolution_type: code_fix
severity: medium
tags: [interpreter, inline-cache, per-process-memory, density, benchmarking, measurement]
---

# A cache kept in the machine is memory every idle process holds

## Problem

Each process owns one `Machine` (`Process.machine` in `crates/tts-engine/src/runtime/sched.rs`). A field added to `Machine`, or a heap buffer it keeps between turns, is paid once per live process, idle or not. The first draft of the flat interpreter loop (PR #108, pending) added two such caches to make turns faster. One bought no speed, and both raised the cost of an idle process.

## Symptoms

- With both caches in, the density benchmark at 10,000 processes read 5.47 KiB per process against 5.37 KiB before. That is one run each, so it shows the direction, not an exact size.
- A build with the inline cache and a build without it ran a field-reading loop in the same time (1.368 ms against 1.354 ms per turn).

## What Didn't Work

- **An inline cache for `Op::Get`.** It kept a `[u16; 64]` table in `Machine` (128 bytes per process) that remembered where a key sat in an object's first chunk. The plan expected a large gain. The object in the test had six fields, and the kernel's scan of one small chunk is already a few compares, so the cache had nothing to save. It also copied the kernel's chunk layout into the engine and had to charge the same fuel as `Region::find`, which charges per chunk walked. It was deleted.
- **A literal cache that kept its buffer.** The `HashMap` of string literals became a `Vec` indexed by literal id, cleared with `fill` at the end of a turn. That kept 8 bytes per literal id in every process that had ever run a turn. The old code replaced the map with an empty one, which holds no heap.
- **Wall-clock medians of short turns.** Other work held the 8-core machine at a load average of 15 to 21. Medians of 1 ms turns then moved by 10 to 60 percent between runs of the same binary.

## Solution

- The inline cache is gone. `Op::Get` calls `Region::field` directly.
- `Machine::reset_turn_caches` sets `self.literals = Vec::new()`, so a process between turns holds no literal cache. The `Vec` still removes the hashing, which is where the gain on literal-heavy loops comes from (1.61x).
- Loop speed was measured as CPU time of one long turn: 10 to 20 million iterations in a single `send`, then `utime + stime` of the engine process from `/proc/<pid>/stat`, best of five, with the binaries run in turn. A numeric loop read 1340 ms on `main` and 1020 ms on the branch. The branch repeated within 1 percent between two sessions. `main` read 1560 ms in the earlier one, so load still reaches CPU time, but far less than it reaches wall time.

## Why This Works

The engine exists to run many cheap processes, so memory per idle process is a headline number and a per-turn cache must be freed when the turn ends. CPU time leaves out the time a busy machine spends running other work, and a long turn makes the 10 ms tick of `/proc` small beside the total.

## Prevention

- Before adding a field or a kept buffer to `Machine`, multiply its size by the number of live processes, and run the density suite of `scripts/bench/run-benchmarks.mjs` before and after.
- Measure a cache against the same build without it before keeping it. A hit path that replaces a scan of a few words will not pay.
- Treat a difference under about 8 percent between two versions of the interpreter loop as no evidence. Rewrites that do the same work (a macro in place of repeated lines, one more store on call and return) moved CPU time by 3 to 8 percent through code layout alone.
- `perf` has no build for this machine's kernel (6.12.115), so there is no profile to lean on. Compare whole builds instead.
