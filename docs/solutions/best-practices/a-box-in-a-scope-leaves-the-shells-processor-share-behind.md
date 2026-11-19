---
title: A box in a scope leaves the shell's processor share behind, so its timings do not compare
date: 2026-11-19
category: best-practices
module: tts-box
problem_type: best_practice
component: testing_framework
severity: medium
applies_when:
  - A timing of boxes in memory groups is compared with a timing of boxes under an address-space limit
  - A start time or a reply time of a box is measured on a machine that runs other work
  - A change to how the host starts a box is judged by a timing taken on the development machine
tags: [tts-box, host, memory-group, cgroup, cpu-controller, timing, benchmark]
---

# A box in a scope leaves the shell's processor share behind, so its timings do not compare

## Context

The host starts a box in a memory group through `systemd-run --user --scope`. With `limits.addressSpace` named it starts the box in its own control group, which is the group of the shell that started the host. The first comparison of the two on the development machine said that the wrap made a host three times faster. That reading was wrong.

Measured on 2026-11-18, fifteen starts of each kind, taken in turn, twice:

| Until three boxes answered | Median, first run | Median, second run |
| --- | --- | --- |
| Boxes in memory groups | 316 ms | 345 ms |
| Boxes under an address-space limit | 1,025 ms | 967 ms |

On the hosted runner the same comparison gave 118 ms with a group against 71 ms without. The wrap costs time there.

## Guidance

Before two timings of a box are compared, read which control group each process ran in and what else ran in that group.

- `/proc/<pid>/cgroup` names the group of a box. A box in a scope and a box beside the shell are in two groups.
- `/sys/fs/cgroup/cgroup.subtree_control` lists `cpu` when the processor controller is on at the root. The kernel then shares processor time between groups first and between processes second.
- `cpu.stat` in each group's folder gives the processor time the group used. Read it before and after the measurement.

When the two groups differ in their load, the comparison measures the load. Take the figure on a machine where nothing else runs, such as the hosted runner, or put both kinds of start in groups with the same load.

## Why this matters

On the development machine the processor controller is on at the root. Other sessions' jobs ran in the shell's group and used about 40 seconds of processor time in 5 seconds. The slice that holds the scopes used 4.5 ms in the same time. So a box under an address-space limit competed with those jobs inside one group, and a box in a scope got a group's whole share. The difference of about 700 ms was the neighbours' load. It was not a property of either bound.

The trap reads as good news. A change that moves a process into a scope looks faster on any machine whose shell group is busy, and nothing in the engine or its tests shows why.

## When to apply

- Any time a figure for boxes in groups stands beside a figure for boxes under an address-space limit.
- Any time a timing from the development machine is the only evidence for a claim about speed.

The memory verdict and slice 2's verdict take their timings on the hosted runner.

## Examples

A reading that would have shown the confound before the timing was trusted:

```sh
cat /sys/fs/cgroup/cgroup.subtree_control
cat /proc/<pid of a box>/cgroup
grep usage_usec /sys/fs/cgroup/<group of the box>/cpu.stat
```

## Related

- `docs/solutions/performance-issues/the-host-stalls-while-it-waits-for-a-box-it-killed.md` holds another timing of the host that only one kind of box shows.
