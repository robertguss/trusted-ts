---
title: A call allowed with any arguments is a grant in itself
date: 2026-11-17
category: security-issues
module: tts-box
problem_type: security_issue
component: system_call_filter
symptoms:
  - A box with the network off sends a datagram to a socket file outside the box
  - Every test of "no socket leaves the box" passes, because each one calls socket()
root_cause: missing_validation
resolution_type: code_fix
severity: high
tags: [seccomp, landlock, socketpair, unix-socket, allow-list, containment]
---

# A call allowed with any arguments is a grant in itself

## Problem

A box with the network off could reach the machine's own services. It made a socket pair of the datagram type and sent from it to a socket file outside the box. A code review found it on 2026-11-17, and the fix is in pull request 6, which is not merged yet.

## Symptoms

- The native probe `pair` in `tests/common/reach.c`, run under the lock with `SOCK_DGRAM`, answered `ok`, and a listener outside the box received its byte.
- The tests that call `socket()` for each family all passed. `socket` was refused, as the contract said.

## What Didn't Work

- Trusting that "no socket can be made" closes the network. `socketpair` also makes sockets, and it was on the list of calls allowed with any arguments, so that Node could make a connected pair.
- Trusting Landlock to cover the rest. The launcher asks for the scopes of Landlock version 6 (`Scope::from_all` in `src/bin/tts-box/lock.rs`), which cover signals and abstract Unix sockets. They do not cover a send or a connect to a socket file. The probe showed it.
- Reading the allow-list call by call. `socketpair`, `sendto` and `connect` each look harmless alone. The reach comes from the three together.

## Solution

`socketpair` moved to the checked list in `src/bin/tts-box/filter.rs`. It is allowed for the Unix family and for the stream or the sequenced-packet type, with the type read under the mask `0xf`. The datagram type gets `EPERM`.

The test `native_code_in_a_box_reaches_no_socket_file_through_a_pair` in `tests/lock.rs` holds the proof in four parts.

- Without the lock, the datagram probe answers `ok` and the outside listener receives one byte. The probe works.
- Under the lock, the datagram probe answers `refused 1`.
- Under the lock, a stream pair and a sequenced-packet pair each fail to connect to a datagram socket file and to a stream socket file.
- After all of that, neither outside listener has received anything more.

The draft box contract lists `socketpair` as a checked call.

## Why This Works

A stream or sequenced-packet pair is connected when it is made. In every case the test tried, the kernel refused a second connect, and no send with an address reached a socket outside. A datagram socket keeps no such tie. It can name a new address on each send. Refusing the type removes the only way a box had to hold a socket that can name an outside address while the network is off.

## Prevention

- Before a call goes on the list of calls allowed with any arguments, write down each kind of object it can make or name. The survey of real packages will ask for more calls, and each one is a grant.
- For each such object, add a probe to `tests/common/reach.c` that tries to leave the box with it. Give it a control that succeeds without the lock, so a refusal means the lock worked and not that the probe is broken.
- Judge the allow-list as a whole. Ask what a new call gives to the calls already allowed.
- Do not argue from what Landlock is believed to cover. Run the probe under the lock and read the answer.

## Related

- [The coverage gate cannot see code that runs before exec](../best-practices/the-coverage-gate-cannot-see-code-that-runs-before-exec.md) explains why the filter's own lines show as untested and what proves them.
