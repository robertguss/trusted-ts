---
title: A thread hand-off costs the host about what the socket write it moves costs
date: 2026-12-01
category: performance-issues
module: src/bin/tts-box/listen
problem_type: performance_issue
component: host_loop
symptoms:
  - Behind tts-box serve the host's one thread is 90 to 98 percent busy at about 70,000 requests per second while the engine is a third to a half busy
  - More than half of the host's samples are inside the read and write system calls of the client sockets
  - A build that hands each response write to another thread serves no more requests and uses more processor time
root_cause: unmeasured_assumption
resolution_type: documentation_update
severity: medium
tags: [tts-box, listen-hub, threads, sockets, hand-off, measurement, prototype]
---

# A thread hand-off costs the host about what the socket write it moves costs

## Problem

`tts-box serve` reads, parses, routes and answers every connection on one thread (`ListenHub` in `src/bin/tts-box/listen/mod.rs`, driven by `Host::serve` in `src/bin/tts-box/host/mcp_rpc.rs`). With a handler that does almost nothing, that thread is the limit on throughput. The plan was to trim its work per request and then spread its socket work across cores. Neither paid, and nothing was built.

## Symptoms

- One process answering `GET /ping` over 16 or 64 keep-alive connections on loopback: 68,000 to 72,000 requests per second, the host's thread at 12.8 to 13.4 µs of processor time per request, the engine at 4.5 to 6.9 µs.
- 200 stack samples of the host under that load (`gdb -p <pid> -batch -ex "bt 14"`): 79 inside `write`, 72 of them under `ListenHub::step_write`, 30 inside `read`, 9 inside `poll`, 21 in `tts_box::json::read`. About 55 percent of the host's time is the kernel's work on the client sockets.

## What Didn't Work

- **Saving the read that returns `EAGAIN`.** `read_plain_socket` in `src/bin/tts-box/listen/http_wire.rs` reads until the socket is empty, so each request costs one read that fails. Returning after a read that did not fill the buffer removed it. Host processor time per request at 64 connections was 12.5, 12.6 and 13.9 µs before and 12.5, 14.4 and 13.0 µs after. A failed read is too cheap to show.
- **Writer threads that report back.** A throwaway change gave each response on a plain connection to one of one or two writer threads over a channel. A writer wrote it, put the connection's number on a shared list and woke the hub through a pipe, the way the outbound HTTP workers do. At 64 connections the host's own thread fell only to 11.3 to 12.2 µs per request, the whole host rose to 16.9 to 18.8 µs, and throughput fell to 50,000 to 62,000 requests per second. With one connection it served 4,400 to 8,300 requests per second against 8,700 to 9,400.
- **Writer threads that never report back.** This is the best the idea can do. The hub went back to reading as soon as it had handed the response over, which gives up the 2 second limit on a client that does not read its response, so it could not ship. At 64 connections the host's thread fell to 9.8 to 11.9 µs per request and the whole host rose to 15.0 to 19.1 µs. Throughput was 43,000 to 92,000 requests per second in six runs against 68,000 to 72,000. With one connection it served 6,500 to 10,500 against 10,700 to 11,300.

## Solution

No code changed. The listener stays on one thread.

The socket write costs the hub about 4.5 µs per request. Handing it to a writer saves that and adds a wake of a thread that is parked, because a writer that needs 4.5 µs for a job arriving every 13 µs is idle two thirds of the time. With the report back, the hub also runs one more pass of its loop per response. The wake and the extra pass cost the hub about what the write did.

A design where threads own the connections and also read and parse would take more off the hub. From the samples above the hub would keep about 5 µs per request for the engine's pipe, the reply and the router. That is an estimate and was not measured. The same wakes apply in both directions, so the expected result is under twice the throughput at saturation, for three or four cores, with slower replies on a quiet connection.

## Why This Works

A system call moved to another thread is only saved when the hand-off is cheaper than the call. On loopback a small write is a few microseconds, and so is waking a parked thread. The hand-off becomes cheap only when both sides stay busy and work arrives in batches, which is the saturated case and no other.

A host that needs more than one core of socket work can be run as several `tts-box serve` processes today. That costs no code, and each process keeps its own actors.

## Prevention

- Before a threading change in `src/bin/tts-box/listen/`, build the hand-off for one system call as a throwaway and measure it. It took under 200 lines here.
- Read processor time per thread, from `/proc/<pid>/task/<tid>/stat`. The figure for the whole process hides that the work only moved. Compare the main thread, the whole host, and requests per second at 1, 16 and 64 connections.
- Measure with one connection too. A change that helps at saturation can slow a quiet connection, and the prototype did.
- The load average was 2.5 to 5.9 during these runs, and requests per second for one binary moved by a factor of two between runs. Processor time per request moved by about 10 percent.

## Related Issues

- [Half of a small turn is one madvise and two page faults](half-of-a-small-turn-is-madvise-and-two-page-faults.md) is the step before this one. It moved the limit from the engine to the host.
- [The host stalls every strict process while it waits for a box it killed](the-host-stalls-while-it-waits-for-a-box-it-killed.md) covers the same loop and why it must never block.
