# Design §8 step 139: the judge counts hardware events, and a cleartext send begins after each part of a body, 2026-12-21

[Design §8, the build plan](../../design.md#8-build-plan)

Step 135 left colibri behind uWebSockets on two WebSocket inputs of the judge. A 16 KiB echo
took about 2% more cycles, and a 64-byte echo about 9% more. The owner held v0.29.0 on
2026-12-20 until the gap is closed. The owner chose to count the server's cache refills first,
accepted the 16 KiB result as parity once the counts were in, and chose to cut the engine calls
that find nothing for the small one.

Main took steps 137 and 138 while this one ran, so it is step 139. The judge measured the commits
of the branch `claude/jolly-cori-y54a6m`, and this record names them. Main took them as new
commits, with this number in their code.

## Goal

- Let a judge run count more hardware events per unit, beside its own counts.
- Find where colibri's cycles go on websocket-large-many and websocket-small-many against
  uWebSockets.
- Cut the user instructions of a small echo, and admit the cut by the judge's two jobs.

## The event counter

- **The workflow's `events` input.** `.github/workflows/bench.yml` passes it to `bench/run.sh` as
  `BENCH_EVENTS`. `perf stat` counts the named events beside the judge's own:
  `instructions:u,instructions:k,cycles:u,cycles:k,task-clock,raw_syscalls:sys_enter`.
- **`bench/run_events.sh`.** `check_events` takes lowercase names joined by commas, each with an
  optional modifier such as `:u`. It refuses any other text, and a run that is not a judge run or
  that profiles, climbs a rate or measures latency.
- **The report.** `bench/report.py` gives each added event per unit, beside the judge's metrics.
  When perf shared a counter and counted an event part of the time, the report says so.
- **The machine.** The report names the caches of the server's core, read from sysfs, such as
  "L1d 64K, L1i 64K, L2 1024K, L3 131072K". The judge's virtual machine counts no L2 refill, so
  their sizes are the one fact the report can give about them.

The virtual machine counts `l1d_cache_refill` and `stall_backend`, with `:u` and `:k`. It counts
0 for `l2d_cache_refill`, `ll_cache_miss_rd`, `stall_backend_mem` and `l1d_tlb_refill`. perf on a
Neoverse-V3 runner knows no `stall_backend_mem`, and a run that names it fails there.

## What the counts said

Three runs, each of two jobs on Neoverse-N2, at the head of each commit, with no base:
[50676135046](https://github.com/c4milo/colibri/actions/runs/50676135046) (b3ae309a),
[50678408208](https://github.com/c4milo/colibri/actions/runs/50678408208) (b3ae309a, one job, the
other on V3 failed at `stall_backend_mem`) and
[50681154331](https://github.com/c4milo/colibri/actions/runs/50681154331) (1c9450ef).

websocket-large-many, per 16 KiB message, colibri against uWebSockets:

| Run, job | Cycles | Instructions | L1d refills | Backend stalls, user | Backend stalls, kernel |
| --- | ---: | ---: | ---: | ---: | ---: |
| 50676135046, 1 | 24,092 / 23,614 | 29,839 / 43,989 | 588 / 540 | | |
| 50676135046, 2 | 24,012 / 23,682 | 29,257 / 43,895 | 584 / 554 | | |
| 50681154331, 1 | 22,989 / 23,731 | | | 1,417 / 270 | 7,702 / 7,000 |
| 50681154331, 2 | 23,695 / 23,168 | | | 1,376 / 265 | 7,266 / 6,516 |

- colibri runs a third fewer instructions, at 1.23 instructions a cycle against 1.86.
- Its user code stalls on the backend about 5 times as long, 1,111 and 1,147 cycles more per
  message. Its kernel stalls 10% and 11.5% longer.
- Over the five jobs of these runs, colibri took 23,727 cycles per message on average and
  uWebSockets 23,531: 0.8% more. Its CPU time was 1.8% more. The owner accepted parity on
  2026-12-20.

websocket-small-many, per 64-byte message: colibri took 8.7% to 9.7% more cycles in each job. It
ran about 655 user instructions against 547, and refilled L1d 27 times against 17. Its user code
stalled on the backend for 12.6 and 12.3 cycles against 5.9 and 5.8, and its kernel 4% to 5%
longer.

## Where a small echo's instructions go

A profile is no measurement, so this section only orders the cuts. `server_worker.handle` ran
under callgrind, on x86-64-v3, in a scratch test of the test server's worker with no socket. Each
turn hands it a send's end and a receive of 11 or 22 masked messages of 64 bytes. It counted
651.8 instructions a message at 11 a turn and 462.1 at 22, which is about 272 a message and 4,170
a turn.

- The route's echo, about 267 a message: the frame's parse, the unmasking copy (65), the
  header's write, and the route's own work.
- `engine.receive`, 4 calls a turn for 1,976 instructions. A step read the bytes and routed the
  body to the echo route, which wrote the echoes. The next `receive` polled the slot and reported
  a `send` for them. A third found nothing. A second pass then began the send, which touched the
  slot, and a fourth `receive` polled it and found nothing.
- The worker's and the session's own work, about 850 a turn.

## The change

The route writes its echoes at a part of the body that ends nothing, and neither loop set
`has_unsent` for that event. So the step learned of the echoes from the engine's `send`, at the
cost of a poll, and began their send in a second pass.

- **`writes_unsent`**, in `src/colibri/server_pump.zig` and
  `src/testing/server/server_session.zig`. In cleartext each part of a body sets `has_unsent`, so
  the step begins the send before it reads the engine's events. For a part at which the route
  wrote nothing, `output_stream` returns no byte, and the poll that follows the read finds the
  slot in the ring already.
- **Not over TLS.** Over TLS the send begins once the turn's steps are over, so the engine's
  `send` still comes, and an `output_stream` that returns no byte would cost a poll that finds
  nothing.
- **The names.** The owner found `send_owed` unreadable, and it is `has_unsent`. On 2026-12-21
  the owner had the engine's other names for a socket's bytes renamed too: `connection_owed.zig`
  is `connection_queries.zig`, `write_owed` is `write_pending`, the connection's `send_owed` is
  `send_bytes`, and the simulator's `send_owed` is `send_datagrams`. The examples' `send_owed` is
  `send_bytes`, and `sends_per_debt_max` is `send_stream_calls_max`. The websocket module's
  public `owes` keeps its name.

Under the same callgrind count:

| Messages a turn | Before, per message | After, per message | Before, per turn | After, per turn |
| ---: | ---: | ---: | ---: | ---: |
| 11 | 651.8 | 592.4 (−9.1%) | 7,170 | 6,516 |
| 22 | 462.1 | 432.4 (−6.4%) | 10,167 | 9,513 |

A step also skipped its second pass when its read took every byte, in a scratch build. That saved
99 instructions a turn more, and changes when a step stops. This step does not take it.

## The judge

[50691210139](https://github.com/c4milo/colibri/actions/runs/50691210139) measured 05e09a6d
against f1192e82, the rename alone, in two jobs on Neoverse-N2 with 5 rounds:

| Input | Job | Total, change / base | Noise | User instructions, base → change | Cycles, base → change |
| --- | ---: | ---: | ---: | ---: | ---: |
| websocket-small-many | 1 | 0.9855 | 1.52% | 655.4 → 614.0 | 1,341.4 → 1,337.8 |
| websocket-small-many | 2 | 0.9871 | 0.93% | 654.0 → 615.0 | 1,405.2 → 1,403.4 |
| websocket-large-many | 1 | 1.0000 | 3.83% | 6,495.3 → 6,310.5 | 23,617.1 → 23,271.7 |
| websocket-large-many | 2 | 0.9940 | 2.52% | 6,336.6 → 6,060.5 | 24,286.0 → 24,262.3 |
| websocket-deflate-many | 1 | 0.9993 | 0.50% | 59,872.1 → 59,827.3 | 20,331.8 → 20,036.7 |
| websocket-deflate-many | 2 | 0.9992 | 0.50% | 59,871.8 → 59,827.5 | 21,780.4 → 20,239.3 |

- **The verdict.** No input lost. websocket-small-many's total won past the noise in one job and
  stayed within it in the other. Its user instructions fell by 6.3% and 6.0%, with spreads of
  1.50% or less. On 2026-12-21 the owner extended the h11 inputs' rule to the WebSocket inputs: a
  change wins by its user instructions, and loses by either count (docs/performance.md). The
  report compares both counts on those inputs from this step on.
- **Against uWebSockets.** colibri's user instructions per small message are 614 and 615 against
  547 and 548: 67 more, where they were 108 more. Its cycles are 6.6% and 7.8% more. The cut did
  not move the cycles past their noise, so the gap in cycles is still open.

## Mutations

| Mutation | Result |
| --- | --- |
| `check_events` takes any text, an empty name or capitals | CAUGHT, `bench/run_options_test.sh` |
| `check_events` takes a filter, profile, throughput or latency run, or refuses a judge run | CAUGHT, `bench/run_options_test.sh` |
| The report drops the added events, or gives them per round | CAUGHT, `report.py --test` |
| The report drops the note of a shared counter, or gives it at 100% | CAUGHT, `report.py --test` |
| The session's `writes_unsent` sets nothing at a part of a body | CAUGHT, the step 139 test of the session |
| The session's `writes_unsent` sets `has_unsent` over TLS too | CAUGHT, the step 139 test of the session |
| The pump's `writes_unsent` sets nothing at a part of a body | CAUGHT, the step 139 test of the pump |
| The pump's `writes_unsent` sets `has_unsent` over TLS too | CAUGHT, the step 139 test of the pump |
| The report judges the WebSocket inputs by total instructions alone | CAUGHT, three tests of `report.py --test` |

## Checks met

On this step's tree, which is main's head bbfaa871 with this step's commits, on x86-64 Linux:

- `zig build test --summary all`: 495 of 495 steps succeeded, and 4,888 of 4,890 tests passed,
  with 2 skipped.
- `zig build examples`: every example passed.
- `zig build lint`: every rule passed, and 15,514 functions scored at most 15.
- `zig build lint-commits`: each commit of this step passed.
- `bash tools/doc_snippets.sh`: "every Zig block is an excerpt of code that runs".
- The bench section of `tools/ci.sh`: `bench/report.py --test` ran 38 tests and passed.
  `report_latency.py`, `report_bulk.py`, `report_profile.py`, `report_throughput.py`,
  `report_websocket_latency.py`, `chart.py` and `chart_release.py` passed with `--test`, and so
  did `bash bench/run_options_test.sh`.

## What it does not cover

- **The cycles of a small echo.** The cut removed instructions and left the cycles where they
  were. colibri still refills L1d about 27 times per message against uWebSockets' 17. The owner
  chose those refills as the next cut, before v0.29.0.
- **TLS.** No judge input runs WebSocket over TLS, and over TLS the change does nothing.
- **The rest of the vocabulary.** docs/usage.md and many comments still say that a
  connection "owes" bytes. h2, h3, QUIC and the websocket module name what they have yet to send
  `..._owed`, as `reset_owed` and `pong_owed`.
