# Design §8 step 140: the poll that a cleartext send finds empty is skipped, 2026-12-21

[Design §8, the build plan](../../design.md#8-build-plan)

Step 139 cut a small WebSocket echo's user instructions by 6%, and left colibri 67 user
instructions and 7% of cycles per message behind uWebSockets. The owner chose the server's L1d
refills as the next cut. Their counts showed that a cut there would not pass the judge's rule, so
on 2026-12-21 the owner chose to skip the engine's empty poll after a cleartext send, and to
order the kernel's costs after it.

## Goal

- Split the small echo's cycles into user and kernel time, and the L1d refills likewise.
- Cut the user instructions of a small echo, with no event changed, and admit the cut by the
  judge's two jobs.

## What the refills said

[50705618148](https://github.com/c4milo/colibri/actions/runs/50705618148) counted
`l1d_cache_refill:u`, `l1d_cache_refill:k` and `cpu_cycles:u` beside the judge's own counts, at
d9bf3e89 with no base, in two jobs on Neoverse-N2. That commit's tree is main's 07d509fa.
websocket-small-many, per 64-byte message, colibri against uWebSockets:

| Job | Cycles | User cycles | L1d refills, user | L1d refills, kernel | User instructions |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,455.1 / 1,345.1 | 231.0 / 174.8 | 7.09 / 0.94 | 20.2 / 15.8 | 608.4 / 545.5 |
| 2 | 1,314.2 / 1,216.5 | 219.6 / 166.8 | 6.93 / 0.76 | 20.55 / 15.21 | 612.0 / 545.0 |

- colibri's user code takes 56 and 53 cycles more per message, and the rest of its cycles 54
  and 45 more.
- Its user code refills L1d about 6 times more per message. valgrind's lackey traced one turn of
  11 messages in the scratch test of step 139: it touched 170 cache lines. 58 were the stack, with
  frames of about 1.8 KB for `Connection.receive` and 2.8 KB for `handle`. 28 were the TCP
  connection's state and output, 14 the route's pool, and 13 the input.
- A cut of those lines moves cycles and leaves the user instructions where they are. The judge
  admits a WebSocket change by its user instructions (step 139), so such a cut could not win.

## Where the poll goes

The same callgrind count as step 139, on main's head 07d509fa: 592.4 instructions a message at 11
messages a turn, and 6,516 a turn. `engine.receive` took 1,427 a turn. In cleartext both loops
call `output_stream` straight after the turn's writes, and then ask for events at the same
instant. `output_stream` queues the slot, so that a `half_close` or a `close` the call brought
comes at once (decision 176 as amended). For an echo that poll reads the connection with no
bytes, fires no deadline and reports nothing: about 410 instructions a turn.

## The change

Decision 176 as amended a second time, on 2026-12-21:

- **`poll_finds_nothing`**, in `src/server/engine/engine_state_tcp.zig`. Straight after
  `begin_send`, it answers each step of the TCP poll in order: an h11 connection in cleartext
  whose `receive` reads nothing with no input, no timer, no response waiting for room, not
  finished, and no byte that no call returned. The first test is the one h2 and TLS fail, at one
  compare. It asserts that no cancel is unreported and that no linger passed: either leaves the
  connection finished, or with bytes its protocol has to send or an unreported `done`. Tests of
  both were NOT CAUGHT when removed, since no case reaches them.
- **`empty_poll_ns`**, one instant per TCP slot in `engine_state.zig`. `output_stream` notes its
  instant when `poll_finds_nothing` holds, and `poll` returns at once at that instant. `touch`
  drops the note, and so does the new `engine_state_tcp.set_timer`, since `set_timer` queues no
  slot and may set a timer that has passed.
- **The slot stays in the ring.** A program that asks for no event at the send's instant reads
  the connection at a later one, which fires the deadlines it reached, as before.

Under the same callgrind count:

| Messages a turn | Before, per message | After, per message | Before, per turn | After, per turn |
| ---: | ---: | ---: | ---: | ---: |
| 11 | 592.4 | 569.5 (−3.9%) | 6,516 | 6,264 |
| 22 | 432.4 | 421.0 (−2.6%) | 9,513 | 9,261 |

`engine.receive` fell from 1,427 instructions a turn to 1,017 at 11 messages a turn. The test and
the note cost about 160 of the 410 it saved.

A first version left the slot out of the ring, and saved about 2 instructions a message more. It
changed when events came: 17 of the 256 seeds of `engine_hostile_check` gave another digest. A
trace of seed 10's folds showed one `send` 123 simulated seconds later. The old code reported it
from a poll at a later instant, of a slot that `output_stream` had queued. This step keeps that
poll, and every seed gives its old digest.

## The judge

Two runs measured 6feb9eff against d9bf3e89, with 5 rounds, job 1 on Neoverse-N2 and job 2 on
Neoverse-V3: [50731674104](https://github.com/c4milo/colibri/actions/runs/50731674104), with the
competitors, and [50736682790](https://github.com/c4milo/colibri/actions/runs/50736682790),
without them.

| Run | Input | Job | Total, change / base | User instructions, change / base | Noise | User instructions, base → change |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 50731674104 | websocket-small-many | 1 | 0.9905 | 0.9685 | 1.73% | 613.5 → 594.2 |
| 50731674104 | websocket-small-many | 2 | 0.9958 | 0.9772 | 3.89% | 607.5 → 593.7 |
| 50731674104 | websocket-large-many | 1 | 1.0187 | 1.0273 | 6.00% | 6,137.4 → 6,304.7 |
| 50731674104 | websocket-large-many | 2 | 0.9966 | 0.9828 | 12.30% | 6,425.4 → 6,315.0 |
| 50731674104 | websocket-deflate-many | 1 | 0.9997 | 0.9997 | 0.50% | 59,859.7 → 59,842.1 |
| 50731674104 | websocket-deflate-many | 2 | 0.9997 | 0.9997 | 0.50% | 60,065.1 → 60,047.0 |
| 50736682790 | websocket-small-many | 1 | 0.9908 | 0.9689 | 0.79% | 613.2 → 594.1 |
| 50736682790 | websocket-small-many | 2 | 0.9868 | 0.9623 | 2.32% | 612.3 → 589.3 |
| 50736682790 | websocket-large-many | 1 | 0.9937 | 0.9764 | 3.63% | 6,285.0 → 6,136.5 |
| 50736682790 | websocket-large-many | 2 | 1.0063 | 0.9997 | 7.30% | 6,290.1 → 6,288.3 |
| 50736682790 | websocket-deflate-many | 1 | 0.9997 | 0.9997 | 0.50% | 59,859.2 → 59,842.1 |
| 50736682790 | websocket-deflate-many | 2 | 0.9997 | 0.9997 | 0.50% | 60,065.1 → 60,047.0 |

- **The first run.** No input lost. websocket-small-many's user instructions fell by 3.1% and
  2.3%. The fall won past the noise in job 1, and stayed within it in job 2, where the base's
  rounds spread 3.89%: the number of messages that one read takes moves the count of each. The
  rule asks for a win in both jobs, and on 2026-12-21 the owner chose to run the A/B again,
  with no competitors.
- **The verdict.** The second run admits the step. No input lost, and websocket-small-many's
  user instructions won past the noise in both jobs, by 3.1% and 3.8%.
- **Against uWebSockets.** The first run measured uWebSockets at 547.3 user instructions per
  small message in both jobs, against colibri's 594: 47 more, where they were 67 more after step
  139. colibri's total instructions were 1.0277 and 1.0369 of uWebSockets'.

## Mutations

Each mutation ran `zig build test-server`, `test-colibri`, `test-testing`, `test-sim` and
`test-sim-run`. "The tests" below are those of `engine_empty_poll_test.zig`.

| Mutation | Result |
| --- | --- |
| `poll` never skips | CAUGHT, the tests' first |
| `output_stream` never notes | CAUGHT, the tests' first |
| `touch` keeps the note | CAUGHT, the tests' write after the send, and tests of colibri, the test server and the tunnel flood check |
| `set_timer` keeps the note | CAUGHT, the tests' timer set after the send |
| `output_stream` queues no slot | CAUGHT, `engine_tcp_output_test`, the session's tests, and the hostile and tunnel flood checks |
| No test of a `receive` that reads with no input | CAUGHT, `engine_tcp_output_test`, the session's tests and the hostile checks |
| No test of the timers | CAUGHT, the tests' timer that passed before the send, and the hostile check |
| No test of a response that waits | CAUGHT, the tunnel flood check |
| No test of a finished connection | CAUGHT, `engine_tcp_output_test`, the half-close tests and the hostile checks |
| No test of bytes that no call returned | CAUGHT, `engine_tcp_output_test`'s coded response |
| No test of an unreported cancel | NOT CAUGHT: no case reaches it, and it is an assertion now |
| No test of a passed linger | NOT CAUGHT: no case reaches it, and it is an assertion now |

With both assertions the five suites pass, the hostile check's cancels among them.

## Checks met

On 6feb9eff, which is d9bf3e89 with this step's commit, on x86-64 Linux:

- `zig build test --summary all`: 495 of 495 steps succeeded, and 4,893 of 4,895 tests passed,
  with 2 skipped. The engine grew by 272 bytes at the default capacity, for the notes, and
  docs/performance.md's memory table holds the new sizes.
- `zig build examples`: every example passed.
- `zig build lint`: every rule passed, and 15,524 functions scored at most 15.
- `zig build lint-commits`: each commit of this step passed.
- `bash tools/doc_snippets.sh`: "every Zig block is an excerpt of code that runs".

## What it does not cover

- **The kernel's cycles.** colibri's kernel takes 45 to 54 cycles more per small message than
  uWebSockets', and refills L1d about 5 times more. The owner chose a profile run of the
  WebSocket inputs next, to order those costs. A fix there likely needs io_uring's provided
  buffers in rotor, after v0.29.0.
- **The user cycles.** colibri's user code still refills L1d about 6 times more per message.
- **TLS and h2.** Over TLS and on h2 `poll_finds_nothing` fails its first test, and the poll runs
  as before.
