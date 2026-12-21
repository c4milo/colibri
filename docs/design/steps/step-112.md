# Design §8 step 112: a model of the h11 server's calls, and its replay, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Step 109 gave the h11 connection a hostile check, which draws calls from a seed and requires
each one to return
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). A seed finds a
halt only when it draws the order that reaches it, and it does not say what a call must return.
This step writes down what each call of a server connection returns in each state, checks each
state of that description, and holds the code to it.

## Goal

A TLA+ model of one h11 connection in its server role, as its program and its peer see it. TLC
checks each state of the model. TLC also writes random walks of the model, and a replay makes
each walk's calls on a real `h11.Connection` and compares each result and each state.

## The model

`spec/tla/h11_server_calls/` holds four modules:

- `H11ServerCallsState.tla`: the constants, the peer's units and the state, with the rules of
  `finish_response` and `start_discard`.
- `H11ServerCallsRead.tla`: `receive` in each phase, with the chunked decoder byte by byte, and
  `transport_closed`.
- `H11ServerCalls.tla`: `write_response`, `write_body`, `count_body`, `write_chunk_head`,
  `write_end`, `write_pending` and `fail`, the next-state relation and the invariants.
- `H11ServerCallsTrace.tla`: the walks. Each step prints its event, its result class and the
  state.

The state holds the code's fields: `phase`, `end_unreported`, `close_after`, `answered`,
`responded`, `failure`, `reply_status`, `request_body`, `discard_len_max`, `discard_left`, the
reader's kind, its bytes left, the chunked decoder's state and the bytes its search read, and the
writer's kind, its bytes left and its unsent CRLF. It also holds the peer's bytes that no
`receive` took.

A step is one unit of the peer's bytes or one call of the program. The peer sends a request
head (GET, HEAD, CONNECT, a POST with a Content-Length, a chunked POST, each with or without the
close option), a body byte, a chunk, a last chunk, a tunnel byte, or bytes that are no message.
The program makes each public call in each state, with a room of all the bytes or of none.
Each call gives a result class: `wrote`, `nothing`, the name of the error, or the event of a
`receive`.

The model is written from RFC 9112 and from the doc comments of the calls. Its invariants:

- `NoHalt`: no order of calls reaches a state where the code must halt.
- `OneFinalResponse`: one final response answers each request (RFC 9112 §9.2).
- `NothingAfterClose`: a closed connection writes nothing but the unsent error response (RFC 9112
  §9.6).
- `RefusalChangesNothing`: a call that returns an error leaves the state as it was.
- `Typed` and `Shape`: each field holds a value of its type, and the fields agree with the
  phase.

## The replay

`zig build tla -- walks <seed> <walks> <depth>` runs TLC's simulation mode on one worker
(`tools/tla_walks.zig`). A walk first draws a step's kind and then a step of that kind. Three
draws of four take a step that changes the state, where the kind has one.

`zig build sim -- --h11-calls-replay <file>` reads the walks
(`src/sim/h11_calls_replay.zig`, `h11_calls_walk.zig`, `h11_calls_world.zig`). It is a run of
the simulator because the `sim_run` module imports `h11` already, `run_main.zig` is the one
simulator file that reads a file, and the simulator's tests run in `zig build test`. The walks
come from a tool because a tool may run TLC.

The replay compares the result class and 17 values after each step. A step that differs prints
the walk, the step, the field, the model's value and the code's. A halt prints the walk as far
as the step that halted, through the process's panic handler.

`tools/h11_calls_replay.sh [seed [walks [depth]]]` writes walks and replays them.
`src/sim/h11_calls_walks.txt` holds 64 walks of seed 1, and a unit test replays them with no
Java. With `--nightly` the script replays 26,000 walks of a seed from the clock. The nightly job
of `.github/workflows/ci.yml` runs that, and `tools/ci.sh` runs it with `CI_TLA=all`.

## Public names

None. The replay calls `h11.Connection`'s public functions and reads its fields.

## What it found

Three places where the code and its comments differed. Each is fixed in the commit before this
step's, and the model states the rule that the code now keeps.

- **A refused response to CONNECT marked the close.** `connection_server.answer_connect` set
  `close_after` for a final response that is no 2xx before the head was written. A call that
  `OutputTooSmall` refused left the mark, though `write_response` says that the state changes
  "now and not on a refusal". A 2xx that the program wrote next opened the tunnel with
  `Connection: close` in its head. `answer_connect` now changes nothing, and
  `RefusalChangesNothing` holds for it.
- **`request_body` set to `.discard` after the final head halted the process.** A program that
  wrote the head with `.keep_reading` over an open chunked body, set `.discard` and ended its
  response reached the second assertion of `connection_server.start_discard`. No head judged
  that rest, so the connection now closes after the response (RFC 9112 §9.3), and the field's
  doc comment says so. `H11ServerCalls_field_after_head.cfg` lets the program set the field at
  any time, and `NoHalt` holds there.
- **`write_pending` after `transport_closed`.** The unsent error response was still written once
  the program said that the transport ended. `transport_closed` now clears it. A program that
  calls `fail` with a status after that has a response to send again, by its own call.

The first walks found one error of the model: it opened the tunnel for a 200 to CONNECT alone,
and the code opens it for each 2xx, a 204 too (RFC 9112 §6.3 rule 2).

The three fixes change what the h11 hostile check of step 109 draws, and its census CRC-32 over
seeds 0 to 255 is now `0x9446e53b`, with no halt and no violation.

## What it does not cover

- The client role, TLS, HTTP/1.0 and the `gzip` and `deflate` codings, so a decoder that gives
  no byte is outside it.
- A request head that arrives in pieces, each limit of a head or of a line, and a field line
  that is not valid.
- The bytes a call writes. The replay compares result classes and state.
- CONNECT with content, a 304, and trailers that a request carries.
- A room between no bytes and all of them.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, TLC 2.19, on 2026-12-10.

- `zig build tla -- spec/tla/h11_server_calls/H11ServerCalls_calls.cfg`: the six invariants
  hold over 571,605 distinct states. The peer sends two requests at most, with a body of two
  bytes or of one chunk at most.
- `H11ServerCalls_field_after_head.cfg`: `NoHalt` holds over 716,036 distinct states, in 168 s
  on 4 cores.
- The five configurations of `mutants/`: each violated, as its first line expects.
- `zig build tla -- walks <seed> 2600 81` for seeds 31, 42 and 56, and
  `zig build sim -- --h11-calls-replay` over each file: 7,800 walks and 312,000 steps with no
  step that differs and no halt. Seed 31 alone: 14,603 units of the peer and 89,397 calls, of
  which 50,111 were refused; 433 walks failed and 2,030 closed. Before the three fixes, the
  builder's runs of seeds 31 to 34, 42 and 56 gave no step that differs either, with the model
  as the code then was.
- `tools/h11_calls_replay.sh --write` wrote `src/sim/h11_calls_walks.txt`: 64 walks, 2,560
  steps.
- `zig build test-sim-run` replays the 64 committed walks and the pinned walk, and passes.
- Not run: `tools/ci.sh`, `tools/h11_calls_replay.sh --nightly`, the replay with `-Drelease`,
  and `zig build tla` over the other models.

Mutants of the model, each a configuration under `mutants/` that TLC finds violated:

| Mutant | Invariant |
| --- | --- |
| `end_after_close`: `write_end` with no check of a closed connection | `NoHalt` |
| `body_after_close`: `write_body` with no check of a closed connection | `NothingAfterClose` |
| `second_response`: `write_response` with no check of `answered` | `OneFinalResponse` |
| `body_zero`: a body call that asserts it has bytes | `NoHalt` |
| `discard_under_search`: the `discard` phase with no check of the bytes the search read | `NoHalt` |

Mutations of the library, each against the replay:

| Mutation | Result |
| --- | --- |
| `assert(data.len > 0)` in `connection_body.write` again | CAUGHT, the committed walks: walk 11 halts |
| Delete the closed check of `Connection.write_end` | CAUGHT, the committed walks: walk 1 step 39, `NoBody` for `ConnectionClosed` |
| Delete the check of `search.scanned` in `connection_server.discard_body` | CAUGHT by the pinned walk, which halts in `chunked.find`. NOT CAUGHT by the 64 committed walks or by seed 31. CAUGHT by seed 42 walk 1147 and seed 56 walk 72 |

The third mutation needs a bound of 1 byte, a chunk-size line that arrives in two reads, and a
response that ends while the program reads on. About one walk in 26,000 draws it. So
`src/sim/h11_calls_walks_pinned.txt` keeps seed 56's walk 72, which a unit test replays, and
`tools/h11_calls_replay.sh --nightly` replays 26,000 walks of a new seed each night. The model's
own mutant `discard_under_search` finds the rule in each run.

Mutations of the three fixes, each against `zig build test-h11`:

| Mutation | Result |
| --- | --- |
| `answer_connect` sets `close_after` for a refusal again | CAUGHT |
| `write_response` reads no refusal of CONNECT | CAUGHT |
| `start_discard` closes nothing for a late `.discard` | CAUGHT |
| `transport_closed` keeps `reply_status` | CAUGHT |
