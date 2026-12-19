# Design §8 step 121: h11 takes part in the websocket upgrade, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

The owner ruled on 2026-12-19 that colibri speaks WebSocket over an HTTP/1.1 upgrade
([decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md)). This step builds
ruling 1 of that decision: what an h11 connection does with the upgrade, in both roles. The
`websocket` module and the upgrade calls of `server` and `client` are later steps.

## Goal

An h11 server connection writes a 101 (Switching Protocols) to a request that asked the
`websocket` upgrade, and holds a tunnel after it. An h11 client connection writes that request,
and holds a tunnel after the 101 that answers it. Each other Upgrade stays refused, as decision
109 rules.

## The model comes first

`spec/tla/h11_server_calls/` changed before the code (step 112).

- The peer sends one more head, `w`: a GET that asks the websocket upgrade. After it the peer is
  in the state `upgrade`: it sends tunnel bytes, as a peer that got its 101, or it sends heads and
  bytes that are no message, as a peer that got another answer.
- The program makes one more call, `upgrade`: `write_response` with the status 101, with lines
  that name `websocket` or with none, into a room of all the bytes or of none.
- `SwitchResponse` gives the call's result. It refuses the 101 as `write_response` refuses any
  response, then with `UpgradeUnsupported` when the request asked no upgrade or the lines do not
  name it, then with `OutputTooSmall`. Else the connection is in the `tunnel` phase.
- `Shape` now states that a connection in the `tunnel` phase answered a request that asked
  CONNECT or the upgrade.
- The mutant `mutants/switch_unasked.cfg` writes the 101 to a request that asked no upgrade, and
  TLC finds `Shape` violated.

The replay reads the new head and the new call (`src/sim/h11_calls_walk.zig`,
`h11_calls_world.zig`). A tunnel byte of the replay is `0x81`, the first byte of an unfragmented
text frame (RFC 6455 §5.2), which no method token holds. So a server that reads it as HTTP/1.1
fails at once, as the model says. `src/sim/h11_calls_walks.txt` holds 64 new walks of seed 1.

## The change

- `src/h11/message/message_upgrade.zig` is new. `Upgrade` records what the Upgrade and
  Connection lines of one head name. `request_asks_websocket` holds the rules of a request that
  asks the upgrade, each with its section of RFC 6455, RFC 9110 or RFC 9931.
- `message.Asked` gains `websocket`. `response_body` gives a 101 to such a request the length
  `tunnel` (RFC 9110 §15.2.2).
- A server's `read_request` sets `Request.websocket`. Its `write_response` passes a 101 to
  `switch_protocols`, which writes the head and sets the `tunnel` phase, or refuses and changes
  nothing.
- A client's `write_request` holds a request with Upgrade to `check_upgrade`, queues it as a
  request that is not idempotent, and adds no TE lines to it. Its `read_response` opens the
  tunnel at a 101 that names `websocket` alone in answer to that request, and fails the
  connection at each other 101.
- The pass of the head writer, `message.Checked`, records the Upgrade lines and the `upgrade`
  option beside the close option.
- `server.Connection.respond` refuses a 101 to a request that asked the upgrade, with
  `StatusInvalid`, as it refused each 101 before. The `server` module reads no tunnel yet, and
  its upgrade call is a later step.

## Public names

No root gains a name. `h11.Connection.Request` gains the field `websocket`, which a server's
program reads to know that a 101 may answer the request. The doc comments of
`Failure.UpgradeUnsupported`, `SendError.UpgradeUnsupported` and `Event.tunnel` state the new
rule.

## What the hostile check reaches

The h11 hostile check of step 109 passed with its old census after the change, so it reached none
of it. Its driver now draws the upgrade:

- a client's program writes the GET with the two lines, and the same lines on each other method;
- the peer answers such a request with a 101 at one draw in two, with the lines that name
  `websocket` or with lines that do not, and then sends any bytes;
- a server's program answers a request that asked the upgrade with the 101 at one draw in two,
  and writes a 101 with the two lines to each other request at its odd draws.

`Counts.switches_written` and `switches_read` count the 101 responses that left HTTP/1.1, and
the check's test requires both above 0. Over seeds 0 to 255 a server's program wrote 10 and a
client read 45, and 2 connections failed with `UpgradeUnsupported`. The census CRC-32 moves from
`0x9446e53b` to `0xeebcbb2a`, the same in Debug and in ReleaseSafe. No other census moves.

## The cost of one request

`bench/call/run_time.sh` counts the instructions of one h11 request through `server.Engine` and
`server.Router` under callgrind (step 104). The counts below are from its `inside` half, run with
no container on the x86-64 Linux machine of this step, with valgrind 3.22.0. They are a filter's
numbers and no document publishes them (decision 32).

| Input | Before | First form | This step |
| --- | --- | --- | --- |
| `wrk` | 9,825 | 9,898 | 9,809 |
| `get` | 11,986 | 12,065 | 11,979 |
| `post` | 18,087 | 18,147 | 18,054 |

The first form searched each request's section for an Upgrade line, and read the method a second
time. It cost 60 to 79 instructions a request, which loses by the admission rule of
docs/performance.md. This step's form reads the close option and finds an Upgrade line in one
pass, `message.request_lines`, which compares the length of each name first. The rules of the
upgrade run only for a request with an Upgrade line. The pass costs less than the search for the
close option that it replaces, which compared each name's bytes. The judge has not measured it.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, TLC 2.19, on 2026-12-19.

- `zig build tla -- spec/tla/h11_server_calls/H11ServerCalls_calls.cfg`: the six invariants hold
  over 804,891 distinct states, where step 112 counted 571,605.
- `H11ServerCalls_field_after_head.cfg`: `NoHalt` holds over 881,616 distinct states.
- The six configurations of `mutants/`: each violated, as its first line expects.
- `tools/h11_calls_replay.sh <seed> 2600` for seeds 31, 42 and 56: 7,800 walks and 312,000 steps
  with no step that differs and no halt.
- `tools/h11_calls_replay.sh --write` wrote the 64 committed walks: 2,560 steps, of which 23 are
  the call `upgrade`.
- `zig build test` passes: the lint, each module's tests and each `-check` step.
- `zig build sim -- --h11-hostile-check`, in Debug and with `-Drelease`: the census above.
- Not run: `tools/ci.sh`, the interop scripts, `tools/h11_calls_replay.sh --nightly`, and
  `zig build tla` over the other models.

Mutations, each measured against `zig build test-h11`, and each CAUGHT:

| Mutation | The test that fails |
| --- | --- |
| A server takes the Upgrade of an HTTP/1.0 request, of a method that is not GET, of a request with content, or of one with Expect | `message_upgrade.zig`, "another method, HTTP/1.0, content, an expectation or no offer asks none" |
| A request offers `websocket` with no `upgrade` option | `message_upgrade.zig`, "no upgrade option, another protocol, or a version on the name" |
| A head names `websocket` beside another protocol, or the name compares with case | `message_upgrade.zig`, "a request offers websocket in any case, in a list" |
| A head names `websocket` alone with no `upgrade` option | `connection_fields_test.zig`, the reference of each final response |
| A server writes the 101 to a request that asked none, or with no Upgrade line, or keeps the `head` phase after it | `connection_fields_test.zig`, the reference of each final response |
| A client writes an Upgrade of another protocol, on another method, or with content | `connection_fields_test.zig`, the reference of each request |
| A client takes a 101 whose Upgrade names no `websocket`, or a 101 to a request that asked none | `connection_upgrade_test.zig`, "a 101 that does not name websocket, or that answers another request" |
| A client's upgrade request counts as idempotent | `connection_upgrade_test.zig`, "a client's GET asks the websocket upgrade" |
| A client's upgrade request offers TE | `connection_coding_test.zig`, "a client with decoders sends TE" |
| A 101 opens no tunnel for a request that asked the upgrade, or opens one for any request | `message_body.zig`, the tests of `response_body` |
| The one pass finds no Upgrade line, takes any name of its length, reads no close option, or forgets a close option at a later line | `message_upgrade.zig`, "one pass reads the close option and finds an Upgrade line", and the connection tests |

One more, measured against `zig build test-server` and CAUGHT: `server.Connection.respond`
without its refusal of the 101 fails "a request that asks the websocket upgrade gets no 101 from
this call".

The model's mutant is in the list above. A mutation that drops the test of the Upgrade line in
the server's `asked_of` changes no result, because the rules of the upgrade give the same answer
for a request with no such line.

## What it does not cover

- RFC 6455's frames, its key and its accept value, which the `websocket` module holds.
- A WebSocket connection through `server.Engine`, `server.Router` or `client.ConnectionPool`.
- The model holds the server role alone, as step 112 states. The client role rests on its unit
  tests, on the reference of `connection_fields_test.zig` and on the hostile check.
