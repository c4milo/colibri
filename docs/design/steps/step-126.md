# Design §8 step 126: the WebSocket example, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 121 to 125 built the WebSocket upgrade in h11, the `websocket` module, the server's and the
client's halves, and a request's timer
([decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md),
[decision 192](../../decisions/0192-a-request-has-one-timer.md)). Each one left its example to a
later step. This step is that one: the example comes with the call.

## Goal

A program that speaks WebSocket through colibri has a whole program to read, which
`zig build examples` runs, and a section of docs/usage.md whose code is that program's.

## The public names

None. The example calls what steps 121 to 125 named, and it needed no other name.

## The change

- `examples/websocket/`, a project of its own (decision 181), in three files.
  - `echo.zig` is a stream route of `server.Router`. Its `on_request` answers a GET that asks no
    upgrade with 426. It reads the handshake with `websocket.handshake.read_request`, takes the
    offer of permessage-deflate with `websocket.deflate.accept`, answers 101, and sets the
    request's timer. Its `on_data` passes
    the tunnel's bytes to a `websocket.Connection`, echoes each message, and writes the frames
    that the connection has to send. It compresses the echo of a message of 64 bytes or more. Its
    `on_timer` writes a Ping and sets the timer again. Once both Close frames passed, it ends
    its response, which closes the connection (RFC 6455 §7.1.1).
  - `client.zig` is one `client.ConnectionPool` whose protocols are h11 alone. It sends a GET
    that asks no upgrade first, and then the request that sets `websocket`, on the same
    connection. At the `headers` event it checks the 101 with `check_accept`,
    `response_protocol` and `websocket.deflate.read_response`. It sends a text message and a
    compressed binary message, masks each frame with a key from the program's random source,
    answers the Ping, and sends a Close frame with the status code 1000.
  - `main.zig` holds the server's engine and router, the link, and the run.
- The run shows four rules a caller must know.
  - The pool holds one piece of a request at a time. The client writes both messages at the
    101, so the second one's frame goes out at the first one's `body_taken`.
  - `receive` reads a frame's header, and a control frame, only once all their bytes arrived.
    The client's response body holds 8 bytes, so a piece cuts the Ping, and the client keeps
    the cut frame's bytes.
  - The server closes the transport first. The program tells the pool with `transport_closed`
    after it passed each byte that the server sent, and the exchange ends `response`.
  - A route's `on_finished` runs for a request that the route refused too, which has no
    `websocket.Connection`. The route keeps whether it answered 101. The first form of the
    route did not: a mutation that made the client ask no upgrade halted the server in
    `transport_closed`. The run now sends that GET, so `zig build examples` holds the rule.
- The example is the first one that sets a request's timer, which step 125 left to it.
- docs/usage.md gains the section "WebSocket": the answer to the upgrade, the frames read and
  written, the Ping from the timer, the close, and the client's upgrade. Each Zig block is an
  excerpt of the example. README.md names WebSocket among the protocols and links the section,
  and examples/README.md lists the project.
- Each project of `examples/` pins colibri at `d6356367`, the commit of step 124, which holds
  each call of the example. The pin before held no `websocket`, no `Request.websocket` and no
  `server.Event.timer`, which two example peers name since step 125.

## What the example does not show

- A message longer than the route's memory, written in several frames as it arrives. `write_data`
  takes `.last = false` for that, and the section says so.
- A route's `next`, for frames that find no room in the response's memory. Each echo here fits.
- A tunnel over TLS. The calls are the same, over a connection that the engine accepted with
  `.tls = true`.
- A peer of another implementation. No check of this repository runs one yet. connect-zig runs
  connectrpc's conformance suite v1.0.8 over colibri's server and colibri's pool, at this
  branch's commits: its reference client and server, which are Go's, passed each WebSocket
  case on sockets. An interop check of colibri's own is a later step.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-19.

- `zig build example-websocket`, in Debug and with `-Drelease`: "each message came back, a Ping
  got its Pong, and both sides closed with 1000".
- The example's program 60 times one after another, and 80 times with eight copies at once: no
  run failed. The Ping comes from a timer of 20 ms, so the run was held to a loaded machine.
- `zig build examples`: each of the 15 projects passes against this tree.
- `tools/examples_fetch_check.sh`: each project and the harness build and pass at the commit
  they pin. The machine of this step reaches GitHub through a proxy that Zig's fetch does not
  pass, so the packages came from Zig's cache, which held the pin's tree under its hash.
- `tools/doc_snippets.sh`: each Zig block is an excerpt of code that runs.
- `zig build test` passes.
- Not run: `tools/ci.sh`, the interop scripts, and `zig build sim -- --hostile-from`.

Mutations, each measured against `zig build example-websocket`, and each CAUGHT:

| Mutation | What fails |
| --- | --- |
| The 101 carries the accept of another key | The client: `HandshakeWrong` |
| The client checks the accept against another key | The client: `HandshakeWrong` |
| The route takes no offer of the extension | The check: the client's `deflate` |
| The client offers no extension | The check: the client's `deflate` |
| `on_request` sets no timer | The run does not end: no Ping, so no Close frame |
| The route's Ping carries another payload | The client: `ExchangeWrong` |
| The route compresses no echo | The check: the route's `compressed` |
| The client compresses no message | The check: the client's `compressed` |
| The client counts each message as compressed | The check: the client's `compressed` |
| The route echoes each message as text | The client: `ExchangeWrong` at the echo's kind |
| The route drops the last byte of each echo | The client: `ExchangeWrong` at the echo's length |
| The route writes no frame that the connection has to send | The run does not end: no Close frame |
| The route does not end its response at the close | The run does not end |
| The client writes no Pong | The check: the route's `pongs` |
| The client sends no Close frame | The run does not end |
| The client hands no frame at `body_taken` | The client's assertion: a frame waits unhanded |
| The client keeps no byte of a cut frame | The run does not end: no Ping is whole |
| The program does not call `transport_closed` | The run does not end |
| The request does not set `websocket` | The client: `HandshakeWrong` at the 426 |
| `on_finished` reads the connection of a refused request | The server halts in `transport_closed` |
| The route answers a GET that asks no upgrade with 200 | The client: `ExchangeWrong` |
| The route counts no refusal | The check: the route's `refused` |

Two more mutations change nothing that the run sees, and each one is why.

- The client does not compare an echo's kind. The route is honest, so the comparison never
  fails here. The mutation "the route echoes each message as text" shows that it works.
- The server's turn does not call `on_instant`. Each `receive` also fires a deadline that has
  passed, the timer among them, and the turn calls `receive` after it. The example keeps the
  call, as each server example does.
