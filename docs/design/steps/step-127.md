# Design §8 step 127: WebSocket against another implementation, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 121 to 126 built the WebSocket upgrade, the `websocket` module, both halves of the
upgrade, a request's timer and the example
([decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md)). Each check of those
steps ran colibri against colibri. Step 126 recorded that no check of this repository ran a
peer of another implementation. This step adds that check.

## Goal

`tools/websocket_interop.sh` holds the `websocket` module, the server's upgrade and the pool's
upgrade to another implementation of RFC 6455 and RFC 7692. It runs colibri as a server and as
a client, in cleartext and over TLS, and `tools/ci.sh` runs it.

## The public names

None in the library. The test-only endpoints of design §9 gain two modes:

- the server's `--routes websocket`, whose routes are `GET /echo`, `GET /ping` and
  `GET /close`;
- the client's `--websocket <path>`, which needs `--h11`, one connection and no plan.

## The peer

The peer is Python's websockets library, release 17.4, which `tools/python_venv.sh` installs
into a cached virtual environment, as the QUIC checks install aioquic.

- It speaks both roles, so one peer runs both directions.
- It implements permessage-deflate with each of the four parameters, so the check reaches
  the offers that colibri declines and the responses that colibri's client must take.
- It needs python3 alone, which the checks of forms, deadlines and QUIC need already.

The Autobahn test suite holds more cases of the frames. It runs from a container image, and
no machine of this step ran one. It stays a later step.

## The change

- `src/testing/server/server_websocket.zig`, a new file: the routes of `--routes websocket`.
  Each route answers the handshake as the example of step 126 does, and holds a
  `websocket.Connection` in its state.
  - `GET /echo` returns each message with its kind, in frames of 4,096 bytes of payload at
    most, compressed when the extension is agreed and the message holds 64 bytes or more. It
    selects the subprotocol `colibri.echo` when the client offers it.
  - `GET /ping` sends a Ping from the request's timer each 50 ms, and the text `pong` once it
    read the Pong.
  - `GET /close` answers the first message with a Close frame of the status code 1001.
  - `on_finished` prints one line for each tunnel: whether it closed cleanly, the peer's
    status code, and the rule that failed it.
- `src/testing/constants_websocket.zig`, a new file: the limits of both modes. A message
  holds 70,000 bytes at most, so a frame with a 64-bit length passes.
- `src/testing/server/server_options.zig`, `server_session.zig` and `server_worker.zig`: the
  mode, its router and one router's memory for each worker.
- `src/testing/client/websocket_tunnel.zig`, a new file: the handshake, the steps and the
  report of `--websocket`. It offers `colibri.echo` and `websocket.deflate.offer`. It sends
  text and binary messages, with and without compression, in one frame and in three, of 0 to
  70,000 bytes. It sends the text `ping me`, at which Python's server sends a Ping, and
  answers that Ping. It sends a Ping of its own, and a Close frame with the status code 1000
  and the reason `done`.
- `src/testing/client/websocket_loop.zig`, a new file: one Rotor loop, one socket and one
  `client.ConnectionPool` whose protocols are h11 alone.
- `src/testing/client/client_options.zig` and `client_loop.zig`: the option and the mode.
- `build/modules.zig`: `testing` and `testing_client` import `websocket`, as they import each
  module that an endpoint serves. Design §3 names the import.
- `tools/websocket_interop.sh`, `tools/websocket_interop/client_cases.py` and
  `tools/websocket_interop/echo_server.py`: the check and its two peers.
- `tools/ci.sh` runs the check, and `CLAUDE.md` names it.

No file of the library changes.

## What the check holds

Part 1 runs Python's client against the server, in cleartext and over TLS. Its eleven cases
open 25 tunnels.

- **Refused handshakes.** A GET that asks no upgrade gets 426. Version 8 gets 426 and
  `Sec-WebSocket-Version: 13` (RFC 6455 §4.2.2). A key that is not 16 bytes gets 400
  (§4.2.1). A path with no route gets 404.
- **The subprotocol and the extension.** The server selects `colibri.echo` from a list, and
  none when the client does not offer it. It agrees the library's default offer, which names
  `client_max_window_bits`. It declines `server_max_window_bits=10` and takes the next offer of
  the list (RFC 7692 §7.1.2.1). It answers `server_max_window_bits=15` with the same
  parameter.
- **Echoes.** Text and binary messages of 0, 1, 63, 64, 125, 126, 127, 4,096, 4,097, 65,535,
  65,536 and 70,000 bytes, a text of characters of two, three and four bytes, and 70,000
  random bytes, each with the extension and without it.
- **Fragments.** A text whose frames cut two characters, with a frame of no payload, and a
  binary message of 70,000 bytes in four frames (RFC 6455 §5.4).
- **Pings.** The client's Pings of 0, 7 and 125 bytes each get a Pong with their payload
  (§5.5.3). The library answers the route's Ping, and the route reads the Pong.
- **Closes.** The server returns the client's status code 4000 (§5.5.1), and the client reads
  the server's 1001 with its reason.
- **Failures.** A text that is not UTF-8 gets 1007, as it is and compressed, and so does a
  text whose last character is cut (§8.1). A message of 70,001 bytes, and one that
  decompresses to 280,000 bytes, get 1009. A frame with no mask gets 1002 (§5.1). A Close
  frame with the status code 1005 gets 1002 (§7.4.1).
- **Load.** 200 messages written before the client reads an echo, and four tunnels at once
  with 50 compressed messages each.

The server's log must then hold one line for each tunnel, with the close that the case
expects, and no error of a route.

Part 2 runs the client against Python's server, in cleartext and over TLS. The client's report
and the server's line must be the ones that the script names.

- **permessage-deflate as the library agrees it.** Python's server answers colibri's offer
  with `server_max_window_bits=12`, which the offer did not name. RFC 7692 §7.1.2.1 allows
  that, and the client's decoder then refuses a distance past 4,096 bytes. The server reads 8
  messages and the close 1000 with the reason `done`.
- **No extension and no subprotocol.** The same steps with no compression.
- **A window of 10 bits.** The server names `server_max_window_bits=10`.
- **The server closes first**, with 1001 and a reason, which the client answers.
- **A frame with a mask**, in cleartext. The client fails the connection with `FrameMasked`,
  exits 1, and the server reads a Close frame with the status code 1002 (RFC 6455 §5.1).

## What the check found

No rule of the library failed against the peer. Three things showed while the check was built.

- The first form of the test client's loop ended its run at the pool's `closed` event. Its
  socket then closed before the Close frame of a failed connection went out, and Python read
  no status code. The loop now turns until the socket is idle. The pool's event order is as
  step 124 states it: `send_stream` holds bytes after `closed`.
- Python's server agrees a window that colibri's offer did not ask. The unit tests of step
  122 held that path, and the check now holds it against a peer.
- A tunnel that the server fails closes at once after its Close frame: the engine closes the
  socket, and does not wait for the client's bytes as decision 160 does for a response that
  ends a request early. On the loopback device, 300 messages past the bound each read 1009.
  Over a network, a client that still writes may read a reset before the Close frame. RFC
  6455 §7.1.1 gives the shutdown that avoids it as an example. This step does not change the
  engine.

## What the check does not hold

- Context takeover. colibri agrees none (decision 191), and the peer follows.
- A client's offer with a smaller window, since colibri's client offers none.
- Frames that the library does not write, past the three that the script writes itself:
  reserved bits, unknown opcodes and control frames in fragments. The hostile check of step
  122 holds those.
- A tunnel through h2 or h3 (decision 19).

## Checks met

Run on x86-64 Linux, Zig 0.16.0, Python 3.13 and websockets 17.4, on 2026-12-19.

- `tools/websocket_interop.sh`: "every WebSocket check passed". In cleartext and over TLS,
  Python's client's eleven cases hold, and the server's log holds each of the 25 tunnels. In
  each of the nine runs of part 2, the client's report and Python's server's line are the ones
  that the script names.
- The script 30 times one after another, and 20 times with four copies at once, before the
  case of the cut character joined: no run failed. Each peer binds port 0.
- 300 messages past the bound, of 70,001 bytes, 1 MiB and 16 MiB: Python's client read the
  status code 1009 for each one.
- `zig build test-testing-client`: the options' test holds `--websocket` to `--h11`, one
  connection and no plan.
- `zig build test` passes.
- Not run: `tools/ci.sh`, the other interop scripts, and `zig build sim -- --hostile-from`.

Mutations of the library and of the two endpoints, each measured against
`tools/websocket_interop.sh`. Each one below is CAUGHT.

| Mutation | What fails |
| --- | --- |
| The accept hashes another GUID | Python's client refuses the Sec-WebSocket-Accept |
| A server takes a frame with no mask | Failures: no Close frame with 1002 |
| A client takes a frame with a mask | Part 2: no `FrameMasked`, and Python's server reads no 1002 |
| A text message's bytes are not checked as UTF-8 | Failures: no 1007 |
| A text message may end inside a character | Failures: no 1007 |
| Decompressed bytes may pass the bound | Failures: no 1009, and the route halts at its message's bound |
| A 16-bit payload length goes out least significant byte first | Echoes: an echo does not arrive |
| A Pong carries no payload | Pings: Python's Ping gets no Pong that it knows |
| A Ping gets no Pong | Pings: Python's Ping gets no Pong |
| The Close frame that answers names no status code | Python's client reads 1005, not 1000 |
| A later fragment of a binary message carries the binary opcode | Python's client: "expected a continuation frame" |
| Each frame of a compressed message sets RSV1 | Python's client: "RSV1 bit set in continuation frame" |
| A frame's payload is not masked with its key | Part 2: Python's server reads other bytes, and closes with 1007 |
| A payload's piece is unmasked from the key's first byte | Echoes: the echo of 4,097 bytes differs |
| The 101 does not name `server_max_window_bits` back | Python's client refuses the extension's response |
| A server takes an offer of a window under 15 bits | Python's client refuses the response, which names 15 bits |
| A client reads no subprotocol from the 101 | Part 2: the report's `subprotocol` |
| The route's timer writes no Ping | Pings: `GET /ping` sends no message |
| The route selects no subprotocol | Python's client reads no subprotocol |
| The 101 carries the accept of part of the key | Python's client refuses the Sec-WebSocket-Accept |
| The client's report passes a tunnel that failed | Part 2: the client exits 0 at the frame with a mask |
| The client offers another extension | Part 2: the report's `deflate` |

The first run of "a text message may end inside a character" was NOT CAUGHT: no case sent such a
text. The case of the cut character is the test that was missing, and the mutation is CAUGHT
with it.

Two mutations are NOT CAUGHT by the script, and each is CAUGHT by `zig build test-websocket`.
An honest peer cannot show either one.

- A frame's header may state a message past the bound. The connection checks the bound again
  as the payload arrives, so the peer reads the same 1009.
- A client's decoder keeps a window of 15 bits. Python's server sends no distance past the
  window that it agreed.

Four mutations did not compile, and count as neither. Four of the mutations above replace them:
the byte order of the 16-bit length, the opcode of a binary message's later fragment, the
offer of a window under 15 bits, and the accept of part of the key.
