# Design §8 step 160: a `colibri.Client` sends and reads a body in pieces, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 208](../../decisions/0208-a-client-sends-and-reads-a-body-in-pieces.md). It adds four public
names: `Client.write_body`, `Client.release_body`, `ConnectionPool.holds_body` and `ConnectionPool.transport_failed`. A
program that keeps a two-way gRPC call open on its own Rotor reactor needs the first two, and `colibri.Client` the
others. Each program still builds. One that drives a pool itself calls `transport_failed` for an error, or a body cut in
cleartext can end `response` as before.

The tests of `client.zig` moved to `client_test.zig`, because the file reached 500 lines.

## Tests

`src/colibri/rotor_host_attached_streams_test.zig` runs a client and a server on one reactor:

- The program sends three messages in turn on one exchange, over h11, h2 and h3. h2 runs in cleartext and over
  TLS. It sends each one between two ticks, once the echo of the one before arrived.
- The program holds each piece of an echo, and gives it back between two ticks. The next piece then comes.
- A `cancel` with a piece held keeps the connection, over h11 and h2. The rest of the echo is read and dropped.
- `shutdown` waits for an open exchange until the program cancels it.
- `write_body` returns what the pool refuses.
- Each of the three handler functions makes a host turn again at once.
- The server answers with twice the pieces that one turn handles, and closes. Each byte arrives, in cleartext and over
  TLS.

`src/colibri/fake_host_client_streams_test.zig` is the host of a client itself:

- The server's close waits behind a body with no stated length. The program holds each piece until the client is idle,
  and still gets each byte.
- After a `cancel` with a piece held, the client reads the close. The response has a length, so only the socket's
  next receive can bring it.
- A send fails after the program released a piece. The rest of the body waits in the client, waits at the server, or
  came in the same batch. Each time the exchange ends `closed`. It ends so when a receive fails too.
- An empty last piece of a request brings `on_body_taken` with no event of the socket.

`src/client/connection/connection_body_close_test.zig` closes a connection at each point of a body with no stated length
(decision 208 choice 5):

- In cleartext, a close with a piece held, or with bytes unread after a release, ends the exchange `closed`. A close
  after each byte was read ends it `response`, and a failure ends it `closed`.
- A failure leaves a response with a stated length whole, once each byte of it was read.
- Over TLS, the `close_notify` comes in one input with the body, of one piece and of seven. Each piece arrives, and the
  exchange ends `response`. A transport that ends while opened bytes wait ends it `closed`.

A tunnel over TLS whose `close_notify` comes while the program holds a piece ends whole
(`connection_tunnel_test.zig`).

`zig build colibri-loop-check` requires both halts of decision 208 choice 3.

Mutations, each run against `zig build test-colibri test-client`:

| Mutation | Result |
| --- | --- |
| `release_body` steps no socket | CAUGHT |
| `cancel` steps no socket | CAUGHT |
| `release_body` asks for no turn | CAUGHT |
| `write_body` asks for no turn | CAUGHT |
| `on_body` leaves `handler_ran` clear | CAUGHT |
| `on_body_taken` leaves `handler_ran` clear | CAUGHT |
| `resume_reading` marks sockets that are not live | NOT CAUGHT: `serve_slot` passes over them, so nothing changes |
| `may_receive` does not ask `holds_body` | CAUGHT |
| `may_receive` does not ask `pending_sockets.waits` | CAUGHT |
| `resume_reading` marks only sockets with unread bytes | CAUGHT |
| `has_unreported_end` does not look at `body_taken_unreported` | CAUGHT |
| h11's `transport_closed` does not ask `holding_body` | CAUGHT |
| h11's `transport_closed` does not ask for unread bytes | CAUGHT |
| h11's `transport_closed` ignores the server's `close_notify` while a piece is held | CAUGHT |
| `holds_body` always returns false | CAUGHT |
| `transport_failed` ends no body, or no tunnel | CAUGHT |
| `transport_failed` ends a response with a stated length too | CAUGHT |
| `client_tcp.complete` calls `transport_closed` for each end, or for a receive that failed | CAUGHT |

The fault checks of the pool and of the secure pool ask `holds_body` too. Once `receive` reports nothing more, a
connection holds a piece only while the program does. The QUIC connection never holds one. Each check also requires that
some connection held one, and every second cut of a connection is a `transport_failed`. The checksum of
`--pool-hostile-check` moved to `0x0aef437e`. With h11's end of a body as it was, the same seeds give the old one,
`0x91faffca`, so nothing else moved it. The secure check keeps its checksum.
