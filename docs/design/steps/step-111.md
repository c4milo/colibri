# Design §8 step 111: the pool secure hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Step 110 gave `client.ConnectionPool` a check whose driver is the servers and the program at
once ([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). That
check runs the pool over TCP in cleartext alone. The pool holds more state over TLS and QUIC:
a handshake on each connection, the choice between the two transports, the fallback delay, what
Alt-Svc and an HTTPS record said, and session tickets. This step adds the same check for those
paths.

## Goal

A check that calls one `client.ConnectionPool` over TLS on TCP and over QUIC, as its servers
and as its program at once, in an order a seed draws, and requires each call to return.

## What the check is

`src/sim/pool_secure_hostile_check.zig` runs each seed's plan twice, and the two runs must do
the same (invariant 6). The pool and each server run chapulin under the test identity of
`src/sim/client_trace_identity.zig`, and each draws from a source the seed starts. A seed takes
3,072 steps. Once the pool reported `closed`, or a while after `shutdown`, a new pool starts in
the same storage, and it may offer a ticket that a pool before it took.

A seed has one of three shapes, as in step 110: **hostile**, **timed** and **honest**. In an
honest seed no server sends a false value, fails a handshake or closes early, and each exchange
that a server answered must end with that response, byte for byte. A seed also has one of three
sets of paths:

- **tcp**: the pool offers h11, h2 or both over TLS, and ALPN selects.
- **quic**: the pool offers h3 alone.
- **both**: the pool offers h3 and a TCP version. `Protocols.prefer`, the fallback delay, an
  HTTPS record and an Alt-Svc alternative say which transport opens first and which one follows.

The drivers:

- **The TCP servers** (`pool_secure_hostile_tcp.zig`) are `tls.record.Server` sessions under
  the h11 and h2 servers of step 110. A server draws the ALPN names it takes: h2 and h11 in either order, h2
  alone, a name the pool did not offer alone, or none. It issues tickets or not. It seals what the server under it writes into
  records of 1 byte to 16,384, and the program passes the pool the sealed bytes in pieces of
  any length. A hostile server also stalls its handshake, fails it with an alert, sends an alert
  with no protection, changes one sealed byte, sends bytes that are no record, sends
  close_notify at any point and bytes after it, sends an empty record, and reads nothing.
  A TCP response may name h3 in Alt-Svc.
- **The QUIC server** (`pool_secure_hostile_quic.zig`, `pool_secure_hostile_quic_reply.zig`) is
  a `quic.Connection` with `tls.quic.Server` and an `h3.Connection`. The program gives each
  datagram one of nine fates: whole, lost, twice, late, cut, empty, one byte changed, padded,
  and from another address. A hostile server grants small flow limits or few streams, hears
  nothing or only the handshake, writes nothing, resets and stops streams, sends GOAWAY, and
  closes with a transport or an application error at any point. One h3 response in 32 holds a
  false value: a changed bit, a Content-Length longer than the content, DATA before HEADERS, a
  frame type that RFC 9114 §7.2.8 reserves, a stream that ends inside a frame, one that never
  ends, or a content longer than each room the program gives.
- **The program** (`pool_secure_hostile_program.zig`, with the requests of step 110's program)
  keeps the contract that each call's doc comment states. It takes records and datagrams into
  rooms of several lengths, or not at all. It refuses a connect, waits before `start_tcp` and
  `start_quic`, and closes a transport at any step. It offers a ticket for the wrong transport
  and one with a false age. It gives `values` again with another record or alternative. It
  passes instants at and long past the pool's deadline, which holds the fallback delay. It calls
  by ids and handles that ended, gives a stream's bytes for the QUIC handle and a datagram with
  no QUIC connection, and calls on after `shutdown`.

The check (`pool_secure_hostile_events.zig`, `pool_secure_hostile_ledger.zig`, and the
exchange rules of `pool_hostile_events.zig`) requires more than a return of each call. No write
passes its room, and no `receive` consumes past its input. No event names a connection or an
exchange that ended. Each exchange ends at most once. An `open` names a transport the pool
offers, an address the program gave, and the port that the record, the alternative or the
origin gives. A `connected` names the version the server selected. A ticket is taken once. In
an honest seed no handshake fails and no record is refused.

## Public names

None. The check calls `client.ConnectionPool`'s public functions. Step 110's servers and its
exchange rules now take the world as `anytype`, so both checks call them, and step 110's census
CRC-32 does not change.

## What it found

Two things, each fixed in the commit before this step's.

A halt. `ConnectionPool.send_stream` said that it returns 0 for a handle that names no running
connection. For a handle that named the QUIC connection it halted, at the assertion
`transport_of(pool, slot) == .tcp` in `pool_calls.send_stream`:

- after `start_quic`, with the handle of that `open`, first in seed `0x1`;
- after `transport_closed` for that handle, before the next `receive`, first in seed `0xe8`.

`receive` with a stream's bytes for the same handle consumes them and reports nothing, and a
program may keep one loop for each handle that an `open` named. So `send_stream` now returns 0
for that handle and writes no byte. Its doc comment says so.

A `close` for a connection that the program reported closed. The pool had a `close` to report for
two TCP connections, and `receive` reported the first. The program closed the socket of the
second itself and called `transport_closed`, which changed nothing, since the link was closed. A
later `receive` reported `close` for that handle. No call halted. Seed `0xc92` gave it, and no
seed under 4,096 before it. `transport_closed` now clears the `close` that the pool has not
reported for the handle it names (`pool_handle.unreported_close_link`), and its doc comment says
so.

While it was built, the driver left the first call out and took the second event, each behind
a switch. Both switches are removed.

## What it does not cover

- A record or a packet that the driver forges with the keys. The servers damage sealed bytes,
  and the pool must refuse them.
- A ticket at a time of the server's choice: chapulin issues tickets as its handshake ends.
- A server that selects an ALPN name the pool did not offer: chapulin's server selects from the
  client's offer alone, so a server selects a name the pool offered, selects none, or fails.
- The bytes the pool writes over h11 and h2, which no server parses. The h3 server reads each
  request, and answers one whose message ended.
- Key update, migration, Retry, 0-RTT, a version negotiation and content codings.
- That each exchange ends. The check requires that none ends twice.
- A handle or an id that the pool never gave, and each call that a doc comment forbids.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --pool-secure-hostile-check` over seeds 0 to 255: no
  halt and no violation. 153 seeds were hostile, 46 timed and 57 honest. 86 ran TCP, 91 QUIC
  and 79 both. 992 pools started. The pool opened 4,377 connections, 1,825 of them over
  QUIC, and both transports were open at once 261 times. 972 TLS handshakes and 439 QUIC
  handshakes completed on the server, 72 failed and 378 stalled. The pool reported
  `connected` 604 times for h11, 497 for h2 and 635 for h3. It took 700 tickets, and
  132 sessions resumed. 12,452 exchanges ended: 1,885 with a response and 10,567 with a
  failure. The servers sent 726 false values and damaged the sealed bytes 1,017 times, and
  620 datagrams were lost or changed. The program made 57,024 calls that can refuse, and
  36,160 refused. The census CRC-32 is `0xd7a9dcc7`.
- `zig build sim -Drelease -- --pool-secure-hostile-check 4096`: no halt and no violation. Its
  first 256 seeds give the same CRC-32.
- With each fix taken out, seed `0x1` halts in `send_stream` and seed `0xc92` fails with
  `EventUnknownConnection`.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- `zig build sim -- --pool-hostile-check` gives `0x534d2aad`, as before this step.

Mutations of older code, each against `zig build sim -- --pool-secure-hostile-check`:

| Mutation | Result |
| --- | --- |
| `connection_tls.protocol_of` gives h11 for the ALPN name `h2` | CAUGHT, seed `0xe`: `HonestExchangeFailed` |
| Delete the wipe in `Connection.take_ticket` | CAUGHT, seed `0x0`: `TicketWrong` |
| `pool_links.port_of` gives the origin's port for a fresh alternative | CAUGHT, seed `0x1`: `OpenWrong` |
| Delete the running clause of `pool_calls.send_datagram` | CAUGHT, seed `0x0`: a halt, "switch on corrupt value" |
| `pool_choice.after_quic` never opens TCP during QUIC's handshake | NOT CAUGHT by a rule: the census CRC-32 alone differs |

No rule of the check says that TCP opens once the fallback delay passes, so the last mutation
changes the census alone. `src/client/pool/pool_quic_test.zig` holds that rule's unit tests.

Mutations of the two fixes, each against `zig build test-client`
(`src/client/pool/pool_quic_handle_test.zig`):

| Mutation | Result |
| --- | --- |
| `send_stream` asserts a TCP slot again | CAUGHT: a halt |
| `transport_closed` clears no unreported `close` | CAUGHT |
| `unreported_close_link` compares no generation | CAUGHT |
