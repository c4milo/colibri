# Design §8 step 113: the engine secure hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Step 108 gave `server.Engine` a check whose driver is its peers and its program at once
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)), over TCP in
cleartext. An engine also serves h11 and h2 over TLS, and h3 over QUIC. This step adds the same
check for those paths.

## Goal

A check that calls one `server.Engine` over TLS and over QUIC as its peers and as its program at
once, in an order a seed draws. Each call must return, and the check must hold what step 108
holds.

## What the check is

`src/sim/engine_secure_hostile_check.zig` runs each seed's plan twice, and the two runs must do
the same (invariant 6). One engine holds 3 TCP connections and 2 QUIC connections. 5 TCP peers
and 3 QUIC peers ask for them. A seed takes 1,024 steps, and has one of step 108's three shapes:
hostile, timed and honest.

The engine runs chapulin, and so do the peers: an engine holds its own TLS sessions, so the null
providers of `src/sim/` do not fit it. Each session draws from a stream of the seed (decision
175), so a seed replays.

- **The TCP peers** (`engine_secure_hostile_stream.zig`, `engine_secure_hostile_session.zig`) are
  the peers of step 108 under a `tls.record.Client`. A peer seals what it wrote into records of
  lengths the seed draws, and the program passes them cut at any byte. A peer resumes with the
  ticket the peers hold, offers `h2`, `http/1.1` or no ALPN, and one connection in 8 is in
  cleartext. A peer that is not honest sends a close_notify and writes after it, sends an error
  alert, changes a bit of a record, and writes bytes that are no record.
- **The QUIC peers** (`engine_secure_hostile_packet.zig`, `engine_secure_hostile_datagram.zig`)
  each hold a `quic.Connection` and an `h3.Connection` of a client. A peer sends requests whole
  and in pieces, bytes that are no h3 frame, RESET_STREAM and STOP_SENDING, and closes. Its
  datagrams are lost, cut, changed, sent twice, or sent from a second port. Datagrams of no
  peer come too. A peer gives a credit of 16 bytes, reads nothing, acknowledges nothing or
  hears nothing, and a peer abandons its connection and starts another while the program holds
  the handle of the old one. The engine answers some lives with a Retry.
- **The program** is the program of step 108 (`engine_hostile_program.zig`), which now also
  names QUIC requests, and `engine_secure_hostile_program.zig`: `send_datagram` into rooms of
  several sizes, and calls by the handle of a QUIC connection that ended.

The check requires what step 108 requires of each call and each event. It also requires these:

- `send_datagram` writes inside its room, and names the address of a peer.
- The bytes `output_stream` returned are the same at their `sent_stream` (decision 176).
- `server_name` returns the name the peers send.
- In an honest seed no peer's TLS session and no peer's QUIC connection fails. The peers read
  each byte the engine writes, so a record the engine sealed wrongly is the violation
  `PeerSessionFailed`.

## Public names

None. The check calls `server.Engine`'s public functions.

## What it found

The check found eight orders of calls that halted the engine, and one that failed an honest
connection. Each was reproduced with the seed below, and this step fixes each one. The driver
now makes every call that it left out before.

| What halted or failed | First seed | Fix |
| --- | --- | --- |
| `send_stream`, `output_stream`, `sent_stream`, `transport_closed` and `receive` of stream bytes, each by the handle of a QUIC connection, halted at `assert(handle.slot < state.slots.tcp_count)` | `0x0` | `engine_state_tcp.zig`: each call returns as it does for a handle that names no connection. A QUIC connection has no socket of its own |
| A request stream that closed before `receive` read h3's event for the end of the request's content halted in `settle_one`, at `assert(!quic_body.waits(connection, record))` | `0x8` | `quic_connection_h3_settle.zig`: the wait for the content stops when the stream closes |
| A peer's STOP_SENDING that arrived before `receive` reported the request halted in `settle_one`, at `assert(record.finished)`, once the peer acknowledged the RESET_STREAM | `0x9c` | `quic_connection_h3_settle.zig`: `end_closed` ends the request as `cancelled` with `peer_reset`, and counts the reset (decision 110) |
| `cancel` of a response that held bytes past its stream's credit halted in `quic_sends.forget`, at `assert(!sends.may_meter.isSet(index))`, when the peer's acknowledgment of the reset came with no `receive` between | `0x17c` | `quic_sends.zig`: `forget` stops the entry's meter and clears its mark |
| No halt. An h11 connection over TLS that read no more dropped a part of a record, and opened the rest as a record. The engine sent an alert and dropped a response whose `finished` said `sent` | `0x40` | `connection_tls.zig`: `open_records` opens no record once the connection reads no input |

One halt was the driver's: decision 68 has a program pass Not-ECT while `Config.ecn` is false,
and the driver passed other values.

The builder of the check also named five contracts that `engine.zig` does not state. None
halts. They are open: `cancel` after the response's end, `sent_stream` after `close` with fewer
bytes than `output_stream` returned, `finished` with `sent` over TLS before the program took
the output, the least room of `send_datagram`, and `Datagram.ecn` with `Config.ecn` false,
which halts as decision 68 says.

## What it does not cover

- A peer's KeyUpdate over TLS: `tls.record.Client` starts none.
- The bytes of a response: a TCP peer counts the records it reads, and does not parse them.
- 0-RTT, the path a migration validates, content codings and the router.
- A handle whose slot is past the engine's, and `sent_stream` with more bytes than
  `output_stream` returned.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --engine-secure-hostile-check` over seeds 0 to 255: no halt and no
  violation. 153 seeds are hostile, 46 timed and 57 honest. 366 engines started. They accepted
  3,672 TCP connections, and the peers' TLS sessions completed 702 handshakes, 15 of them
  resumed. The peers started 3,590 QUIC connections, 365 completed their handshake, and the
  engines answered 937 with a Retry. The engines took 9,199 datagrams and wrote 7,349. They
  reported 13,286 events and 1,862 requests. The census CRC-32 is `0xd7cb1516`, and
  `zig build sim -Drelease` gives the same.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- `zig build sim -Drelease -- --engine-secure-hostile-check 4096`: no halt and no violation.
- Before each fix, the driver made the call of its row and the first seed of that row stopped
  at the assertion the row names, or with `PeerSessionFailed` for the last row.
- `zig build sim -- --engine-hostile-check`: the census CRC-32 of step 108 is still
  `0xd6ae03e5`.

Mutations of the fixes, each against `zig build test-server`:

| Mutation | Result |
| --- | --- |
| Delete the return for a QUIC connection's handle in `take_stream` | CAUGHT: the test of a TCP call by the handle of a QUIC connection halts |
| Delete it in `send_stream` | CAUGHT, the same test |
| Delete it in `output_stream` | CAUGHT, the same test |
| Delete it in `sent_stream` | CAUGHT, the same test |
| Delete it in `transport_closed` | CAUGHT, the same test |
| Delete `quic_body.remove` for a closed stream in `settle_one` | CAUGHT: `bodies.waiting` stays 1 |
| End a closed stream's unfinished response as `done` in `end_closed` | CAUGHT: the test of a STOP_SENDING before the request is read halts |
| Delete `count_peer_reset` in `end_closed` | CAUGHT: `peer_resets` stays 0 |
| Delete `may_meter.unset` in `forget` | CAUGHT: the test of a bound response whose stream closes between two receives halts |
| Stop `open_records` at `peer_closed` and `stopped` alone | CAUGHT: the connection's `ended` says `failed` |

Mutations of the engine, each against `zig build sim -- --engine-secure-hostile-check`, run
by the builder of the check before the fixes:

| Mutation | Result |
| --- | --- |
| Delete the line that gives the TLS session back in `end` of `engine_state_tcp.zig` | CAUGHT, seed `0x0`: `AcceptWrong` |
| Delete the line that lowers `records_len` in `take_output` | CAUGHT, seed `0x0`: the assertion in `unsent_bytes` |
| Delete `state.sendable.remove(slot)` in `end` of `engine_state_quic.zig` | CAUGHT, seed `0x0`: the assertion in `send_datagram` |
| Report `failed` for each QUIC connection that ends with no reason | NOT CAUGHT by a violation: no QUIC connection of an honest seed reached its `ended`. The census CRC-32 differs, so the pinned test fails |

## What it found on 2026-12-19

Step 125 added a call to the driver, which changed what each seed draws. Seed `0xb88` then
failed with `HonestFailed`, with no halt. The driver of this step reaches the failure in no
honest seed below 4,096, and in hostile seeds, so the census changes.

| What failed | Fix |
| --- | --- |
| The program shut down an h2 connection over TLS that held no request. The connection sealed its GOAWAY and its close_notify. It then read a frame that the peer sent before it read either, such as a SETTINGS frame, and queued the acknowledgment. chapulin seals nothing after the close_notify, so the seal failed, and `ended` said `failed` for a connection that closed in order. A frame that an earlier record left unread did the same | `connection_tls.zig`: `read` reads nothing once the close_notify is sealed (RFC 9846 §6.1). `connection_queries.zig`: `reads_no_input` then holds, so the engine drops the bytes |

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-19.

- `zig build sim -- --engine-secure-hostile-check` over seeds 0 to 255: no halt and no
  violation. The census CRC-32 changes from `0xfe80f632`, the value of step 123, to
  `0x02dbd529`, and `zig build sim -Drelease` gives the same.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- `zig build sim -Drelease -- --engine-secure-hostile-check 4096`: no halt and no violation.
- `zig build sim -- --engine-hostile-check`: the census CRC-32 of step 123 is still
  `0x0cceafba`. That check runs in cleartext.
- `bench/call/run_time.sh`, its `inside` half with no container, as step 123 ran it:
  `reads_no_input` reads one field more at each read, in cleartext too. `wrk` goes from 9,807
  instructions to 9,813, `get` from 11,977 to 11,983, and `post`, which reads twice, from 18,049
  to 18,061. They are a filter's numbers (decision 32), and the judge has not measured it.

Mutations of the fix, each against `zig build test-server`:

| Mutation | Result |
| --- | --- |
| Delete the test of `close_sent` in `reads_no_input` | CAUGHT: the engine leaves the frame's bytes with the program |
| Delete the test of `close_sent` in `read` | CAUGHT: `tls_failed` holds after the PING that an earlier record left |
