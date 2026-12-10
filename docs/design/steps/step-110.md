# Design §8 step 110: the pool hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 105 to 109 gave each connection type and `server.Engine` a check whose driver is the peer
and the program at once
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)).
`client.ConnectionPool` holds state of its own above its connections: TCP slots, a table of
exchanges, h11 drops and its shutdown. This step adds the same check for it, the last one that
decision 187 left open.

## Goal

A check that calls one `client.ConnectionPool` as its servers and as its program at once, in an
order a seed draws, and requires each call to return.

## What the check is

`src/sim/pool_hostile_check.zig` runs each seed's plan twice, and the two runs must do the same
(invariant 6). The pool speaks h11 or h2 over TCP in cleartext. A seed takes 2,048 steps. Once
the pool reported `closed`, or a while after `shutdown`, a new pool starts in the same storage.
A seed has one of three shapes:

- **hostile**: servers and program as below.
- **timed**: the same, with steps of up to a minute, so deadlines pass.
- **honest**: no server sends a false value, refuses a connect or closes, and no deadline
  passes. Each exchange that a server answered must end with that response, byte for byte.

- **The servers** (`pool_hostile_peer.zig`, `pool_hostile_peer_h11.zig`,
  `pool_hostile_peer_h2.zig`) accept or refuse each connect, and answer in h11 or h2. One value
  in 32 is false: a status line of another shape, a false Content-Length or chunk size, a
  response that no request asked for, a frame on a stream that is unknown or closed, a GOAWAY, a
  RST_STREAM and a WINDOW_UPDATE of 0 or past the limit. A server delivers its bytes in pieces
  of any length, closes its socket at any step, and reads nothing for many steps.
- **The program** (`pool_hostile_program.zig`, `pool_hostile_program_request.zig`) keeps the
  contract that each call's doc comment states, and chooses the order and the values. It starts
  exchanges, writes body pieces of any length, and cancels at any point. It calls by ids and
  handles that ended. It releases a response's piece when none is reported. It takes the pool's
  output into rooms of several lengths, or not at all. It passes instants at and long past the
  pool's deadline, and calls on after `shutdown`.

The check (`pool_hostile_events.zig`, `pool_hostile_ledger.zig`) requires more than a return of
each call. No write passes its room, and no `receive` consumes past its input. No event names a
connection or an exchange that ended. Each exchange ends at most once. Each refusal is the one
that the call's documentation states.

## Public names

None. The check calls `client.ConnectionPool`'s public functions. Its servers read which
requests the pool sent from the pool's own fields.

## What it found

One call that halted in three ways. `release_body` gives back the piece of a streamed response
that a `body` event reported. Its doc comment said that an id the pool does not hold changes
nothing, and said nothing of a call with no piece reported. Such a call halted:

- for an exchange whose response is not streamed, at the assertion in `pool_calls.release_body`,
  seed `0x0`;
- for an exchange that no connection carries yet, at the same assertion, seed `0x5`;
- for an exchange with no piece reported, or released twice, at the assertion in
  `response_write.release_piece`, seed `0x0`.

Each such call now changes nothing, over TCP and over QUIC, and the doc comment says so.

## What it does not cover

- TLS, QUIC, h3, session tickets, Alt-Svc and content codings.
- The bytes the pool writes, which no server parses.
- An h2 request body past the first window: the servers read no WINDOW_UPDATE.
- That each exchange ends. The check requires that none ends twice.
- A handle or an id that the pool never gave, and each call that a doc comment forbids: a
  second `init` on a pool with an open transport, `request` after `shutdown`, and `write_body`
  for a request that is not streamed.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --pool-hostile-check` over seeds 0 to 255: no halt and no violation. 153
  seeds were hostile, 46 timed and 57 honest. 783 pools started. The pool opened 4,294
  connections, and 2,988 took a slot that a connection before held. The program started 12,398
  exchanges and cancelled 2,642. 7,968 ended: 3,388 with a response and 4,580 with a failure.
  The servers sent 2,010 false values. The program made 43,952 calls that can refuse, 28,406
  refused, and 18,213 named an id or a handle that ended. The census CRC-32 is `0x534d2aad`.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- Before the fix, with no release of an unreported piece in the program: `zig build sim
  -Drelease -- --pool-hostile-check 4096` ran with no halt and no violation.

- After the fixes of steps 105 to 110: `zig build sim -Drelease -- --<check>-hostile-check 4096`
  for each of `h2`, `quic`, `h3`, `engine`, `h11` and `pool` ran with no halt and no violation.

Mutations of the fix, each against `zig build test-client`:

| Mutation | Result |
| --- | --- |
| Delete the streamed clause of the return in `pool_calls.release_body` | CAUGHT |
| Delete the carried clause of the same return | CAUGHT |
| Delete the return for no piece reported in `connection_body.release` | CAUGHT |
| Delete the same return in `quic_connection_h3.release_body` | CAUGHT |

Mutations of older code, each against `zig build sim -- --pool-hostile-check`:

| Mutation | Result |
| --- | --- |
| Delete the generation check in `pool_handle.resolve` | CAUGHT, seed `0x0`: `ResultWrong` |
| Delete `link.gone = true` in `pool_calls.transport_closed` | CAUGHT, seed `0x0`: `EventUnknownConnection` |
| Delete the copy in `response_write.append_body` | CAUGHT, seed `0x7`: `HonestResponseWrong` |
| Delete the `BodyEnded` refusal in `pool_calls.write_body` | CAUGHT, seed `0x1`: an assertion in `slots.zig` |
| Delete the return before `closed` in `pool_events` | CAUGHT, seed `0x0`: an assertion in `pool_events.zig` |
