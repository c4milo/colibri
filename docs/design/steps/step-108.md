# Design §8 step 108: the engine hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 105 to 107 gave the h2, QUIC and h3 connections a check whose driver is the peer and the
program at once
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). `server.Engine`
holds state of its own above its connections: slots, request tables and deadlines. This step adds
the same check for it.

## Goal

A check that calls one `server.Engine` as its peers and as its program at once, in an order a
seed draws, and requires each call to return.

## What the check is

`src/sim/engine_hostile_check.zig` runs each seed's plan twice, and the two runs must do the same
(invariant 6). The engine holds 3 TCP connections in cleartext, and 5 peers ask for them. A seed
takes 2,048 steps, and has one of three shapes:

- **hostile**: peers and program as below.
- **timed**: the same, with steps of up to a minute, so deadlines fire.
- **honest**: no peer sends a false value or closes early. A connection that fails there, or a
  request that ends for a reason other than the program's `cancel`, is the violation
  `HonestFailed`.

- **The peers** (`engine_hostile_peer.zig`, `engine_hostile_peer_h11.zig`,
  `engine_hostile_peer_h2.zig`) speak h11 or h2. Each sends request heads, body pieces and ends,
  pipelined h11 requests and many h2 streams, with one value in 32 false. A peer closes its
  socket at any point, reads nothing for many steps, and connects again at once, so a slot gets
  a new connection while the program holds ids of the old one.
- **The program** (`engine_hostile_program.zig`, `engine_hostile_program_stale.zig`) keeps each
  call's contract, and chooses only the order. It answers a request at once, late, twice or
  never. It calls by an id whose request ended or whose slot has a new connection. It takes the
  engine's output as a copy or in place, into rooms of several sizes, or not at all. It cancels,
  closes, gives the engine an instant at or long after its deadline, and calls on after
  `shutdown`.

The check (`engine_hostile_events.zig`, `engine_hostile_world.zig`) requires more than a return
of each call. `receive` consumes no more than it was given. No write passes its room. No event
names a request or a connection that ended. `ended` follows each `finished` of its connection. A
call by a stale id returns `error.RequestUnknown`. `deadline_ns` is the least deadline of the
connections (invariant 31).

## Public names

None. The check calls `server.Engine`'s public functions, and reads `engine.state.deadline_of`
for invariant 31.

## What it found

Two halts, each from an order of the program's calls on an h11 connection or on a socket. Both
are fixed in this step.

- **A refused `respond` changed what the first head said.** `write_head` stored the call's
  `request_body` in the h11 session before h11 checked the call. A program sent a final head
  with `.keep_reading`, then a second `respond` with `.discard`, which h11 refused, and then
  ended the response while a request body was open. `start_discard` halted on its assertion,
  seed `0x25`. A `respond` that writes nothing now leaves the session as it was.
- **`send_stream` between `output_stream` and `sent_stream`.** The comment on `output_stream`
  says the engine takes no `send_stream` of the connection until `sent_stream`. The call halted
  at `assert(connection.in_flight_len == 0)` in `send_bytes`, seed `0x3`. It now returns 0.

## What it does not cover

- TLS, QUIC and h3, content codings and the router.
- The bytes the engine writes, which the driver does not parse. So an h2 peer answers no PING
  and no window update, and sends at most 65,535 bytes of DATA on a connection.
- A handle whose slot is past the engine's, which `Slots.resolve` asserts.
- `sent_stream` with more bytes than `output_stream` returned, or twice for one send.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --engine-hostile-check` over seeds 0 to 255: no halt and no violation. 643
  engines started. They accepted 9,820 connections and refused 50,973, and 7,930 slots took a new
  connection. The engines reported 45,107 events and 9,323 requests. The program made 94,450
  calls, and 15,314 named an id that ended. The census CRC-32 is `0xd6ae03e5`.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- Before the two fixes, with neither order in the program: `zig build sim -Drelease --
  --engine-hostile-check 4096` ran with no halt and no violation.

Mutations, each against `zig build sim -- --engine-hostile-check`:

| Mutation | Result |
| --- | --- |
| Delete the return for a cancelled entry in `State.open_slot` | CAUGHT, seed `0x0`: `StaleCallTaken` |
| Delete the generation check in `Slots.resolve` | CAUGHT, seed `0x0`: `EndedWhileOpen` |
| Delete the return for a closed socket in `take_stream` | CAUGHT, seed `0x4`: `DroppedNotConsumed` |
| Delete the return for a closed socket in `send_stream` | NOT CAUGHT: a connection whose socket closed had no byte to send in any seed |
| Delete the line that restores the session in `write_head` | CAUGHT: the assertion in `start_discard` |
| Delete the return for bytes in flight in `send_stream` | CAUGHT: the assertion in `send_bytes` |
