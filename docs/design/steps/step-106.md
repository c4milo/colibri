# Design §8 step 106: the QUIC hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Step 105 gave `h2` a check whose driver is the connection's peer and its program at once
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). This step adds
the same check for `quic.Connection`.

## Goal

A check that calls one `quic.Connection` as its peer and as its program at once, in an order a
seed draws, and requires each call to return.

## What the check is

`src/sim/quic_hostile_check.zig` runs each seed's plan twice, and the two runs must do the same
(invariant 6). A plan is a role, client or server, and one of three shapes:

- **busy**: the program asks for datagrams at some of its steps.
- **stalled**: the program asks for none, so each table and queue of what colibri has to send fills.
- **honest**, one seed in 4: the peer sends no false value, and an error from `receive` is the
  violation `HonestPeerRefused`. This shape shows that the driver's honest values are honest.

Each connection starts with a handshake against an honest endpoint over the null suite. One
connection in 8 stops inside it. After the handshake the honest endpoint sends nothing, and the
driver seals each packet itself (`quic_hostile_forge.zig`), with the keys of the null suite and
the packet numbers that follow the honest endpoint's. So no packet number collides.

- **The peer** (`quic_hostile_peer.zig`, `quic_hostile_peer_streams.zig`) sends well-formed
  frames. Most values are an honest peer's, and one in 32 is false. The frames are ACK with ranges
  and ECN counts, STREAM, RESET_STREAM, STOP_SENDING, the MAX and BLOCKED frames,
  NEW_CONNECTION_ID, RETIRE_CONNECTION_ID, PATH_CHALLENGE, PATH_RESPONSE, NEW_TOKEN,
  HANDSHAKE_DONE, CRYPTO, CONNECTION_CLOSE and a packet sent twice. A datagram may come from a
  new address.
- **The program** (`quic_hostile_program.zig`, `quic_hostile_program_streams.zig`) keeps each
  call's contract, and chooses only the order. It calls `send` into a room of 0, 64, 1,200 or
  1,500 bytes, `on_instant`, `open_stream`, `supply`, `read`, `peek`, `consume`, the two calls
  that end a stream, `challenge_path`, the calls for connection IDs, a key update and `close`. It
  goes on calling a stream after a call reported the peer's reset, and a connection that closed.

A halt inside colibri stops the run, so `zig build sim -- --quic-hostile-check` prints each seed
before it runs it.

## Public names

None. The check calls `quic.Connection`'s public functions. It reads two fields,
`outgoing.supplied_end` and `receive_flow.consumed`, to keep the contracts of `supply` and
`consume`.

## What it found

Two halts, each from an order of the program's calls. Both are fixed in this step.

- **`send` into a short room.** The frames before the data filled the packet's payload to its
  last byte, and `write_crypto` asserts that its room holds a byte. Seed `0x1` halted, with a
  room of 64 bytes. `write_data` now writes no frame into no room. The check did not show whether
  a peer reaches the same state through the anti-amplification limit (RFC 9000 §8.1).
- **`consume` after a reset.** A program copied bytes with `peek`, the peer reset the stream, a
  call reported `StreamReset`, and the program then called `consume` with the length it copied.
  The reset had counted the stream's bytes as consumed, and `flow.Receiver.consume` asserts that
  no byte is counted twice. Seed `0xe` halted. A stream in "Reset Read" (RFC 9000 §3.2) is now
  `error.NotReadable` to `read`, `peek` and `consume`.

## What it does not cover

- Version Negotiation, Retry, 0-RTT and a stateless reset, and a hostile packet inside the
  handshake.
- A packet that fails authentication, and a frame that is not well-formed, which
  `quic_input_check.zig` draws.
- STREAM frames that give one offset two different bytes.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --quic-hostile-check` over seeds 0 to 255: no halt and no violation. 3,690
  connections started, and 3,635 completed their handshake. `receive` took 488,089 datagrams and
  refused 37,341. The program made 87,335 calls on streams and the connection, and 36,766 were
  refused. 37 calls of `consume` passed a length from before a reset. The census CRC-32 is
  `0x3f1666ec`.
- `zig build test-sim-run-quic` runs the same seeds and pins that CRC-32, in a module with no
  HTTP module in its graph (decision 5).
- Later on 2026-12-10, `queue_keep_alive` stopped asserting an active connection whose handshake
  completed: such a call now changes nothing, and its doc comment says so. The driver makes the
  call at any time since then, and the census CRC-32 over the same seeds is `0x574dc067`.
- Before the two fixes, with neither case in the program: seeds 0 to 4,095 ran with no halt.

Mutations, each against `zig build sim -- --quic-hostile-check`:

| Mutation | Result |
| --- | --- |
| Delete the refusal of a fallen ECN count (the fix `f640f94`) | CAUGHT, seed `0x0`: the assertion in `recovery_ecn.accept` |
| Delete the return for a full sent table in `room_on_path` (the fix `049a92b`) | CAUGHT, seed `0x7c`: `Full` unwrapped in `record_all` |
| Delete the return for no room in `write_data` | CAUGHT, seed `0x1`: the assertion in `write_crypto` |
| Delete the refusal of a stream in "Reset Read" in `readable` | CAUGHT, seed `0xe`: the assertion in `flow.Receiver.consume` |
