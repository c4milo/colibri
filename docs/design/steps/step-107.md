# Design §8 step 107: the h3 hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 105 and 106 gave `h2` and `quic` a check whose driver is the connection's peer and its
program at once
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). This step adds
the same check for `h3.Connection`.

## Goal

A check that calls one `h3.Connection`, over a QUIC connection, as its peer and as its program at
once, in an order a seed draws, and requires each call to return.

## What the check is

`src/sim/h3_hostile_check.zig` runs each seed's plan twice, and the two runs must do the same
(invariant 6). A plan is a role, client or server, and one of three shapes:

- **busy**: the program sends colibri's datagrams at some of its steps.
- **stalled**: the program sends none.
- **deaf**: the peer reads no stream.

Two QUIC endpoints over the null suite carry the streams, and each datagram arrives in order and
at once. The QUIC layer of the peer is honest. Its h3 layer is the driver's.

- **The peer** (`h3_hostile_peer.zig`, `h3_hostile_peer_message.zig`,
  `h3_hostile_peer_qpack.zig`) writes bytes of its own on each stream. It opens the control
  stream and the two QPACK streams, some of them twice or with a wrong type. It sends SETTINGS,
  GOAWAY, MAX_PUSH_ID and CANCEL_PUSH. It sends requests and responses whose field sections are
  static or name entries of the dynamic table, some before their insert arrives. It sends DATA
  frames whose stated length is true or false, cuts a frame at any byte, ends a stream inside a
  frame, and resets any stream. Each connection draws how often a value is false: one in 32, in
  256 or in 2,048.
- **The program** (`h3_hostile_program.zig`) keeps each call's contract, and chooses only the
  order. It calls `receive`, the four write calls, `peek_data`, `release_data`, `cancel`,
  `stop_reading`, `shutdown` and `fail`, on a stream the driver knows or on one it does not, and
  on a connection that failed.

A halt inside colibri stops the run, so `zig build sim -- --h3-hostile-check` prints each seed
before it runs it.

## Public names

None. The check calls `h3.Connection`'s and `quic.Connection`'s public functions.

## What it found

One halt, from an order of the program's calls. It is fixed in this step.

- **`stop_reading` on a stream that holds content.** A client's program got a `data_available`
  event, called `stop_reading` on the stream, and then called `release_data` with the length the
  event reported. `stop_reading` set `data_left` to 0 and kept `held_len`, so `release_data`
  subtracted the length from 0. Seed `0xb` halted on the integer overflow. `stop_reading` now
  holds no content, and a `release_data` that follows takes none.

One thing it found is no halt. A caller that grants its peer more streams than the QUIC stream
table holds gets `error.Internal` for a stream inside the grant. The driver grants at most
`request_streams_max` request streams.

## What it does not cover

- A datagram that is lost or out of order, and a hostile QUIC layer, which step 106 covers.
- A field section in Huffman code from the peer, and a dynamic table past 64 inserts.
- A program that states a DATA length and supplies other bytes.
- Server push, which colibri never allows.
- `release_data` twice for one event.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --h3-hostile-check` over seeds 0 to 255: no halt and no violation. 1,744
  connections started, 847 failed and 650 closed. The peer made 146,962 writes, and colibri
  reported 58,919 events. The program made 78,398 calls that can refuse, and 30,903 refused. The
  census CRC-32 is `0x74abba36`.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- Before the fix, with that one order left out of the program: `zig build sim -Drelease --
  --h3-hostile-check 4096` ran with no halt and no violation.

Mutations, each against `zig build sim -- --h3-hostile-check`:

| Mutation | Result |
| --- | --- |
| Undo the fix `50ac484`, a stream that ends inside a DATA frame while its content is held | CAUGHT, seed `0xb7`: the assertion in `release_data` |
| Delete the refusal of a frame after the trailers in `check_sequence` | CAUGHT, seed `0x2`: `unreachable` in `on_section` |
| Delete the line that drops the hold in `stop_reading` | CAUGHT, seed `0xb`: integer overflow in `release_data` |
