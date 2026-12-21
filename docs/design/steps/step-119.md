# Design §8 step 119: a long header's Length field holds the largest packet of its room, 2026-12-14

[Design §8, the build plan](../../design.md#8-build-plan)

A seed of the pool secure hostile check (step 111) halted inside `quic`. The fault is the
library's, in the packet builder. No public name changes.

- **What the run found.** `--hostile-from 0x6b1f1ba6` runs 4,096 seeds of each hostile check
  from the first seed of the nightly run of 2026-12-13. With step 118's fix, it ran past the h3
  check, and `--pool-secure-hostile-seed 0x6b1f1c5f` halted. `wire.varint.encode_with_len`
  asserts that a value fits the bytes its field has, and the Length of a Handshake packet did
  not. The nightly run stopped at step 118's seed, so it never ran this one.
- **The cause.**
  - `shape_of` in `packet_build.zig` chooses the width of the Length field before the payload
    is framed, from the largest Length the packet could carry (RFC 9000 §16 permits a longer
    encoding than the shortest).
  - It took that value as `output_len - overhead`: the room, less the header's other fields,
    the number and the tag. The Length counts the Packet Number and the Payload with its tag
    (§17.2). So the largest Length was 16 bytes or more above the value.
  - Where the value was 48 to 63, the field got one byte, which holds 63 at most. A payload of
    47 bytes then gave a Length of 64, and the assertion halted the process.
  - Such a room is 64 to 79 bytes more than the header's other fields and the number. For a
    Handshake packet between connection IDs of 8 bytes, that is 88 to 103 bytes.
- **Who gets such a room.**
  - A program that gives `send` a short buffer, as the driver of the seed does.
  - A datagram in which another packet left that many bytes (RFC 9000 §12.2).
  - A server whose anti-amplification allowance leaves that many bytes (§8).
    `datagram_ceiling` in `connection_send.zig` holds a datagram to the allowance, which is
    three times the bytes that arrived, less the bytes sent. So the client chooses the bytes
    left by the lengths of its own datagrams. The server reaches the limit when its handshake
    flight is longer than the allowance, 3,600 bytes or more.
  - In the third case a peer's input halts the process, with no authentication. INV-24
    forbids an assertion that a peer's input leads to.
- **The fix.** `shape_of` takes the largest Length as each byte of the room after the header's
  other fields and a Length of one byte: `output_len - (fixed - packet_number_len) - 1`. The
  width it gives holds each Length the packet can carry. A number that `widen_for_sample`
  widens goes with a payload under four bytes, whose Length is 20.
- **What the fix changes on the wire.** In a room where the old value was 63 at most and the
  new value is 64 or more, the Length takes two bytes where it took one, which §16 permits.
  Each other packet keeps its bytes. No seed of a pinned census sends such a packet, so each
  census stays, in Debug and in ReleaseSafe.
- **The checks.** Run on x86-64 Linux, Zig 0.16.0.
  - `packet_build_length_test.zig`, a new file, holds three tests. The first two build a
    Handshake packet and an Initial packet into each room of 24 to 160 bytes, and the peer
    reads each one back.
    - A flight longer than the room fills it, less one byte at most.
    - A flight of 56 bytes carries a Length that its field holds.
    - Between connection IDs of 4 bytes, a Handshake packet's Length takes one byte in a room
      of 79 bytes, the last whose packet it counts, and two bytes in a room of 80.
  - `connection_send_length_test.zig`, a new file, holds one test. A server gets one datagram
    of 1,200 to 1,264 bytes and has a flight of 6,000 bytes to send. It sends each datagram that its
    allowance holds, and a client reads each one. Before the fix, the server halted at its
    fourth datagram after a datagram of 1,227 bytes.
  - `pool_secure_hostile_check.zig` holds a test that runs the seed, which must end with no
    halt and no violation.
  - `zig build sim -Drelease -- --pool-secure-hostile-seed 0x6b1f1c5f` passes.
  - `zig build sim -Drelease -- --hostile-from 0x6b1f1ba6` passes: 8 checks, 4,096 seeds of
    each, no halt and no violation. So does `--hostile-from 0x6b203dee`, a seed from the clock.
  - In ReleaseSafe, each of the eight hostile checks gives its pinned census.
  - `zig build test-quic` passes 978 of 978 tests, `zig build test-sim-run-quic` 38 of 38, and
    `zig build test-sim-run` 125 of 125. `zig build test` passes: 444 of 444 steps, and 4,614
    of 4,616 tests, with 2 skipped.
  - 4 mutations of `largest_length` in `shape_of`, each **CAUGHT** by `zig build test-quic`:

    | Mutation | Result |
    | --- | --- |
    | The old value, `output_len - overhead` | **CAUGHT**: the four new tests halt, and so does the seed's test in `zig build test-sim-run` |
    | No byte for the Length field, `output_len - (fixed - packet_number_len)` | **CAUGHT**: the test of the rooms of 79 and 80 bytes reads two bytes at 79 |
    | Two bytes for the Length field, `- 2` in place of `- 1` | **CAUGHT**: the three tests of `packet_build_length_test.zig` halt |
    | The Packet Number left out, `output_len - fixed - 1` | **CAUGHT**: the three tests of `packet_build_length_test.zig` halt |
