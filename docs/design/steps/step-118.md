# Design §8 step 118: the peer of the h3 hostile check keeps a slot for each stream colibri may open, 2026-12-14

[Design §8, the build plan](../../design.md#8-build-plan)

The nightly run of step 114 failed on main on 2026-12-13, with a seed of the h3 hostile check
(step 107). The seed names a fault of the check's driver. No library code changes, and no public
name changes.

- **What the nightly run found.** `--h3-hostile-seed 0x6b1f1ba6` ended with `TransportFailed`.
- **The cause.**
  - In the seed, colibri is the server and the shape is `deaf`: the peer reads no stream.
  - One connection in `start_delayed_one_in` leaves `start` to a later step of the program. In
    one such connection of the seed, the peer opened 123 bidirectional streams and 7
    unidirectional ones before `start`. Its `quic` then held 127 streams in a table of 128 slots
    (`streams_per_connection_max`).
  - `start` then opened the three unidirectional streams of colibri's h3 (RFC 9114 §6.2.1, RFC
    9204 §4.2), under the count that the peer advertised. The first took the last slot. The
    second found none: `Streams.open_peer` returned `error.Full`, which
    `connection_stream_frames.zig` gives as INTERNAL_ERROR. The driver reports an error of
    either QUIC endpoint as `TransportFailed`.
- **Why the driver is at fault.** `quic` holds the streams of each type in one table, and keeps
  no slot for a stream that its peer may open. A stream count that an endpoint advertises (RFC
  9000 §4.6) is then a promise of the caller of `quic`. colibri's h3 keeps the promise at
  compile time: `src/h3/constants.zig` holds `critical_streams`, `uni_streams_max` and
  `request_streams_max` together, 111 streams, to the 128 slots. The driver is the caller of
  the peer's `quic`. It opened streams up to `streams_per_type_max` of each type and kept no
  slot.
- **The fix.**
  - `open_peer_stream` in `h3_hostile_world.zig` opens a stream of the peer only while the
    peer's table keeps a slot for each stream that colibri's h3 may still open.
  - `h3_hostile_world_slots.zig`, a new file, holds the rule as three functions.
    - `still_owed` gives the streams of one kind that colibri may still open: the count's
      window, less colibri's streams of that kind that are open. A count gives a closed
      stream back in a MAX_STREAMS frame (decision 130). So the slot of a stream of colibri's
      that closed stays promised from the close, before the frame goes.
    - `promised` gives the streams colibri's h3 may still open: the unidirectional ones, and
      for a client's h3 the bidirectional ones too. A server's h3 opens no bidirectional
      stream (RFC 9114 §6.1).
    - `spare` takes one more stream of the peer only where the streams the table holds and the
      promised ones are fewer than the 128 slots.
  - The peer advertises 100 bidirectional streams and 8 unidirectional ones at most, so the
    rule holds when a connection starts. A stream that colibri opens takes one promised slot, and
    a stream of either side that closes frees one. So the rule holds from then on.
- **What the fix changes in the check.** Of seeds 0 to 511, three run differently: `0x8c`,
  `0xd1` and `0x1ff`. In each, colibri is the server and the shape is `deaf`. The census
  CRC-32 of seeds 0 to 255 moves from `0x74abba36` to `0x5ad7befc`, the same in Debug and in
  ReleaseSafe.
- **What the fix leaves open.** The rule is the driver's. `quic` keeps no slot for a stream of
  its peer, as before. The owner ruled on 2026-12-14 that `quic` keeps them, which a later
  step carries.
- **The checks.** Run on x86-64 Linux, Zig 0.16.0.
  - `h3_hostile_check.zig` holds a test that runs the seed, which must end with no violation.
  - `h3_hostile_world_slots.zig` holds three tests. The first holds `still_owed` for a closed
    stream before its MAX_STREAMS frame goes. The second holds `spare` at the last free slot
    and at the first promised one. The third holds `promised` for each role.
  - `zig build sim -Drelease -- --h3-hostile-seed 0x6b1f1ba6` passes.
  - `--h3-hostile-check 8192` passes in ReleaseSafe, and so does each of the 4,096 seeds from
    `0x6b1f1ba6`.
  - `zig build test-sim-run` passes: 48 of 48 steps, and 124 of 124 tests.
  - 7 mutations, each **CAUGHT** by `zig build test-sim-run`:

    | Mutation | Result |
    | --- | --- |
    | `open_peer_stream` opens with no rule | **CAUGHT**: the seed's test ends with `TransportFailed`, and the census moves |
    | `spare` takes the first promised slot | **CAUGHT**: the test of `spare`, and the census |
    | `promised` adds the bidirectional streams for a server's h3 | **CAUGHT**: the test of `promised`, and the census |
    | `promised` adds no bidirectional stream for a client's h3 | **CAUGHT**: the test of `promised` |
    | `peer_table_spare` counts no stream that the table holds | **CAUGHT**: the seed's test, and the census |
    | `peer_table_spare` swaps the role | **CAUGHT**: the census |
    | `still_owed` leaves a closed stream out until its frame goes | **CAUGHT**: the test of `still_owed` |
