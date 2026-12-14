# Design §8 step 120: the QUIC stream table keeps the slots of the counts it advertises, 2026-12-14

[Design §8, the build plan](../../design.md#8-build-plan)

Step 118 left one fault open: `quic` kept no slot for a stream that its peer may open. The
trace of that step's seed left a second one: a stream count of zero took one stream. The owner
ruled both on 2026-12-14 ([decision 189](../../decisions/0189-an-advertised-stream-count-keeps-its-slots.md)).
No public name changes.

- **What was wrong.** Five tests, written for this step and not kept, showed each case on the
  tree of step 118.
  - With 128 streams of its own in the table, an endpoint closed the connection with
    INTERNAL_ERROR at the peer's first unidirectional stream, under an advertised count of 8.
  - With 128 streams of each kind advertised and no stream of its own, an endpoint closed the
    connection with INTERNAL_ERROR at the peer's 129th stream, the first of the other kind.
  - A table with a count of 0 took one stream of that kind, and refused the second with
    `StreamLimitReached`. After the first one closed, the count owed a MAX_STREAMS frame of 2.
  - colibri's h3 client advertises no bidirectional stream. A server that opened one read the
    client's H3_STREAM_CREATION_ERROR, 0x0103, from h3 (RFC 9114 §6.1). RFC 9000 §4.6 requires
    STREAM_LIMIT_ERROR from QUIC.
  - A client whose program cancelled 128 requests held 106 streams of 128, and took the
    server's fourth unidirectional stream. So colibri's own client did not fill its table.
- **The change.**
  - `Streams.open_local` in `src/quic/stream/stream_table.zig` returns `error.Full` when the
    free slots are the ones the peer may still take. `Streams.promised` counts them: for each
    kind, the count's window, less the peer's streams of that kind that are open. The slot of
    a peer's stream that closed stays owed, before its MAX_STREAMS frame goes (decision 130).
  - `Streams.init` holds the two advertised counts to the table together. The bidirectional
    count comes first, and the unidirectional count takes the slots left.
  - `Connection.init` writes the counts that the table holds into `local_parameters`, which
    the caller encodes for the peer (RFC 9000 §18.2).
  - `Streams.init` gives a count of zero `flow.Receiver.none()`. The peer's first stream of
    that kind is past the limit, and the count never owes a MAX_STREAMS frame.
  - `quic.Connection.open_stream` returned `error.Full` before, for a full table. Each caller
    in the library and in `src/testing/` reads it as a refusal.
  - `write_request` in `src/h3/connection/connection_send.zig` wrote a request's field section
    before it opened the stream. A table that then refused the stream left a HEADERS frame of
    no stream in the caller's buffer, and the QPACK encoder kept each reference the section
    recorded (RFC 9204 §2.1.1). `Streams.local_slot_free` says whether `open_local` finds a
    slot. `write_request` asks it first, and returns `error.StreamsExhausted` with nothing
    written.
  - INV-35 states the rule, and `Streams.promised` asserts it on each `open_local`.
- **The driver of the h3 hostile check.** Step 118 gave the driver a rule of its own, in
  `h3_hostile_world_slots.zig`. The peer's `quic` now holds the rule, so this step removes the
  file and the driver's call. The driver reads `error.Full` from `open_stream` as it read a
  full table before. The test of seed `0x6b1f1ba6` stays, and now holds `quic` to the rule.
- **What changes in the checks.** The driver of the h3 hostile check lets each side open 2, 16
  or 100 bidirectional streams, whatever its role. A server's h3 opens none (RFC 9114 §6.1),
  and the `quic` that advertised the count now keeps a slot for each.
  - Of seeds 0 to 511, 124 run differently. They are the 124 seeds in which a table refuses a
    stream of its own endpoint for a slot it keeps for the peer. A print at the refusal, in a
    tree not kept, counted them.
  - In 111 of them colibri is the server. The peer's table refuses a stream of the peer's
    own, and the driver reads `error.Full` as before. A peer that advertised 100 and 3 streams
    holds 25 of its own at once, where it held 125.
  - In 13 of them colibri is the client. colibri's table refuses a request stream, and
    `send_request` returns `error.StreamsExhausted`, as it does at the peer's stream limit.
  - The census CRC-32 of seeds 0 to 255 moves from `0x5ad7befc` to `0xa9819fc1`, the same in
    Debug and in ReleaseSafe. No other census moves.
- **The checks.** Run on x86-64 Linux, Zig 0.16.0.
  - `stream_table_test.zig` holds five new tests:
    - this endpoint's own stream takes no promised slot, and the peer then opens each stream
      of both counts;
    - the slot of a peer's stream that closed stays the peer's, before and after its
      MAX_STREAMS frame;
    - a stream of this endpoint's own that closed gives its slot to the next;
    - the two counts stay inside the table together;
    - a count of zero admits no stream and owes no frame.
  - `connection_test.zig` holds a test of the counts that `local_parameters` name.
  - `src/client/quic/quic_connection_test.zig` holds a test of a server's bidirectional stream
    to colibri's client, which must close with STREAM_LIMIT_ERROR from the transport, with no
    h3 failure.
  - `src/h3/connection/connection_request_limits_test.zig` holds a test of a client whose
    table keeps each free slot for the server. It writes no request and opens no stream. With
    one stream fewer for the server, its request goes.
  - `zig build sim -Drelease -- --h3-hostile-seed 0x6b1f1ba6` passes, with no rule in the driver.
  - `zig build sim -Drelease -- --hostile-from 0x6b1f1ba6` passes: 8 checks, 4,096 seeds of
    each, no halt and no violation. So does `--hostile-from 0x6b20497e`, a seed from the clock.
    `--h3-hostile-check 8192` runs 8,192 seeds with no halt and no violation.
  - In ReleaseSafe, each of the eight hostile checks gives its pinned census.
  - `zig build test-quic` passes 984 of 984 tests, `zig build test-h3` 135 of 135,
    `zig build test-client` 487 of 487, `zig build test-sim-run-quic` 38 of 38, and
    `zig build test-sim-run` 122 of 122. `zig build test` passes: 444 of 444 steps, and 4,619
    of 4,621 tests, with 2 skipped.
  - 8 mutations, each **CAUGHT**, by `zig build test-quic` where the row names no other step:

    | Mutation | Result |
    | --- | --- |
    | `open_local` does not ask `local_slot_free`, so it takes a promised slot | **CAUGHT**: three tests of `stream_table_test.zig` fail. In `zig build test-sim-run`, the test of seed `0x6b1f1ba6` fails, and so does the census |
    | `local_slot_free` refuses one slot early, with `+ 1` in its sum | **CAUGHT**: the same three tests fail |
    | `promised` adds `limit - used`, so the slot of a closed stream is not owed before its frame | **CAUGHT**: the test of the slot of a peer's stream that closed fails |
    | `promised` reads the bidirectional count alone | **CAUGHT**: the same three tests fail |
    | `init` holds each count to the table alone, and does not reduce `slots_left` | **CAUGHT**: the test of the two counts fails, and so does the test of `local_parameters` |
    | `init` gives a count of zero one stream | **CAUGHT**: the tests of the two counts, of a count of zero and of `local_parameters` fail. In `zig build test-client`, 114 tests halt at an assertion of `init_streams` |
    | `Connection.init` leaves the caller's counts in `local_parameters` | **CAUGHT**: the test of `local_parameters` fails |
    | `write_request` does not ask `local_slot_free` before it writes | **CAUGHT** by `zig build test-h3`: the new test finds 26 bytes in the caller's buffer |
