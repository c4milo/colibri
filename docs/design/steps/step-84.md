# Design §8 step 84: h2's receive windows grow from a measured round trip, 2026-11-29

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 179](../../decisions/0179-h2-grows-its-receive-windows-from.md)). colibri's h2 advertised
65,535 bytes of credit on each stream and on the connection, and never raised it. One h2 stream
then moved at most 64 KiB in each round trip. The owner asked what other implementations do, then
ruled that the windows grow from measured round trips, with no setting for a program.

- **No public name changes.** The Receiver of `h2`'s windows moves to `window_receiver.zig`, and
  `window.zig` names it as before. h2's policy constants gain `window_credit_fraction`,
  `window_tune_round_trips`, `window_growth` and `window_grown_max`.
- **What colibri does.**
  - Each window starts at 65,535 bytes. SETTINGS_INITIAL_WINDOW_SIZE stays 65,535.
  - A window owes a WINDOW_UPDATE once half of it is freed. Before, the half of 65,535 was fixed.
  - When colibri gives credit back less than two round trips after its last credit on the same
    window, the window doubles, up to 16 MiB. The increment carries the growth (RFC 9113
    §6.9.1). No rule shrinks a window.
  - The first acknowledgment of colibri's SETTINGS (RFC 9113 §6.5.3) sets the connection's
    round trip, from the instant `settings.Pending` kept and the instant `receive` took. No frame
    is added. A client that holds a stream's credit gives it back between two calls of
    `receive`, so its release takes the instant of the last one.
- **What it costs.** Each window keeps its size and the instant of its last credit, 24 bytes, and
  the connection its round trip: an `h2.Connection` grows from 80,960 bytes to 84,072
  (`zig build bench-memory`, docs/performance.md).
- **Other implementations**, read and measured on 2026-11-29. Measured on the wire over TLS on
  loopback, as servers: Go 1.24.7's net/http advertises 1 MiB on a stream and on the connection,
  and Node.js 22.23.5 65,535 for both. As clients: curl 8.5.0 10 MiB and 1000 MiB, Chromium 6 MiB
  and 15 MiB, Go 4 MiB and 1 GiB, h2load 1 GiB for both, nghttp and Node.js 65,535. None grew its
  window during a transfer. Read in their sources: grpc-go and .NET grow theirs from PING round
  trips up to 16 MiB, and hyper when a program asks. nginx and h2o open a stream's window once a
  handler reads the body. Netty, Tomcat and nghttpd keep 65,535.
- **The models.** `spec/tla/h2_flow_control` lets a receiver that owes a WINDOW_UPDATE grow its
  window, doubled up to `Cap`. `spec/tla/server_deadlines` gives each side's windows a size, owes
  credit at half of it, and grows a window once its side knows the round trip. Time is out of
  both, so a window may grow at any credit. With growth off, each model reaches the states it
  reached before: `ServerDeadlines_colibri.cfg` 7,525,308, as the committed model does.
- **A fault of the client trace run.** Its TCP server dropped the bytes that did not fit its
  input, and the world consumed them from the link. With a 64 KiB window they always fit. With a
  grown window seed 0x12 lost its END_STREAM and stopped. The server now takes what fits, and the
  link keeps the rest, as TCP keeps what a receiver has no room for.
- **The checks**, on x86-64 Linux on 2026-11-29:
  - `src/h2/window_receiver.zig`, `connection_round_trip.zig` and
    `connection_window_grow_test.zig`: a window doubles when credit is due again inside two round
    trips, and its increment carries the growth; it keeps its size at two round trips, with no
    round trip, on an earlier instant and at its first credit; it grows to 16 MiB and no further;
    a grown window owes credit at half of its size; the first acknowledgment of colibri's SETTINGS
    sets the round trip from the instant they were written, and later ones change nothing; a
    client that holds a stream's credit grows it from the instant of its last `receive`.
  - `zig build test` passed 4,449 of 4,451 tests and skipped 2. The censuses of the content
    coding, endpoint, deadline trace and client trace runs changed with the larger increments and
    were pinned again in Debug and ReleaseSafe.
  - Mutations, each measured against `zig build test-h2`: 16, each CAUGHT. `tune` without its
    growth, without its round-trip test, at two round trips, past the cap and on an earlier
    instant; the increment or the window without the growth; the credit's instant not kept;
    credit due at the fixed threshold; the round trip not set, set again, 0, or timed from instant
    0; the receive instant not kept, or a held stream's release at instant 0; a stream's credit
    with no round trip.
  - `zig build tla`: `H2FlowControl_grow.cfg` holds in 295,034 states and
    `H2FlowControl_grow_unrecorded.cfg`, a receiver that sends its growth and does not count it,
    is violated. Every other configuration of the model holds or fails as its header says.
    `ServerDeadlines_colibri_grow.cfg` holds the four rules of decision 110 on one stream, in
    59,285 states. With two streams TLC filled this machine's disk.
  - `tools/deadline_trace.sh`, `tools/h2_trace.sh` and `tools/tcp_trace.sh` passed: every seed's
    log is a behavior of its model. Before the deadline model grew, 16 of the 32 seeds failed.
  - `tools/h2spec.sh --tls`, h2spec 2.6.0: 144 of 146 cases with `--h2` and over TLS, and 143 with
    no version named, each other case one the script skips by name.
- **Measured**, on x86-64 Linux on 2026-11-29, through a relay that holds each direction for half
  the round trip and has no rate limit:

  | Round trip | h2 upload of 32 MiB, before | after | client download of 1 MB, before | after |
  | ---: | ---: | ---: | ---: | ---: |
  | 10 ms | 5.5 MiB/s | 143 MiB/s | 0.31 s | 0.11 s |
  | 50 ms | 1.2 MiB/s | 49 MiB/s | 0.99 s | 0.35 s |

  - The upload is curl's, to the test-only TLS server. The download is `http-client --pool
    --tcp-first`, whose pool reads the socket's clock. Its time before is the session mode's: a
    fixed window takes the same time on any clock. curl took 0.11 s for the same download at
    50 ms, because it opens a window of 10 MiB at once.
  - The test client's session counts 1 ms for each step and reads no clock, so its round trip
    and its intervals are counts of steps. It measured a round trip of 6 ms on the 50 ms path,
    and a program on a clock measures 50.
  - No document publishes these numbers as colibri's speed (decision 32).
