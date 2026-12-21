# Design §8 step 84: h2's receive windows grow from a measured round trip, 2026-11-29

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 179](../../decisions/0179-h2-grows-its-receive-windows-from.md)). colibri's h2 advertised
65,535 bytes of credit on each stream and on the connection, and never raised it. One h2 stream
then moved at most 64 KiB in each round trip. The owner asked what other implementations do, then
ruled that the windows grow from measured round trips, with no setting for a program.

- **No public name changes**, as first built. The Receiver of `h2`'s windows moves to
  `window_receiver.zig`, and `window.zig` names it as before. h2's policy constants gain
  `window_credit_fraction`, `window_tune_round_trips`, `window_growth` and `window_grown_max`. The
  amendment below adds two public names.
- **What colibri does.**
  - Each window starts at 65,535 bytes. SETTINGS_INITIAL_WINDOW_SIZE stays 65,535.
  - A window makes a WINDOW_UPDATE due once half of it is freed. Before, the half of 65,535 was
    fixed.
  - When colibri gives credit back less than two round trips after its last credit on the same
    window, the window doubles, up to 16 MiB, and 64 MiB since the amendment. The increment
    carries the growth (RFC 9113 §6.9.1). No rule shrinks a window.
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
- **The models.** `spec/tla/h2_flow_control` lets a receiver that has a WINDOW_UPDATE to send
  grow its window, doubled up to `Cap`. `spec/tla/server_deadlines` gives each side's windows a
  size, makes credit due at half of it, and grows a window once its side knows the round trip.
  Time is out of both, so a window may grow at any credit. With growth off, each model reaches
  the states it reached before: `ServerDeadlines_colibri.cfg` 7,525,308, as the committed model
  does.
- **A fault of the client trace run.** Its TCP server dropped the bytes that did not fit its
  input, and the world consumed them from the link. With a 64 KiB window they always fit. With a
  grown window seed 0x12 lost its END_STREAM and stopped. The server now takes what fits, and the
  link keeps the rest, as TCP keeps what a receiver has no room for.
- **The checks**, on x86-64 Linux on 2026-11-29:
  - `src/h2/window_receiver.zig`, `connection_round_trip.zig` and
    `connection_window_grow_test.zig`: a window doubles when credit is due again inside two round
    trips, and its increment carries the growth; it keeps its size at two round trips, with no
    round trip, on an earlier instant and at its first credit; it grows to 16 MiB and no further;
    a grown window makes credit due at half of its size; the first acknowledgment of colibri's
    SETTINGS sets the round trip from the instant they were written, and later ones change
    nothing; a client that holds a stream's credit grows it from the instant of its last
    `receive`.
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

## Amended on 2026-11-29

The owner asked why the windows do not open at 10 MiB, and ruled for each role apart
([decision 179](../../decisions/0179-h2-grows-its-receive-windows-from.md) as amended).

- **Public names.** Two are added.
  - `h2.Connection.widen_stream_window`, which the server's engine calls.
  - `server.Engine.expect_body`, which a program calls at a request's head when it reads the
    body. The router calls it for each route that takes a body. A program with no router calls it
    itself, as the server of `examples/client_stream_peer.zig` does, which docs/usage.md shows.
- **What colibri does.**
  - A client advertises `window_initial_client`, 10 MiB, in SETTINGS_INITIAL_WINDOW_SIZE, and
    each stream it opens starts there. A server's streams start at 65,535 bytes.
  - Each role writes a WINDOW_UPDATE on stream 0 after its SETTINGS, which opens the connection
    window to `window_connection_opened`, 64 MiB (RFC 9113 §6.9.2).
  - When the router accepts a request whose body follows, it calls `expect_body` with the least of
    the request's Content-Length, the route's `.request_body_max` and, for a function route,
    `request_body_bytes`. Over h2 the engine widens the stream's window to that, up to
    `window_grown_max`, and gives the growth in a WINDOW_UPDATE, which it writes at once.
  - `window_grown_max` is 64 MiB.
  - The judge's run [46513177374](https://github.com/c4milo/colibri/actions/runs/46513177374) of
    main against v0.23.0 found h2-routes-post-many 5.6% more instructions a request in both jobs.
    Under callgrind on a container, a POST of 128 bytes cost 18,023 instructions a request at
    v0.23.0 and 19,248 on main. The router looked up the Content-Length twice, about 900
    instructions, and the call to the engine cost about 150, for a route whose 16 bytes of body
    memory widen nothing.
  - So the router now passes the least of the route's `.request_body_max` and
    `request_body_bytes`, and h2 limits the widen to the stream's content-length, which it parsed
    at the head (decision 179 as amended on 2026-11-30). A route whose bound is 65,535 or less
    gets no call, which the compiler decides. The POST of 128 bytes costs 18,103 instructions a
    request, 0.4% more than v0.23.0, the receive window's own work. A POST of 8 KiB costs 21,703,
    against 22,361 at v0.23.0 and 22,876 before the change.
- **What it costs.** colibri's preface carries one more frame of 13 bytes, which the cost checks
  of `src/sim/cost_check.zig` count: 71 bytes written for a request at a server, from 58, and 113
  at a client, from 100. No struct grows.
- **The simulator.**
  - The h2 stall check (https://github.com/c4milo/colibri/issues/85) puts each endpoint's windows
    back at 65,535 bytes after they open, through `src/sim/h2_initial_windows.zig`. With windows
    this wide no seed of 1,024 filled a reply queue, and the check's question is whether full
    queues stop two endpoints. Its pinned seed stalls again with the old order of writes.
  - The deadline trace run gives half its seeds a client that keeps 65,535 bytes, as nghttp and
    Node.js do. With colibri's client alone no seed held a send, and the run timed no send. It
    now times 98, from 21. Its application calls `expect_body` at each head with a body. A frame
    list holds 160 frames, from 48: a small `ProduceStep` fills colibri's output with small DATA
    frames once the client's window is wide.
  - The censuses of the content coding, deadline, deadline trace, TCP trace, endpoint and client
    trace runs changed and were pinned again. The deadline check's seed 0x1f4c holds its second
    and third answers for room now, where it held its second alone.
- **The models.**
  - `spec/tla/server_deadlines` takes `ConnectionOpen` and `PeerConnectionOpen`, the windows each
    side opens its connection's to after its preface, and `Widens`, a route that opens a stream's
    window to its body. colibri holds `DefaultWindow`, §6.5.2's default, for the client's streams
    until it reads the client's preface. With all three off each configuration reaches the states
    it reached before: `ServerDeadlines_colibri.cfg` 7,525,308.
  - `spec/tla/h2_flow_control` takes `ClientInit`, `ConnectionOpen` and `Widens` the same way.
- **Mutations**, each measured against the narrowest step that compiles its file, on 2026-11-29.
  Against `zig build test-h2`, each CAUGHT: a client that advertises the server's window, no
  WINDOW_UPDATE that opens the connection, a connection window not opened, a stream that starts
  at `window_initial`, a widen that grows nothing, one past `window_grown_max`, one that leaves
  the window as it was, one after the peer ended, and one that makes no WINDOW_UPDATE due. A
  widen with no check of the reply queue's room was NOT CAUGHT, and a test now fills the queue:
  CAUGHT. Against `zig build test-server`, each CAUGHT: an `expect_body` of the engine that does
  nothing or reports no send, a router that opens no window, and one that ignores the
  Content-Length, the `request_body_bytes` or the `.request_body_max`. A connection that left the
  WINDOW_UPDATE unsent was NOT CAUGHT: the engine's send writes it anyway, so the call that wrote
  it at once is gone. Against `zig build test-sim-run`, each CAUGHT: a client that starts at
  65,535 bytes, a widen that grows nothing, and windows that never grow. In
  `spec/tla/h2_flow_control` a widen that does not count its growth breaks `NoFlowError`.
- **The other checks of the amendment**, on x86-64 Linux on 2026-11-29 and 2026-11-30.
  - `zig build test` passed on a clean cache.
  - `zig build tla`: every configuration of both models gives the verdict its header names.
    `ServerDeadlines_colibri_grow.cfg` holds in 46,366 states and `H2FlowControl_grow.cfg` in
    115,430.
  - `tools/deadline_trace.sh` 32 of 32, `tools/h2_trace.sh` 64 of 64, `tools/tcp_trace.sh` 64 of
    64, `tools/client_trace.sh` 72 of 72 and `tools/pool_trace.sh` 64 of 64 traces are behaviors
    of their models.
  - `tools/h2spec.sh --tls`, h2spec 2.6.0: 143 of 146 cases in cleartext and 144 over TLS, each
    other case one the script skips by name.
  - `tools/h2_interop.sh --tls` against Go, nghttpd, h2o and Caddy, and
    `tools/h2_server_interop.sh --tls` against curl, nghttp and Go, passed in cleartext and over
    TLS. So did `tools/large_transfers.sh`, `tools/forms_interop.sh` and `tools/large_uploads.sh`,
    whose 5 GiB form was read whole over h11, h2 and h3.
- **The checks of speed**, the owner's ruling of 2026-11-29. No earlier check measured how fast a
  body moves, so a window that stopped growing passed every one.
  - `src/sim/h2_window_check.zig`, in `zig build test`, moves 32 MiB between a colibri client and
    server over a simulated round trip of 50 ms at 1 Gbit/s, on its own clock. The download took 7
    round trips, the upload whose route opened the window 8, and the upload whose window grew 14.
    Each must end within 9, 9 and 18. Mutated, the download took 13 with a client that starts at
    65,535 bytes, and the grown upload 514 with windows that never grow.
  - `tools/h2_windows.sh`, which `tools/ci.sh` runs, sends real peers through a relay that holds
    each byte for 25 ms each way. On x86-64 Linux on 2026-11-29 curl posted 32 MiB as a form's file
    at 143.8 MiB/s, Go's net/http posted 32 MiB at 49.0 MiB/s, and the test-only client fetched 16
    responses of 1 MiB on one connection at 77.8 MiB/s. Each must move at least 10 MiB a second,
    and a window of 65,535 bytes moves 1.25 MiB a second at 50 ms.
