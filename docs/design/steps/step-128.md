# Design §8 step 128: the WebSocket benchmark and its chart, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 193](../../decisions/0193-websocket-has-a-benchmark-a-chart-and-a-gate.md)). Steps
121 to 127 built WebSocket and held it to another implementation. No step measured what a
message costs. This step measures it on the judge, beside four other servers, and draws it as a
fourth chart of each release. Step 129 holds it in CI.

## Goal

`bench/run.sh --websocket` counts the server's CPU time for each message that it echoes, for
colibri and for each alternative. `bench/chart.py websocket` draws the report, and each `v*` tag
draws and publishes the chart with the other three (decision 185).

## The public names

None in the library, and no file of the library changes. The judge gains the mode
`--websocket`, the chart `websocket`, and the workflow's input `websocket`.

## The inputs

Each server echoes each binary message on `GET /echo`. A load opens 8 connections, the
tunnels that one worker of colibri's test server holds. A unit is one message that the server
echoed.

| Input | A message | On their way on a connection | Messages of a round |
|---|---|---|---|
| `websocket-small-many` | 64 bytes | 16 | 400,000 |
| `websocket-large-many` | 16,384 bytes | 4 | 40,000 |
| `websocket-deflate-many` | 1,024 bytes that compress, under permessage-deflate | 16 | 100,000 |

- A message of 64 bytes takes a frame with a 7-bit length. One of 16 KiB takes a 16-bit
  length from the client, and colibri's route echoes it in 4 frames (design §8 step 127).
- The compressed input agrees `server_no_context_takeover` and `client_no_context_takeover`
  (RFC 7692 §7.1.1), which colibri alone speaks (decision 191). The server inflates each
  message and compresses its echo.
- A warm-up of 8,000 messages comes before each measurement, and round 0 is not counted, as
  for each input of the judge.

## The load tool

`bench/websocket/load` is a Go program on the standard library alone.

- It writes each frame with a mask (RFC 6455 §5.1), and refuses a frame of the server that
  holds one.
- It keeps a fixed count of messages on their way on each connection: it writes a message
  only when fewer echoes are owed than that count.
- It reads frames, continuations and Pings, answers each Ping, and compares each echo with
  the message that it sent, byte for byte. Under `-deflate` it requires the agreed extension
  and a compressed echo.
- It prints the messages planned, the messages echoed and the connections that failed. It
  exits 0 only when each message has its echo.

`bench/report.py` reads that report for each WebSocket input. It refuses a run where one
message has no echo, where a connection failed, or where a compressed input ran with no
extension.

## The alternatives

`--competitors` adds four servers from `bench/competitors/`. Each runs its loop on one thread,
takes a `--port`, and prints `listening on port <port>`. The judge pins each server's process
to one core and counts each thread of it.

| Variant | The library | How the run gets it |
|---|---|---|
| `uwebsockets` | uWebSockets v20.81.0, with its uSockets, with no TLS | clones the tag, requires commit `045bbc1`, compiles with `-O3` |
| `gorilla` | gorilla/websocket 1.5.3, with `GOMAXPROCS(1)` | `go build` from `go.sum` |
| `tungstenite` | tokio-tungstenite 0.30.0 on tokio 1.54.2, one thread | `cargo build --release --locked` |
| `ws` | ws 8.23.4 on Node | `npm ci` from `package-lock.json` |

- tokio-tungstenite implements no permessage-deflate. It serves no compressed input, and the
  chart's subtitle says so.
- gorilla/websocket and ws agree no context takeover, as the load tool offers it.
  uWebSockets runs its shared compressor, which keeps no context between messages.
- ws compresses on the threads of Node's pool. They run on the server's one core, and the
  count holds their time.
- tokio leaves `TCP_NODELAY` off, so the tokio-tungstenite server sets it, as colibri's test
  server does.

## The report and the chart

- `bench/report.py` writes a fourth block, `websocket`, after h11, h2 and h3. Its rows hold
  the same nine cells, with the unit `message`.
- `bench/chart.py websocket <report.md>[,...] <run>` draws the CPU time of a message in three
  panels: 64-byte messages, 16 KiB messages and compressed 1 KiB messages. Shorter is better.
  It follows the CPU chart: each other server's time as a multiple of colibri's, a title that
  says where colibri is best, ties or loses, and the dashed line and the marks of design §8
  step 13u. It writes `websocket.svg` and `websocket.json`.
- `bench/chart_release.py` draws four charts. Its runs come in the order cpu, throughput,
  latency and websocket. A previous release with no `websocket.json` compares with nothing.
- `.github/workflows/bench.yml` runs the chart `websocket` on each `v*` tag, on both runners,
  with `--websocket --competitors`. Its input `websocket` runs the mode for a person. The job
  installs a C++ compiler and zlib's headers for uWebSockets, and no nginx or h2o.

## The change

- `bench/run_websocket.sh`, a new file: the inputs' constants, the load's script, the build
  of each alternative, and the checks of a server before its measurement.
- `bench/run.sh`, `bench/run_servers.sh` and `bench/run_ready.sh`: the mode, the inputs and
  each variant's command. A server is ready when 8 messages echo, one on each connection.
- `bench/websocket/load/`, and `bench/competitors/{uwebsockets,gorilla,tungstenite,ws}/`.
- `bench/report.py`, `bench/chart.py`, `bench/chart_release.py` and `bench.yml`, as above.
- `tools/ci.sh` runs the load tool's tests, `go -C bench/websocket/load test ./...`, against
  an echo server of their own.
- The README shows the fourth chart from the branch `charts`, and `docs/performance.md` says
  how to read it. Neither quotes a number of it.

## What the check found

Each of these comes from a filter run on a virtual machine, whose numbers no document
publishes (decision 32). The judge decides each.

- colibri took less CPU time a message than gorilla/websocket, tokio-tungstenite and ws in
  each input that each serves.
- uWebSockets took less than colibri for the messages of 64 bytes and of 16 KiB, and the two
  were close for the compressed ones.
- colibri's test route copies each message four times: into its input, into the message,
  into a frame and into the response body. Step 129's count gives the `websocket` module
  1,026 instructions for an echo of 64 bytes. Neither is changed here.

## What the check does not hold

- TLS. Each input runs in cleartext.
- Context takeover, which colibri does not agree (decision 191).
- http.zig's WebSocket, which this step did not build (decision 193).
- A rate. With one load tool, a fast server leaves the tool as the limit, so the chart
  gives a cost and no requests a second.

## Checks met

2026-12-19, on a virtual machine of 4 cores of an Intel Xeon at 2.30 GHz, x86-64, Linux 6.18,
with Go 1.26.0, Rust 1.100.0, Node 22.23.5 and g++ 13.3. This machine has no `perf`, so the
judge's own measure did not run here.

- `go -C bench/websocket/load vet ./...` and `test ./...`: pass.
- `python3 bench/report.py --test`: 34 tests, OK. `python3 bench/chart.py --test`:
  `chart.py: ok`. `python3 bench/chart_release.py --test`: `chart_release.py: ok`.
- `bench/run.sh --filter --websocket --competitors --rounds 3`: exit 0. Each of the five
  servers echoed each message of each input that it serves, in each round. The report holds
  the block `websocket` with 14 rows, and `bench/chart.py websocket` drew it.
- `shellcheck bench/run.sh bench/run_websocket.sh`: no new finding.

The judge had not run this step when this entry was written. A run of `bench.yml` with the
input `websocket` on the `ubuntu-24.04-arm` runner gives the first numbers, and the next `v*`
tag draws the first chart.

## Mutations

The load tool, against `go test ./...`:

| Mutation | Result |
|---|---|
| An echo's bytes are not compared | CAUGHT |
| A server's frame with a mask passes | CAUGHT |
| `-deflate` needs no agreed extension | CAUGHT |
| A Ping gets no Pong | CAUGHT |
| The 16-bit length starts at 127 bytes | CAUGHT |
| A continuation's bytes are dropped | CAUGHT |
| An echo that is not compressed passes under `-deflate` | CAUGHT |
| A connection that failed passes | CAUGHT |
| A message with no echo passes | CAUGHT |
| The count on their way ignores the echoes owed | CAUGHT |

The report, the chart and the release, each against its `--test`:

| Mutation | Result |
|---|---|
| `report.py`: a message with no echo passes | CAUGHT |
| `report.py`: a connection that failed passes | CAUGHT |
| `report.py`: a load with no echo at all passes | CAUGHT |
| `report.py`: the load's extension is not compared with the input | CAUGHT |
| `report.py`: a WebSocket input's unit is a request | CAUGHT |
| `report.py`: another load tool's report passes for a WebSocket input | CAUGHT |
| `report.py`: a WebSocket input goes into the h2 block | CAUGHT |
| `chart.py`: the chart reads the CPU chart's inputs | CAUGHT |
| `chart.py`: a time under 10 µs shows one decimal | CAUGHT |
| `chart.py`: no line names a server with no permessage-deflate | CAUGHT |
| `chart.py`: a longer time is better in the title | CAUGHT |
| `chart.py`: the bars order the longest time first | CAUGHT |
| `chart_release.py`: a release draws no WebSocket chart | CAUGHT |
