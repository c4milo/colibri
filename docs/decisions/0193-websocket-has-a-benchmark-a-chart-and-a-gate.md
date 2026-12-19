# Decision 193: WebSocket has a benchmark, a chart and a gate

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner asked for three things on 2026-12-19, after
[decision 191](0191-websocket-over-an-http11-upgrade.md) and design §8 steps 121 to 127:

1. a benchmark of colibri's WebSocket against alternatives;
2. a new chart of its results, which each release draws again as it draws the others
   ([decision 185](0185-each-release-tag-draws-its-charts.md));
3. a CI that fails when the performance regresses.

**The owner ruled those three, and no more.** Design §8 steps 128 and 129 chose how to meet
each one. The owner has not ruled the choices below, and may change or refuse each.

## The choices

1. **The judge measures an echo.** `bench/run.sh --websocket` runs three inputs in place of the
   others. Each server echoes each message on `GET /echo`. colibri's is its test-only server
   with `--routes websocket` (design §8 step 127).
   - `websocket-small-many`: binary messages of 64 bytes, 16 on their way on each connection.
   - `websocket-large-many`: binary messages of 16 KiB, 4 on their way on each connection.
   - `websocket-deflate-many`: binary messages of 1 KiB that compress, under permessage-deflate
     with no context takeover (RFC 7692 §7.1.1).
2. **The unit is one message that the server echoed, and the measure is the server's CPU
   time.** `perf stat` counts the server's process, as for each other input of the judge. A
   server on one core is the limit of each load, so the CPU time of a message orders the
   servers, and its inverse is the rate of one core.
3. **A load tool of this tree sends the messages.** `bench/websocket/load` is a Go program on
   the standard library alone. It keeps a fixed count of messages on their way on each
   connection, and compares each echo with what it sent, byte for byte. `bench/report.py`
   refuses a run where one message has no echo.
4. **Four alternatives, each on one thread.** uWebSockets in C++, gorilla/websocket in Go,
   tokio-tungstenite in Rust, and ws on Node, one for each language of the other charts'
   servers and one in C++. tokio-tungstenite implements no permessage-deflate, so it
   serves no compressed input. uWebSockets has no package: the run clones its release tag and
   requires the commit that the tag named.
5. **Each release draws a fourth chart.** A `v*` tag runs `--websocket --competitors` on the
   judge's two runners, beside the three runs of decision 185. The job `charts` draws
   `websocket.svg` with `bench/chart.py websocket`, under the same rules for a mark, and
   publishes it with the others.
6. **CI holds the instructions of a WebSocket echo.** `zig build instructions` runs
   pepegrillo's `instructions` tool over `bench/websocket/websocket_count.zig`. The program
   runs six cases of `websocket.Connection` with no socket: four echoes of a server, a
   client's round and a handshake. cachegrind counts each case's instructions, and a case
   that moves more than 2% from `bench/instructions.zon` fails. `tools/ci.sh` runs it on x86-64
   Linux where valgrind is on the path, and the push job of `ci.yml` installs valgrind.
7. **A count that falls fails too.** The commit that makes a case cheaper writes the baseline
   anew with `zig build instructions-rewrite`, and says why. So each gain stays held.

## What it beat

- **A time in CI.** Two jobs of one run of `bench.yml` gave one value 9% apart (decision 185,
  rule 5). A gate on a time either fails with no cause or passes a real loss. A count of
  instructions is the same on a busy runner as on a quiet one.
- **The judge's `--base` on each push.** It measures the whole server, and it is the measure
  that the chart shows. It takes minutes on a runner that no other check needs, and its
  verdict rests on the noise of that run. A person still runs `bench/run.sh --websocket --base
  <tree>` before a change to the tunnel's path, and the release's chart marks a loss of 5% or
  more in every job.
- **h2load and wrk.** The judge's two load tools speak no WebSocket.
- **A load on colibri's own client.** The load tool would then share `websocket.Connection`
  with the server under test. A rule that both halves break the same way would pass.
- **Text messages in the chart.** An RPC protocol in a tunnel sends binary messages. A text
  message adds each server's UTF-8 check, and the gate holds colibri's in its case
  `echo-text-1k`.
- **Requests a second as the chart's measure.** With one load tool on two cores, a fast
  server leaves the load tool as the limit, and the bar would be the tool's.

## What it leaves out

- **The engine's part of a tunnel has no gate in CI.** The count holds the `websocket`
  module. The path through `server.Engine` and the h11 connection is held by the judge alone:
  `--base`, and the chart's marks at each release.
- **http.zig's WebSocket.** Its build needs the Zig release that `BENCH_ZIG_HTTPZ` names, and
  step 128 did not build it.
- **TLS, and context takeover.** Each input runs in cleartext, and the compressed input
  resets its context at each message.

## What it costs

- Each release tag runs a fourth run on each of the judge's two runners.
- The bench reads four more projects, which the library never links: gorilla/websocket,
  tokio-tungstenite, ws and uWebSockets with its uSockets. The judge's runner installs a C++
  compiler and zlib's headers for the last.
- CI's push job installs valgrind. The owner has not ruled valgrind as a tool of CI.
- The baseline names its counter, its Zig release and its target. When Ubuntu's valgrind
  package moves to another release, the tool refuses to judge, and CI fails until a commit
  writes the baseline anew.
