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

## Amended on 2026-12-20: a throughput chart and a latency chart

The owner ruled two things on 2026-12-20, for the notes of v0.29.0:

1. a release shows the throughput and the latency of colibri's WebSocket against the other
   servers, beside the CPU time;
2. the latency chart draws latency distributions, as a histogram.

The first reverses "Requests a second as the chart's measure" under "What it beat", which stays
above as it was written. Design §8 step 131 chose how to meet both. As with the choices above,
the owner has not ruled the points below, and may change or refuse each.

1. **Each release draws a fifth and a sixth chart.** A `v*` tag runs `--websocket --competitors
   --throughput` and `--websocket --competitors --latency` on the judge's two runners, beside the
   four runs before. The job `charts` draws `websocket-throughput.svg` and
   `websocket-latency.svg`, and publishes them with the others.
2. **The throughput chart says where the load was the limit.** The objection above holds: one
   load tool on two cores loads each server. So the chart marks ≥ on a bar whose server ran
   under 0.95 of its core, as the throughput chart of the other servers does (design §8 step
   13q), and such a bar gets no mark (decision 185, rule 5).
3. **The latency run sends at fixed rates.** `bench/websocket/load` plans each message at an
   instant, and times it from that instant to the end of its echo. A connection keeps 64
   messages on their way at most. A message that finds no space waits, and its time still counts
   from its instant, so a server that falls behind shows the wait.
4. **The latency chart draws one rate of each load.** Each server has a row, which counts its
   echoes by their time in bins of 1/20 of a decade, with a line at its p50 and at its p99. The
   rate is the highest that every server of the load sustained in every job, so each row answers
   the same messages. Each row is of the job where the server's p99 is the higher.
5. **The load names the side that was the limit of each rate.** It takes the two shares and
   their order from paila's design §9. It differs in one point: it counts a message's lateness
   at the turn that first finds it due, with space or without. paila counts the sends that found
   space. Once a window stays full, a few sends find space, and in a trial their share named the
   load the limit of a server whose core was 0.99 busy.
6. **A row says how far to trust it.** A review of the first histograms found their faults, and
   design §8 step 131 records each. A bin that holds an echo draws a thin line at least, since
   the 1% of echoes past the p99 would draw under a pixel. A band holds the p99 of every round
   of every job, since a p99 with no spread compares nothing, and two rows of one load may come
   from two runners. Each row names the share of its core that the server ran, since the rate
   follows the slowest server. A triangle marks the p99.9 of the load's own lateness, since
   each time holds it.
7. **The chart says little in words.** The owner found the lines under the title too dense, and
   the outline of a second job unclear. So the lines say what a row is, the legend names each
   mark, and `docs/performance.md` holds the method. The chart calls a job's measurement a run,
   and draws one histogram a row.
8. **The marks follow decision 190.** The latency chart's file keeps colibri's highest sustained
   rate with no mark, and a panel's name marks colibri's busy share.

### What the amendment beat

- **The p99 at each rate, as the latency chart of the other servers draws it.** It was this
  step's first draft. The owner asked for distributions in its place.
- **A histogram at each server's own highest rate.** The rows of one load would then answer
  different loads, and would not compare.
- **A fixed rate for each load, named in the script.** The rate would not move between two
  releases. But a server that does not hold it would show its queue, and no judge run had
  measured which rate each server holds.
- **paila as the load.** It speaks HTTP and no WebSocket.
- **The histogram of both jobs, summed.** Two runners differ in speed, so the sum would show two
  peaks that no one server has.

### What the amendment costs

- Each release tag runs twelve jobs on the judge's runners, four more than before.
- `bench/websocket/load` gains two modes, a timed run and a ladder, and their tests.
- The latency chart's rate follows the slowest server of each load. When that server's limit
  moves a step between two releases, colibri's row moves with the rate, and the chart marks no
  change of a row.

## Amended on 2026-12-20: the gate counts ten cases

[Decision 194](0194-a-websocket-connection-reads-an-input-it-does-not-write.md) gives
`websocket.Connection` a second and a third way to read a message. The gate of choice 6 counts
each: an echo of 64 bytes and of 16 KiB through `receive_into`, and the same two through
`peek_message` and `take_message`. Its six cases are ten (design §8 step 132).
