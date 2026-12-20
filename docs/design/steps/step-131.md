# Design §8 step 131: WebSocket throughput and latency, and their charts, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 193](../../decisions/0193-websocket-has-a-benchmark-a-chart-and-a-gate.md) as amended
on 2026-12-20, and [decision 185](../../decisions/0185-each-release-tag-draws-its-charts.md) as
amended). Step 128 measured the CPU time of one echoed message. The owner asked on 2026-12-20,
for the notes of v0.29.0, for charts of throughput and latency against the other WebSocket
servers too, and then for the latency chart as latency distributions, a histogram. This step
builds both. It changes no file of `src/` and no public name.

## Goal

A release draws six charts. The two new ones give, for each WebSocket load of step 128:

- the messages a second that each server echoes on one core;
- each server's echoes by their time, at one rate that every server of the load sustained.

## The load tool's two modes

`bench/websocket/load` sent a fixed count of messages. It gains two modes, and each compares
each echo with its message, as before.

- **`-seconds <time>`** keeps `-in-flight` messages on their way on each connection for that
  time. It sends nothing after it, and then reads the echo of each message that it sent. It
  prints the messages, and the echoes a second that it read inside the time
  (`bench/websocket/load/timed.go`).
- **`-rates <a,b,...> -seconds <time>`** sends at each rate in turn, on connections that it
  opens once (`rate.go`). A step sends rate × time messages, message j at j/rate seconds after
  the step's start, on connection j modulo the connections.
- **Each echo counts from its planned instant.** `-in-flight` is a connection's window. A
  message that finds the window full at its instant waits for an echo, and its time still
  counts from that instant. So a server that falls behind shows the wait, as a request of an
  open-loop client does.
- **`-workers` threads share the connections.** Each sends what is due and reads what arrived,
  in turns, with no wait between two turns.
- **Each step writes one line of JSON:** the messages planned, sent and echoed, the echoes a
  second inside its time, the p50, p99, p99.9 and longest time, the echoes by time in bins, the
  load's own lateness, its two shares and its verdict. With `-pid` it reads the CPU time of the
  server's threads from `/proc` before the step and after it, and gives their share of the
  step's time.

### The bins

A histogram of 2,048 buckets counts each echo's time, each bucket 1/32 of its value wide at
most (`histogram.go`). A step's line gives those counts in bins of 1/20 of a decade, from 1 µs:
bin b holds the times from 10^(b/20) µs up to 10^((b+1)/20) µs. A time counts as the longest of
its bucket, so 1/32 of its value past it at most. The bins come from the buckets after the
step, so the count of an echo stays one add.

### The side that was the limit

The load names the side that was the limit of each step, with the two shares and the order of
paila's design §9:

- `late`: of the messages that a turn found due, the share that it first found 100 µs late or
  more. From 0.1, the load was the limit.
- `waited`: of the planned messages, the share that had no room at that turn, or that no turn
  found due. From 0.1, and with the load not the limit, the server was.

This step's first draft read `late` as paila does, from the sends that found room. A trial on
this step's machine showed the fault of that for this tool. gorilla/websocket at 320,000
messages a second ran 0.99 of its core, and 0.996 of the messages waited. The few sends before
the window first filled were 0.110 late, at the step's start, and the load named itself the
limit. The report then marked gorilla's highest rate `≥ 160000`. So the tool now counts each
message's lateness at the turn that first finds it due, with room or without. A window that
stays full then names the server, and a slow turn of the load still names the load.

## The judge's two modes

- **`bench/run.sh --websocket [--competitors] --throughput`** runs the timed load for 10 s
  with each input's count on its way, 16 on each of 8 connections and 4 of the 16 KiB
  messages. `bench/report_throughput.py` writes the report of step 13q, in messages a second,
  and refuses a load where a message has no echo. A server whose core ran under 0.95 of the
  time is marked `load`: the load was the limit.
- **`bench/run.sh --websocket [--competitors] --latency`** runs each input's ladder, 5 s a
  rate, on 8 connections with a window of 64 and 2 threads on the load's cores. `--websocket`
  comes before `--latency`. The rates are named in `bench/run_websocket_rates.sh`:
  - 64 bytes: 10,000 to 1,280,000 a second, each twice the one before;
  - 16 KiB: 2,000, 5,000, 10,000, 20,000, 40,000, 60,000 and 80,000;
  - compressed 1 KiB: 2,000, 5,000, 10,000, 20,000, 40,000 and 60,000.
- **`bench/report_websocket_latency.py`** discards round 0 and writes, for each rate, the
  median and the spread of the counted rounds. A rate is sustained when every message was
  echoed, 95% of the rate was reached in every round, and the median p99 is 10 ms or under.
  The report gives each server's highest sustained rate, each rate's echoes by time, summed
  over the counted rounds, and the load's own figures.
- Both refuse `--h11`, `--h3` and `--profile`, and `--throughput` with `--latency`.

## The two charts

- **`bench/chart.py websocket-throughput`** draws the bars of the throughput chart, in
  messages a second. A bar marked ≥ is the load's value, and gets no mark.
- **`bench/chart.py websocket-latency`** draws latency distributions. Each load has one row
  for each server: its echoes by their time in the report's bins, on one logarithmic axis for
  the three loads, with a line at its p50 and a dashed one at its p99. A bin's height is its
  share of the row's echoes, and the highest bin of a load fills a row.
- **Each load draws one rate:** the highest that every server of the load sustained in every
  job, where the load was not the limit. Where there is none, it draws the lowest rate that
  each server was offered, and says so.
- **Each row is of one job,** the one where the server's p99 at that rate is the higher.
- **The file of values** keeps what the latency chart's keeps: colibri's highest sustained
  rate, with no mark, and its busy share in each job, which a panel's name marks
  (decision 190).
- This step's first draft drew the p99 at each rate, as the latency chart of the other
  servers does. The owner asked for distributions in its place.

## The release

- `.github/workflows/bench.yml` runs six charts on each `v*` tag, each on both runners, and its
  input `reports` names six runs.
- `bench/chart_release.py` draws six charts. Its section "Charts" shows each chart as an image
  after its line, from the commit that it wrote to the branch `charts`, by its hash. It pushes
  that commit to `refs/charts/<tag>` too, since the next release writes the branch anew.
- The README shows the two charts from the branch `charts`. They show no image until a tag
  whose tree holds this step draws them.

## The change

- `bench/websocket/load/`: `timed.go`, `rate.go` and `histogram.go`, with their tests, and the
  options in `main.go`. `frame.go` takes the frames out of `main.go`, which the options would
  bring past 500 lines.
- `bench/run_websocket_rates.sh`, a new file: the constants, the two loads' scripts, the
  header's lines and the ladder's measurement. `bench/run.sh`, `bench/run_websocket.sh` and
  `bench/run_throughput.sh` call it.
- `bench/report_websocket_latency.py`, a new file, and the WebSocket load in
  `bench/report_throughput.py`.
- `bench/chart.py`, `bench/chart_release.py`, `.github/workflows/bench.yml` and `tools/ci.sh`,
  as above.
- The README, `docs/performance.md` and `CLAUDE.md` describe the two charts and the two modes.

## What this step leaves

- **No gate.** `tools/websocket_instructions.sh` of step 129 still holds the cost of an echo.
  No check holds a rate or a time.
- **One machine and one path.** The load and each server share the judge's machine over
  loopback, as every other chart's do. A network between them adds its own time.
- **The ladders end.** The 64-byte one ends at 1,280,000 messages a second, the 16 KiB one at
  80,000 and the compressed one at 60,000. A server that sustains a ladder's last rate has no
  rate past it to fail.
- **A thread that ends takes its time with it.** The busy share sums the server's threads in
  `/proc`, as `bench/run.sh` does, so a thread that ended during a step is not counted.
- **The HTTP latency chart keeps its form.** It draws the p99 at each rate. The owner asked for
  distributions for the WebSocket chart.

## Checks met

2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.10 GHz, x86-64, Linux 6.18,
with Zig 0.16.0, Go 1.24.7 and Python 3.13.18. The machine has no `perf`, no `ss` and no
h2load.

- `zig build test`: exit 0.
- `go -C bench/websocket/load test ./...`: 27 of 27 tests pass. `gofmt -l` and `go vet` print
  nothing.
- `python3 bench/report_throughput.py --test`, `python3 bench/report_websocket_latency.py
  --test`, `python3 bench/chart.py --test` and `python3 bench/chart_release.py --test`: each
  passes.
- `bench/chart.py` drew the charts `cpu`, `throughput`, `latency` and `websocket` from the
  reports of its tests before this step and after it. The files have the same bytes.
- `bench/run.sh --filter --websocket --competitors --throughput --rounds 1` and the same with
  `--latency`, with `BENCH_COMPETITORS="gorilla ws"`: each exit 0, and `bench/chart.py` drew
  each chart from its report. The mode is the filter's, so this step gives none of its numbers
  (decision 32).

Two tests of the load tool failed in this step where the machine also ran eight loops that
never wait, and both now pass there:

- `TestCPUTimeOfAProcess` read this process's own time. A thread of an earlier test's ladder
  ended between the two reads and took its time out of the sum, so 20 ms of work added a
  negative time. The test now reads a child that works on one thread.
- `TestStepNamesTheServerWhereTheWindowFills` required the verdict `server`. On that machine
  the load's own turns came late, and it named itself, as it must. The test now requires the
  verdict that the late share gives, and `TestAFullWindowNamesTheServer` holds the server's
  name on a clock of its own.

## Mutations

The load tool, against `go test ./...`:

| Mutation | Result |
|---|---|
| `rate.go`: a message found exactly `lateFrom` late is not late | CAUGHT |
| `rate.go`: a late share of `lateShareMax` does not name the tool | CAUGHT |
| `rate.go`: a waited share of `waitedShareMax` does not name the server | CAUGHT |
| `rate.go`: the server is named before the tool | CAUGHT |
| `rate.go`: an echo read after the step's time counts in the rate | CAUGHT |
| `rate.go`: a turn counts again the lateness of a message found before | CAUGHT |
| `rate.go`: a message with no room at its first turn has no lateness counted | CAUGHT |
| `rate.go`: a message that waited since an earlier turn counts as one with room | CAUGHT |
| `rate.go`: the late share is of the messages that left with room | CAUGHT |
| `rate.go`: an echo of no message on its way is taken | CAUGHT |
| `rate.go`: a rate equal to the one before is taken | CAUGHT |
| `rate.go`: a rate past `ladderRateMax` is taken | CAUGHT |
| `rate.go`: the messages never sent are not counted as waited | CAUGHT |
| `rate.go`: a step whose messages have no echo passes | CAUGHT |
| `rate.go`: a ladder whose step failed exits 0 | CAUGHT |
| `rate.go`: a step's line counts the lateness in its bins | CAUGHT |
| `rate.go`: a message is due before the step's start | CAUGHT |
| `rate.go`: the plan gives each connection every message | CAUGHT |
| `rate.go`: the CPU time reads another field of schedstat | CAUGHT |
| `rate.go`: a step with `-pid` gives no busy share | CAUGHT |
| `histogram.go`: a percentile's rank rounds down | CAUGHT |
| `histogram.go`: a percentile passes the longest counted duration | CAUGHT |
| `histogram.go`: a bin starts one bin late | CAUGHT |
| `histogram.go`: a negative duration has a bin before the first | CAUGHT |
| `histogram.go`: a decade holds ten bins | CAUGHT |
| `histogram.go`: a duration counts in the bin of its bucket's shortest | CAUGHT |
| `histogram.go`: the bins leave out the last one that holds a duration | CAUGHT |
| `histogram.go`: the bins start at the first bin of all | CAUGHT |
| `timed.go`: a timed run counts each echo in its rate | CAUGHT |
| `timed.go`: a timed run with a wrong echo exits 0 | CAUGHT |
| `timed.go`: a timed run that sent nothing exits 0 | CAUGHT |
| `timed.go`: a timed run keeps sending after its time | CAUGHT |
| `main.go`: a run of `-messages` with fewer messages than connections is taken | CAUGHT |
| `main.go`: a timed run or a ladder still needs a message for each connection | CAUGHT |
| `main.go`: an option that the tool does not know is taken | CAUGHT |

The reports, the charts and the release, each against its `--test`:

| Mutation | Result |
|---|---|
| `report_throughput.py`: a WebSocket load that sent nothing has a rate | CAUGHT |
| `report_throughput.py`: a message with no echo has a rate | CAUGHT |
| `report_throughput.py`: a failed connection has a rate | CAUGHT |
| `report_throughput.py`: a WebSocket load's end cuts messages off | CAUGHT |
| `report_websocket_latency.py`: the warm-up counts | CAUGHT |
| `report_websocket_latency.py`: a message with no echo holds a rate | CAUGHT |
| `report_websocket_latency.py`: the load's limit reads the server's verdict | CAUGHT |
| `report_websocket_latency.py`: a highest rate whose next rate the load limited is no floor | CAUGHT |
| `report_websocket_latency.py`: a latency stays in microseconds | CAUGHT |
| `report_websocket_latency.py`: the bins of two rounds do not add | CAUGHT |
| `report_websocket_latency.py`: a row starts at a bin with no echo | CAUGHT |
| `report_websocket_latency.py`: ladders with bins of two widths make one report | CAUGHT |
| `report_websocket_latency.py`: a distribution's row gives the p99 as its p50 | CAUGHT |
| `report_websocket_latency.py`: the sent share is 1 whatever the plan | CAUGHT |
| `chart.py`: the rate drawn is one that some server held | CAUGHT |
| `chart.py`: a rate that the load limited is drawn | CAUGHT |
| `chart.py`: the lowest rate that each server held is drawn | CAUGHT |
| `chart.py`: with no rate held, the highest offered is drawn | CAUGHT |
| `chart.py`: a rate that not every server held is called held | CAUGHT |
| `chart.py`: a row is of the job with the lower p99 | CAUGHT |
| `chart.py`: a row is of the job with the higher p50 | CAUGHT |
| `chart.py`: a bin's height does not fill the row | CAUGHT |
| `chart.py`: a bin ends a bin late | CAUGHT |
| `chart.py`: colibri's row is gray | CAUGHT |
| `chart.py`: the p99's line is solid | CAUGHT |
| `chart.py`: the p50's line is at the p99 | CAUGHT |
| `chart.py`: the axis of a run with no echo has no width | CAUGHT |
| `chart.py`: the axis ends before the bound | CAUGHT |
| `chart.py`: the axis draws the decade before its start | CAUGHT |
| `chart.py`: the axis leaves its last decade out | CAUGHT |
| `chart.py`: each decade is named however narrow | CAUGHT |
| `chart.py`: the latency run of `--websocket` names no load | CAUGHT |
| `chart.py`: one job's chart names the jobs | CAUGHT |
| `chart.py`: the chart never says that it left a rate out | CAUGHT |
| `chart.py`: two reports with bins of two widths draw one chart | CAUGHT |
| `chart.py`: a time of 1 ms reads in microseconds | CAUGHT |
| `chart.py`: the decade of 1 ms reads in microseconds | CAUGHT |
| `chart.py`: the decade of 1 s reads in milliseconds | CAUGHT |
| `chart.py`: the WebSocket throughput chart reads another server's table | CAUGHT |
| `chart.py`: the throughput run of `--websocket` names no load | CAUGHT |
| `chart_release.py`: a folder of `websocket-throughput` is a report of `websocket` | CAUGHT |
| `chart_release.py`: the notes show no image | CAUGHT |
| `chart_release.py`: the WebSocket latency's notes give a rate in req/s | CAUGHT |

The judge's scripts, against `python3 bench/chart.py --test`, which sources them and gives
them a stand-in that prints its options in place of the load tool:

| Mutation | Result |
|---|---|
| `run_websocket_rates.sh`: `--websocket` runs with `--h11` | CAUGHT |
| `run_websocket_rates.sh`: `--websocket` runs with `--profile` | CAUGHT |
| `run_websocket_rates.sh`: `--websocket` runs with `--throughput` and `--latency` at once | CAUGHT |
| `run_websocket_rates.sh`: the ladder keeps the throughput's messages on their way | CAUGHT |
| `run_websocket_rates.sh`: the ladder runs on one thread | CAUGHT |
| `run_websocket_rates.sh`: the ladder runs the throughput's seconds | CAUGHT |
| `run_websocket_rates.sh`: the ladder does not read the server's process | CAUGHT |
| `run_websocket_rates.sh`: the ladder of the large messages runs the small ones' rates | CAUGHT |
| `run_websocket_rates.sh`: the compressed ladder asks for no permessage-deflate | CAUGHT |
| `run_websocket_rates.sh`: the timed load runs the ladder's seconds | CAUGHT |
| `run_websocket_rates.sh`: the timed load of the large messages keeps the small ones' count on their way | CAUGHT |
| `run_websocket_rates.sh`: the latency run's header names another bound | CAUGHT |
| `run_throughput.sh`: the header of `--websocket --throughput` holds h2load's line | CAUGHT |
| `run_throughput.sh`: the throughput run of `--websocket` goes to h2load's load | CAUGHT |

Ten mutations were NOT CAUGHT at first. Each got a test, and the tables above give the run
after it:

- a message found exactly `lateFrom` late is not late;
- an echo of no message on its way is taken;
- a percentile's rank rounds down;
- a timed run that sent nothing exits 0;
- a run of `-messages` with fewer messages than connections is taken;
- an option that the tool does not know is taken;
- a row is of the job with the higher p50, and one job's chart names the jobs;
- the throughput run of `--websocket` names no load, and goes to h2load's load.
