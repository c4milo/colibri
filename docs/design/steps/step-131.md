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
most (`histogram.go`). It gives the percentiles: a time counts as the longest of its bucket, so
1/32 of its value past it at most.

A step's line also gives its echoes in bins of 1/20 of a decade, from 1 µs: bin b holds the
times from 10^(b/20) µs up to 10^((b+1)/20) µs. Each echo counts in the bin of its own time.

This step's first draft took the bins from the buckets after the step. "The review of the
histograms" below found the fault of that. A bucket that lies across two bins counted whole in
the upper one. A bucket is a quarter of a bin wide at the start of each power of two, so the
count of one bin moved by 18% in a sample of 2,000,000 smooth times, where the count's own
noise is under 1%. The row then showed a wave of six bins that no server made. The count of an
echo now reads one entry of a table more: the bin of its bucket's shortest time, and the next
bin where the time is past that bin's end.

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
  the three loads, with a line at its p50 and a dotted one at its p99. A bin's height is its
  share of the row's echoes, and the highest bin of a load fills a row.
- **Each load draws one rate:** the highest that every server of the load sustained in every
  job, where the load was not the limit. Where there is none, it draws the lowest rate that
  each server was offered, and says so.
- **Each row is of one job,** the one where the server's p99 at that rate is the higher.
- **A row says how far to trust it.** "The review of the histograms" below gives the thin line
  of a bin that holds an echo, the band of the rounds' p99, the share of its core that the
  server ran, and the triangle of the load's own lateness.
- **The words are few.** Under each chart's title, two lines say what a row or a bar is. The
  legend names each mark, and `docs/performance.md` holds the method.
- **A bar's words end inside its panel.** "What the judge found" below gives the fault.
- **The file of values** keeps what the latency chart's keeps: colibri's highest sustained
  rate, with no mark, and its busy share in each job, which a panel's name marks
  (decision 190).
- This step's first draft drew the p99 at each rate, as the latency chart of the other
  servers does. The owner asked for distributions in its place.

## The review of the histograms

The owner asked on 2026-12-20 for a review of the histograms, as a senior data scientist would
give it. The review read the chart of a trial on this step's machine, and the report under it.
It found five faults, which the chart now mends, and five limits, which the chart keeps and
`docs/performance.md` states.

The faults:

- **The tail did not show.** A bin's height was its share of the row's echoes alone. 1% of the
  echoes lie past the p99, over one or two decades of bins. In the trial, 41% to 84% of the bins
  of a row that held an echo drew under one pixel. The p99's line stood over a blank axis, and
  no row showed its longest time. A bin that holds an echo now draws a line of 1.5 pixels at
  least.
- **A p99 had no spread.** Each row named one p99, the median of its rounds. Two rows a fifth
  apart read as a difference that the rounds may not hold. A band now runs from the lowest p99
  of a round to the highest, over each job.
- **Two rows of a load could come from two runners.** Each row is of the job where its p99 is
  the higher, so one row can be of the first runner and the next of the second. Decision 193
  refuses the sum of two jobs for that same difference. The band holds the rounds of both jobs,
  so it shows what the two runners give.
- **A row did not say how busy its server was.** The rate follows the slowest server of a load.
  Each other server answers it with a part of its core, and no mark said so. Each row now names
  the share of its core that the server ran.
- **A row did not show the load's part of its times.** Each time holds the load's own lateness.
  In the trial its p99.9 lay between 0.4 ms and 3 ms, where each row's p99 lay. A triangle under
  each row now marks it.

Two smaller ones:

- "which not every server sustained" ran past a panel's width, into the next panel's words. It
  now reads "not sustained by all".
- The line of the bound and the line of each decade ran over the words above each row. Each now
  runs down each row's histogram alone.

The limits:

- **The histogram and its lines come from two sums.** The histogram sums the rounds, and each
  line is the median of the rounds' values, as the report's table gives it. Where one round
  stalls, the histogram shows it and the lines do not. The band holds that round's p99.
- **The short times are the judge's.** A time holds the loopback and the turn of the load that
  reads the echo. In the trial, the three servers' p50 of the 64-byte messages lay within 4 µs
  of each other, and their longest times lay in the same bin: one cause on the load's side set
  both ends.
- **A linear height shows where the tail ends, and not what it holds.** The thin line of two
  bins is the same, whether one holds an echo or a hundred. A height on a logarithmic scale, or
  the share of the echoes past each time, would show that. The owner asked for a histogram, and
  a reader of the README knows the linear one.
- **A band is no test.** It holds five rounds a job. Two bands that meet say that the rounds
  do not tell the two servers apart, and two that do not meet prove nothing past those rounds.
- **Two jobs may run on two CPU models.** "What the judge found" below gives a run where they
  did.

### What the owner then ruled

The owner read the chart on 2026-12-20, and ruled three points:

- **The words under the title were too dense.** The review had brought them to eleven lines.
  They are now the version, two lines on what a row is, and the run. The throughput chart's
  seven lines are five. The method that the lines held is in `docs/performance.md`.
- **"The other job" said nothing to a reader.** The review had drawn the second job's histogram
  as an outline, and the legend named it "the other job". A reader of the chart knows no job of
  `bench.yml`. The outline is gone: a row draws one histogram, and the band holds both jobs.
- **A job's measurement is a run.** With two jobs, the chart's last line reads "Each row is the
  higher p99 of 2 runs", in the owner's words.

The legend's other names changed with them: "p99 range" for the band, "load generator's own
delay" for the triangle, and "10 ms bound on p99". A server with no row among the compressed
messages has the words "no permessage-deflate" in the row's place, and no line under the title.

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
- `go -C bench/websocket/load test ./...`: 28 of 28 tests pass. `gofmt -l` and `go vet` print
  nothing.
- `python3 bench/report_throughput.py --test`, `python3 bench/report_websocket_latency.py
  --test`, `python3 bench/chart.py --test` and `python3 bench/chart_release.py --test`: each
  passes.
- `bench/chart.py` drew the charts `cpu`, `throughput`, `latency` and `websocket` from the
  reports of its tests with the code of `main` and with this step's. `cpu` and `latency` have
  the same bytes. `throughput` and `websocket` have the same words, and bars of other widths:
  "What the judge found" below gives the fit of a bar's words. With the code of `main`, the
  words "149,000 req/s, colibri 1.01×" of that `throughput` chart ended 28 past their panel's
  right, as a browser measured them.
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

## What the judge found

Run 50585803771 of `bench.yml` ran `bench/run.sh --websocket --competitors --throughput` at
commit `ec33c8c9`, with five counted rounds in each of two jobs on `ubuntu-24.04-arm`. The
first job ran on a Neoverse-N2, and the second on a Neoverse-V3. Messages a second, the median
of the rounds with their spread:

| Load | Server | Neoverse-N2 | Neoverse-V3 |
|---|---|---|---|
| 64 bytes | colibri | 1,958,938 (9.86%) | 2,646,334 (2.70%) |
| 64 bytes | uWebSockets | 2,438,290 (0.57%), the load the limit | 3,172,034 (1.54%) |
| 64 bytes | tokio-tungstenite | 214,457 (2.23%) | 282,869 (0.99%) |
| 64 bytes | gorilla | 196,006 (1.45%) | 257,902 (1.58%) |
| 64 bytes | ws | 85,007 (47.22%) | 230,018 (1.92%) |
| 16 KiB | colibri | 68,936 (6.16%) | 141,736 (1.16%) |
| 16 KiB | uWebSockets | 145,506 (3.38%) | 178,723 (1.20%) |
| 16 KiB | tokio-tungstenite | 92,423 (3.52%) | 157,429 (1.13%) |
| 16 KiB | gorilla | 47,633 (2.91%) | 75,177 (1.03%) |
| 16 KiB | ws | 40,861 (9.34%) | 123,884 (2.93%) |
| Compressed 1 KiB | colibri | 163,618 (5.84%) | 191,624 (4.76%) |
| Compressed 1 KiB | uWebSockets | 142,334 (1.37%) | 164,474 (0.28%) |
| Compressed 1 KiB | gorilla | 77,021 (2.22%) | 103,833 (1.33%) |
| Compressed 1 KiB | ws | 9,552 (3.50%) | 26,892 (0.49%) |

- **colibri echoes the most compressed messages,** on both CPUs. uWebSockets echoes more of the
  64-byte ones and of the 16 KiB ones, on both.
- **The two jobs ran on two CPU models.** colibri's rate of 16 KiB messages is 0.47 of
  uWebSockets' on the Neoverse-N2, and 0.79 on the Neoverse-V3. The chart draws the first job,
  as each bar chart does.
- **The gap is in colibri's own instructions.** Run 50559566645 gave colibri 1,418 user
  instructions for an echo of 64 bytes and 16,310 for one of 16 KiB (step 130). Run 50540601901
  gave uWebSockets 550 and 9,439. The two servers' other instructions, the kernel's, are within
  a tenth of each other. Step 130's "What this step leaves" names the copies that remain.
- **A bar's words ran past their panel.** In this run's chart, "≥ 2,438,290 msg/s, colibri
  0.80×" reached the next panel's names, and "145,506 msg/s, colibri 0.47×" ran past the
  chart's right. A bar's words had 120 of room right of the axis's last tick, whatever their
  length. Now every bar of a panel draws shorter where a bar's words would pass the panel's
  right, at 6.2 for each character. A browser draws a character of those words 5.5 wide, and
  of "68,936 msg/s" 6.2. The bar charts of the other servers draw with the same code.

Run 50587920717 ran `bench/run.sh --websocket --competitors --latency` at commit `55827b83`,
where each echo counts in the bin of its own time. Its first job ran on a Neoverse-V3, and its
second on a Neoverse-N2. Run 50585814238, the latency run of commit `ec33c8c9`, counted an
echo in the bin of its bucket, and this record keeps the later run alone. The rows of the
Neoverse-N2, the slower of the two: p50 and p99 in microseconds, the median of five rounds, and
the share of its core that the server ran.

| Load | Messages a second | Server | p50 | p99 | Busy |
|---|---|---|---|---|---|
| 64 bytes | 80,000 | colibri | 18 | 30 | 0.72 |
| 64 bytes | 80,000 | uWebSockets | 18 | 25 | 0.62 |
| 64 bytes | 1,280,000 | colibri | 104 | 152 | 1.00 |
| 64 bytes | 1,280,000 | uWebSockets | 61 | 143 | 1.00 |
| 16 KiB | 40,000 | colibri | 32 | 52 | 0.70 |
| 16 KiB | 40,000 | uWebSockets | 28 | 39 | 0.54 |
| 16 KiB | 60,000 | colibri | 31 | 78 | 0.87 |
| 16 KiB | 60,000 | uWebSockets | 25 | 46 | 0.69 |
| Compressed 1 KiB | 10,000 | colibri | 31 | 40 | 0.21 |
| Compressed 1 KiB | 10,000 | uWebSockets | 30 | 39 | 0.19 |
| Compressed 1 KiB | 60,000 | colibri | 25 | 45 | 0.86 |
| Compressed 1 KiB | 60,000 | uWebSockets | 24 | 37 | 0.82 |

- **The chart's rates are 80,000, 40,000 and 10,000 messages a second:** the highest that every
  server sustained in both jobs. ws set the first and the last, and gorilla and ws the second.
- **At those rates colibri's p50 is within 4 µs of uWebSockets'.** Its p99 is 30 µs against 25,
  52 against 39, and 40 against 39. It runs more of its core for the same messages: 0.72
  against 0.62, 0.70 against 0.54, and 0.21 against 0.19.
- **Two ladders end before colibri or uWebSockets fails.** Both sustain 1,280,000 messages of
  64 bytes a second and 60,000 compressed ones, on both CPUs, with a p99 under 160 µs.
- **colibri sustains fewer 16 KiB messages on the Neoverse-N2:** 60,000 a second, where
  uWebSockets sustains 80,000. At 80,000 its core was full, and its p99 was 69 ms. On the
  Neoverse-V3 it sustains 80,000 with 0.69 of its core, against 0.59.
- **The chart's last line ran past its right.** Two machines name more than the chart's width
  holds beside the words on the runs. They now take a line of their own.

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
| `histogram.go`: a duration past a bin's end stays in the bin of its bucket's shortest | CAUGHT |
| `histogram.go`: a duration at a bin's start counts in the bin under it | CAUGHT |
| `histogram.go`: a duration counts in the bin of its bucket's longest | CAUGHT |
| `histogram.go`: a duration of the last bin reads a bin past it | CAUGHT |
| `histogram.go`: a merge leaves the bins out | CAUGHT |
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
| `chart.py`: a row is of the run with the lower p99 | CAUGHT |
| `chart.py`: a row is of the run with the higher p50 | CAUGHT |
| `chart.py`: the band holds the drawn run's rounds alone | CAUGHT |
| `chart.py`: the band starts at the runs' highest p99 | CAUGHT |
| `chart.py`: the band ends at the runs' lowest p99 | CAUGHT |
| `chart.py`: a server that no run measured at the rate has a row | CAUGHT |
| `chart.py`: a bin that holds an echo may draw under a line | CAUGHT |
| `chart.py`: a bin with no echo draws the thin line | CAUGHT |
| `chart.py`: the band reads the rounds' p50 | CAUGHT |
| `chart.py`: a row names no share of its core | CAUGHT |
| `chart.py`: a row with no busy share names one | CAUGHT |
| `chart.py`: the rounds read the tables of the distributions | CAUGHT |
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
| `chart.py`: one run's chart names the runs | CAUGHT |
| `chart.py`: two runs' chart names one run | CAUGHT |
| `chart.py`: the triangle reads the late share | CAUGHT |
| `chart.py`: the triangle's time stays in microseconds | CAUGHT |
| `chart.py`: the triangle reads the tables of each section | CAUGHT |
| `chart.py`: a section that is not the load's own keeps the load before it | CAUGHT |
| `chart.py`: a row draws no triangle | CAUGHT |
| `chart.py`: a row with no lateness of the load draws a triangle | CAUGHT |
| `chart.py`: the triangle's tip is on the row's foot | CAUGHT |
| `chart.py`: the triangle of a run is the other run's | CAUGHT |
| `chart.py`: a decade's line runs over a row's words | CAUGHT |
| `chart.py`: a decade's line draws in the first row alone | CAUGHT |
| `chart.py`: a server with no permessage-deflate has a dash | CAUGHT |
| `chart.py`: an empty place of each load says no permessage-deflate | CAUGHT |
| `chart.py`: the lines under the title say more than what a row is | CAUGHT |
| `chart.py`: a bar's words may pass the panel's right | CAUGHT |
| `chart.py`: words that fit shorten the bars | CAUGHT |
| `chart.py`: the gap before a bar's words is no part of their room | CAUGHT |
| `chart.py`: the axis's last tick lies at the panel's right | CAUGHT |
| `chart.py`: colibri's mark is no part of its words | CAUGHT |
| `chart.py`: colibri's words start at its bar when the previous value lies beyond | CAUGHT |
| `chart.py`: another server's words start past colibri's previous value | CAUGHT |
| `chart.py`: a character of a bar's words is 5 wide | CAUGHT |
| `chart.py`: the lines under the throughput chart's title say more than what a bar is | CAUGHT |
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

Twelve mutations were NOT CAUGHT at first. Each got a test, and the tables above give the run
after it:

- a message found exactly `lateFrom` late is not late;
- an echo of no message on its way is taken;
- a percentile's rank rounds down;
- a timed run that sent nothing exits 0;
- a run of `-messages` with fewer messages than connections is taken;
- an option that the tool does not know is taken;
- a row is of the job with the higher p50, and one job's chart names the jobs;
- the triangle reads the tables of each section, and a section that is not the load's own
  keeps the load before it;
- the throughput run of `--websocket` names no load, and goes to h2load's load.
