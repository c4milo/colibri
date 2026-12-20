# Design §8 step 134: the latency chart draws distributions, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 185](../../decisions/0185-each-release-tag-draws-its-charts.md) and
[decision 190](../../decisions/0190-the-latency-chart-marks-the-cost-below-the-limit.md)). Step 131
drew the WebSocket latency chart as latency distributions. The owner asked on 2026-12-20 for each
latency chart that was not a histogram to become one in the same form. This step makes the
latency chart of the README one. It changes no file of `src/` and no public name.

## Goal

The latency chart gives, for each of h11, h2, h2 over TLS and h3, each server's responses by
their time, at one rate that every server sustained. It drew each server's p99 at each rate. A
p99 is one point of a distribution: a line of them does not show where most responses lie, or
how far the slowest reach.

## paila writes each step's histogram

paila ran each server's rates as one ladder (design §8 step 13f.11), and its JSON gave the
latency histogram of the whole ladder alone. The owner chose on 2026-12-20 to add each step's
histogram to paila. paila 0.4.0 writes it under each entry of `ladder.steps`, as
`"histograms": { "latency": [...] }`, in the form of the run's own (paila's decision 34 as
amended on 2026-12-20, paila's design §13 step 15). `bench/run_latency_paila.sh` pinned paila at
that commit, `bba1250`. [A trial](#a-trial) says where the pin went next.

Set aside: a run of paila for each rate, whose own histogram exists today. Each run opens its
connections again, so its rate would not measure the load that the report's tables give.

## The bins

paila counts each response in a counter of its histogram: one counter for each microsecond up to
2,047 µs, and 1,024 counters for each power of two above, each 0.1% of its time wide at most.
`bench/report_latency_bins.py` counts them in step 131's bins, each 1/20 of a decade wide from
1 µs.

- **A counter inside one bin counts there whole.** A bin is 12.2% of its time wide. From
  100 µs, one counter in 12 at most lies across two bins, and from 2,048 µs one in 125.
- **A counter across two bins counts in each by the part of its width there,** as whole
  requests. The requests that the whole parts leave go to the bins with the largest parts left.
  So the bins hold as many requests as the counters.
- **The rounds add up counter by counter,** since paila's counters are the same in each run.
- **The limit:** under 8.2 µs a bin is narrower than a counter of 1 µs, and the split spreads
  the counter over its bins. No round trip of these loads takes so little time, and "A trial"
  below gives the few that paila counted there.

The module also holds the code that step 131's report gave its own: the sum of the
WebSocket load's bins over the rounds, and a row of a table by time.

## The report

`bench/report_latency.py` writes a section `Latency distributions` after the tables by rate.
For each protocol, a table by time gives a row for each server and rate: the medians of the
rounds' p50 and p99, the first bin that holds a request, and the requests of each bin from there,
summed over the counted rounds. A report whose loads hold no histogram, under a paila before
0.4.0, has no section. `bench/report_latency_ladder.py` keeps each step's histogram when it cuts
a ladder into its loads.

## The chart

`bench/chart.py latency` draws step 131's form, two protocols a line:

- **Each protocol has one row for each server:** colibri, chi, axum, http.zig and Fastify. A
  row counts the server's responses by their time, from a request's planned instant to the end
  of its response. A server that does not serve a protocol has words in place of its row, such
  as "no TLS".
- **Each protocol draws one rate:** the highest that every server sustained in every job, where
  paila was not the limit. Where there is none, it draws the lowest rate and says so.
- **Each row is of the job where the server's p99 is the higher,** with the band of the rounds'
  p99 over each job, the share of its core that the server ran, and a triangle at the p99.9 of
  paila's own send lateness.
- **The file of values and the marks do not change.** `latency.json` keeps colibri's highest
  sustained rate and its busy share in each job, and a mark compares the busy share at the
  highest rate that every job of both releases held (decision 190).
- A report with no distributions stops the chart, with a message that names this step. So the
  workflow's `release` input cannot draw the latency chart again from a run before this step.

## A trial

A trial on this step's machine, a container of 4 cores that is no judge, ran paila 0.4.0's
ladder against colibri's server with `--routes github`, over h2, at 2,000, 8,000, 32,000 and
64,000 req/s, 5 s each. Each step's bins held every answered request: 10,000, 40,000, 160,000 and
320,000. The bins that held each step's median and 99th percentile request held paila's own p50
and p99.

The steps after the first held 41, 42 and 111 responses under 10 µs from their planned instant,
the shortest from 1 µs to 2 µs. No round trip over the loopback is that short. The likely cause is
paila's clock, and not this step. paila stamps a response with `Loop.now_ns`, which Rotor reads at
a tick's start when the tick does not wait, and paila's tick does not wait while a send waits to
go to the kernel. So a response that the same call to the kernel reaps counts to an instant
before it came. The chart draws such a response at the start of its row. paila's own p50 and p99
of those steps hold the same responses, so this step changes no figure.

The cause held. paila's commit `a532f00` reads the clock again after a tick that returned
responses, and a response ends at that reading (paila's decision 36). `bench/run_latency_paila.sh`
pins paila at that commit. A rerun of the trial on 2026-12-20 used colibri's server at `6cbe789`,
on a container of 4 cores of a 2.3 GHz Xeon that is no judge. It ran paila 0.4.0 and `a532f00`
in turns, three rounds each:

| Rate | Under 10 µs, paila 0.4.0 | Under 10 µs, `a532f00` |
| ---: | ---: | ---: |
| 2,000 req/s | 0 to 1 | 0 |
| 8,000 req/s | 2 to 6 | 0 |
| 32,000 req/s | 21 to 35 | 0 to 1 |
| 64,000 req/s | 37 to 115 | 0 to 45 |

Under paila 0.4.0 the shortest response of each of the two highest rates took less than 2 µs.
Under `a532f00` each response under 10 µs took 9 µs or more. A round trip of 64 bytes over the
loopback took 4.2 µs at least on that machine, with no HTTP.

## The release

The README shows the chart from the branch `charts`. It keeps the chart of the latest release
until a tag whose tree holds this step runs `bench.yml`.

## Checks

- `python3 bench/report_latency.py --test` holds the conversion: the bounds of paila's counters,
  each bin's edge, a counter's parts, the sum of the rounds and the table by time. It passes.
- `python3 bench/chart.py --test` holds the chart: each protocol's rate, the row of the worse
  job, the band of both jobs, the words of a server with no row, the grid of panels, and a report
  with no distributions. It passes, as do `bench/report_websocket_latency.py --test` and
  `bench/chart_release.py --test`. `tools/ci.sh` runs each.
- The judge ran it on 2026-12-20: `bench.yml` run 50653943388, with the input `latency`, at
  commit `ae136906`, on two `ubuntu-24.04-arm` runners, Neoverse-N2 with Linux
  7.0.0-1020-azure. Both jobs passed, and each report holds its latency distributions.
  `python3 bench/chart.py latency` drew the chart from both reports.
  - The chart drew h11 and h3 at 20,000 req/s, and h2 and h2-tls at 2,000 req/s. Fastify
    sustained 2,000 req/s over h2, and colibri sustained 320,000.
  - colibri's p50 and p99 were 27 µs and 37 µs over h11, 46 µs and 75 µs over h2, 47 µs and
    77 µs over h2-tls, and 41 µs and 65 µs over h3.
  - The owner ruled on the same day to keep one rate for each protocol. So over h2 the chart
    compares the servers where colibri ran 4% of its core.
  - Several rows hold responses under 10 µs, from paila's clock, as in the trial above.

Mutations, each CAUGHT:

- a counter's upper bound read one nanosecond short, or a counter of the powers of two drawn
  twice as wide;
- `bin_at` with no correction of the logarithm above a bin's edge or below it;
- a counter's parts of equal width, or the requests left by the whole parts dropped;
- the rounds' counters not added, or a table's last bin dropped;
- the counters of the first round alone, the highest p50 and p99 of the rounds for the medians,
  or a section with no histogram;
- a step's histograms passed on with the run's other one;
- a rate where paila was the limit drawn as held;
- the row of the job with the lower p99, or the band of one job;
- each server drawn with colibri's row, or colibri's row alone.

Three mutations were first NOT CAUGHT. Two were of code that no input reaches. A counter that
ends at a bin's edge needed a rule of its own; only a decade is a whole microsecond at an edge,
and its part there is zero. A tie of two parts needed the lower bin first in its sort key;
Python's sort keeps that order. Both are gone. The third was `bin_at`'s correction: paila's
times are whole microseconds, whose logarithms do not round across an edge. A test now holds
`bin_at` to the edge of each bin from 1 to 199, and to the time just under it.
