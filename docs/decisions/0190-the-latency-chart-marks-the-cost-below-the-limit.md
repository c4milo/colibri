# Decision 190: the latency chart marks the cost of a request below the limit, and compares jobs of one CPU model

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Proposed on 2026-12-15 for [colibri#179](https://github.com/c4milo/colibri/issues/179). It amends
[decision 185](0185-each-release-tag-draws-its-charts.md), rule 5, and design §8 step 13u. The
owner ruled on it on 2026-12-15, after the run of h3 under `--waits`. The owner accepted points
4 to 6 of the proposal, and that the chart draws each limit with no mark. The section "Ruling"
holds them, and "Alternatives" holds the proposal's points 1 to 3. The owner amended ruling 1 on
2026-12-16, and design §8 step 13u builds the ruling.

v0.28.2's notes mark h3 ▼33% in latency: colibri's highest sustained rate over h3 fell from
60,000 to 40,000 req/s. A paired measure of v0.28.2 and v0.28.1 on one runner found no change of
instructions or CPU time a request over h3
([run 49523864462](https://github.com/c4milo/colibri/actions/runs/49523864462)). v0.28.1, measured
again on 2026-12-15, held 60,000 req/s in one job and 40,000 req/s in the other
([run 49486392574](https://github.com/c4milo/colibri/actions/runs/49486392574)).

So the cost of a request did not change. The data does not show whether the share of rounds
that fall behind changed. This decision rules what the chart marks. It does not claim that
v0.28.2 changed nothing.

## What the reports show

Each run below is a latency run of `bench.yml` on the `ubuntu-24.04-arm` runner, with two jobs
of 5 rounds. A report gives the lowest, the median and the highest round of each rate, and no
other round. The column "Highest sustained rate" is colibri's value over h3 in each job's report.
The column "Rounds held at 60,000" counts the rounds with a p99 under the bound. Each count is a
range, since a report shows three rounds of five.

| Release | Run | Job | CPU part | Highest sustained rate (req/s) | Rounds held at 60,000 |
| --- | --- | ---: | --- | ---: | --- |
| v0.28.1 | [49052406599](https://github.com/c4milo/colibri/actions/runs/49052406599) | 1 | 0xd49 | 60,000 | 3 to 4 |
| v0.28.1 | [49052406599](https://github.com/c4milo/colibri/actions/runs/49052406599) | 2 | 0xd49 | 60,000 | 5 |
| v0.28.1 | [49486392574](https://github.com/c4milo/colibri/actions/runs/49486392574) | 1 | 0xd49 | 60,000 | 5 |
| v0.28.1 | [49486392574](https://github.com/c4milo/colibri/actions/runs/49486392574) | 2 | 0xd49 | 40,000 | 1 to 2 |
| v0.28.2 | [49442485539](https://github.com/c4milo/colibri/actions/runs/49442485539) | 1 | 0xd49 | 40,000 | 3 to 4 |
| v0.28.2 | [49442485539](https://github.com/c4milo/colibri/actions/runs/49442485539) | 2 | 0xd84 | ≥ 80,000 | 5 |
| v0.28.2 | [49467904149](https://github.com/c4milo/colibri/actions/runs/49467904149) | 1 | 0xd49 | 40,000 | 3 to 4 |
| v0.28.2 | [49467904149](https://github.com/c4milo/colibri/actions/runs/49467904149) | 2 | 0xd49 | 40,000 | 1 to 2 |
| v0.28.3 | [49486290980](https://github.com/c4milo/colibri/actions/runs/49486290980) | 1 | 0xd49 | 40,000 | 3 to 4 |
| v0.28.3 | [49486290980](https://github.com/c4milo/colibri/actions/runs/49486290980) | 2 | 0xd49 | 40,000 | 3 to 4 |

Run 49052406599 drew v0.28.1's charts, run 49467904149 drew v0.28.2's, and run 49486290980 drew
v0.28.3's.

At 60,000 req/s over h3, the jobs on part 0xd49 show 27 p99 values, in two groups:

- **The round holds.** The p99 is 0.11 to 1.68 ms.
- **The round falls behind.** The p99 is 184 to 1,035 ms.

None of the 27 values falls between the two groups. The reports do not show the other 18
rounds. The server's core is 0.95 busy or more at that rate. So 60,000 req/s is at the limit of
colibri's h3 server on that CPU, and each round there either holds or falls behind.

At 40,000 req/s the server's core on part 0xd49 is 0.80 to 0.83 busy in every job. On part 0xd84
it is 0.49 busy.

## The four faults

1. **A job's value is a step of a ladder.** Near h3's limit the rates are 40,000, 60,000 and
   80,000 req/s. A job whose rounds at 60,000 hold four times in five falls to 40,000. The value
   then moves one step, and a step always passes the threshold of 5%.
2. **The worse job decides the mark.** `bench/chart_jobs.py` draws the worse job's point, and
   `latency.json` keeps that one value. Under today's rule a job holds 60,000 req/s in 3 of 9
   jobs on part 0xd49. So the worse of two jobs holds it about one time in ten, and two jobs of
   one release set the mark.
3. **The mark gives the ladder's step as a share.** The same step reads ▼33% from 60,000 to
   40,000 req/s and ▲50% from 40,000 to 60,000 req/s. Neither share is a measure of colibri.
4. **A chart compares the CPU model of the first job alone.** `chart_jobs.combine` joins the
   machines of the jobs with `; `. `Change.read` in `bench/chart_change.py` keeps the text before
   the first comma. So a run whose second job ran on part 0xd84 still compares with the previous
   release. Design §8 step 13u says that values of two CPU models do not compare.

## Ruling

The owner ruled the three points below on 2026-12-15. They answer the five questions of
[colibri#179](https://github.com/c4milo/colibri/issues/179).

1. **The latency chart marks the cost of a request below the limit.** The chart takes the
   server's busy share at the highest rate that every job of both releases held. It marks that
   share with rule 5 of decision 185: 5% or more, in every job, in one direction. For h3 on part
   0xd49 that rate is 40,000 req/s, where the share was 0.80 to 0.83 in every job of the latency
   runs. The run of h3 under `--waits` gave 0.850 and 0.856 there, in two jobs whose limits
   differ by 9%.
   - **Amended on 2026-12-16:** the chart takes the highest such rate where each share is under
     0.95, `BUSY_FULL` of `bench/report_throughput.py`. A full core shows no change of cost. Over
     h2 and h2 over TLS, v0.28.2 and v0.28.3 held 160,000 req/s with a share of 1.00 in every
     job. Under the amendment those panels compare at 80,000 req/s, with shares of 0.85 to
     0.91.
2. **The chart draws each highest sustained rate with no mark.** The drawn value stays the worse
   job's point (design §8 step 13f.7), under today's rule of `sustained`. Near a limit that value
   measures the runner's speed, as the run of h3 under `--waits` showed, so a change of it gets
   no ▲ or ▼.
3. **A chart compares only jobs of one CPU model.** Each chart's file names the CPU model of each
   job. A chart compares the jobs of the previous release's model, leaves out a job of another
   model, and says so. With no such job in this release, it marks nothing. This point applies to
   the three charts. It does not remove the noise of two runners of one model: in the run of h3
   under `--waits`, two jobs on part 0xd49 took 52,200 and 58,400 cycles a request. Point 1 reads
   a rate below each runner's limit for that reason.
4. **The rates, the jobs and the rounds stay as they are.** The first release under points 1 to 3
   marks no latency change, since the chart's method changes (design §8 step 13u).

## What it costs

- The busy share measures the cost of a request under paila's load. The CPU chart measures that
  cost too, under h2load. Point 1 adds it to the latency chart, which has no other mark of cost.
- A change of a limit gets no mark. A reader of the notes sees the drawn value move and no ▲ or
  ▼, and reads the cost mark for the cause.
- The step that builds this changes `bench/chart.py`, `bench/chart_jobs.py` and
  `bench/chart_change.py`, and their tests. Each change gets its mutations, as for step 13f.7.

## Alternatives

- **The proposal's points 1 to 3, which the owner ruled out on 2026-12-15.** Point 1 gave each
  round its own verdict, and listed each round in the report. Point 2 made a job hold a rate only
  where every round held it. Point 3 marked a change of a limit from the rounds held, pooled over
  the jobs of each release, by a one-sided Fisher exact test at α 0.05. The run of h3 under
  `--waits` showed that the rounds of one job agree, and that the runner's speed decides the
  limit. So the counts of point 3 count the runners, and its test gives a p too low. Rounds of one
  job share a runner: two jobs on part 0xd49 held 1 or 2 rounds of 5, and seven held 3 or more.
  A test with the job as its unit has two jobs a side, and no pair of counts reaches α 0.05.
- **A rate holds where the median round holds it.** This was the first draft of this decision.
  Under it, 7 of 9 jobs on part 0xd49 hold 60,000 req/s, so the worse of two jobs holds it about
  six times in ten. The drawn value then changes between two releases about half the time, and
  a server that falls behind in 2 rounds of 5 still holds the rate.
- **A mark only where every job moved, as the bar charts do.** With two jobs a side this mark
  passes about 6% to 10% of releases with no change, and it misses many real changes.
- **A rate holds where four rounds of five hold it.** It moves the threshold of the drawn value,
  but each job still gives one step of the ladder.
- **More rounds or more jobs.** v0.23.0's latency jobs ran 80 and 84 minutes (design §8
  step 13f.7), and each release tag already takes about four hours of runner time (decision 185).
- **Rates between the steps near each limit, such as 50,000 and 70,000 req/s for h3.** Each rate
  adds a load to each ladder of each server. A step of 17% or 20% still passes 5%, so the drawn
  value still jumps, and under this ruling the chart marks no limit.
- **A baseline of several releases of one CPU model.** It gives a test of round counts more
  rounds. It also hides a change that the release before this one made.
- **The worse job of each release, as today.** One job of one release sets the mark. v0.28.1
  alone held 60,000 req/s in all 5 rounds of two jobs, in 3 or 4 of the third, and in 1 or 2 of
  the fourth.

## What the run over h3 showed

The `--waits` mode records colibri's and axum's h3 servers at 40,000, 60,000 and 80,000 req/s,
since design §8 step 13j's entry of 2026-12-15. Its first run measured commit 2c26f3e6 in two
jobs, both on part 0xd49
([run 49705514387](https://github.com/c4milo/colibri/actions/runs/49705514387)).

- **Job 1 held 60,000 req/s in each of 5 rounds.** The p99 was 0.17 to 0.36 ms, and the server's
  core was 0.958 busy.
- **Job 2 fell behind at 60,000 req/s in each of 5 rounds.** The p99 was 396 to 748 ms, paila
  reached 56,050 to 59,100 req/s, and the core was 1.000 busy.
- **Both jobs fell behind at 80,000 req/s in each round,** with the core 1.000 busy.

A round that fell behind showed no stall. The server's longest gap between two datagrams was
0.4 to 1.3 ms, its longest wait for the core was under 0.75 ms, and no datagram was dropped. At
80,000 req/s its longest run without a sleep was 0.5 to 1 s. At 60,000 req/s in job 2 its sleeps
had a median of 0.016 ms, and `perf stat` counted its core 1.000 busy. So the server runs out of
CPU, and its queue grows. The two jobs ran 89,700 and 88,800 instructions a request. Job 2 took
12% more cycles a request, 58,400 against 52,200, so its limit is near 57,500 req/s and job 1's
near 62,600.

So a job holds 60,000 req/s or not by the speed of its runner. The rounds of one job agree.
Each load of `--waits` runs 11 s on new connections, but the ladder runs each rate for 5 s on
the connections of the rate before. The ladder's rounds that differ in one job may come from
small changes of the runner's speed near the limit. This run does not show whether v0.28.2 made
a round fall behind more often.

## The question that stays open

The run of h3 under `--waits` does not show whether v0.28.2 made a round fall behind more often.
Under this ruling the chart does not ask: it marks the cost below the limit, and the cost did not
change.
