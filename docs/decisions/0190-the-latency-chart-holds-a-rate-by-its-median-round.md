# Decision 190: the latency chart holds a rate by its median round, and marks a change only where every job moved

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Proposed on 2026-12-15 for [colibri#179](https://github.com/c4milo/colibri/issues/179). It amends
[decision 185](0185-each-release-tag-draws-its-charts.md), rule 5, and design §8 step 13f.7. The
owner has not ruled on it.

v0.28.2's notes mark h3 ▼33% in latency: colibri's highest sustained rate over h3 fell from
60,000 to 40,000 req/s. A paired measure of v0.28.2 and v0.28.1 on one runner found no change of
instructions or CPU time a request over h3
([run 49523864462](https://github.com/c4milo/colibri/actions/runs/49523864462)). v0.28.1, measured
again on 2026-12-15, held 60,000 req/s in one job and 40,000 req/s in the other
([run 49486392574](https://github.com/c4milo/colibri/actions/runs/49486392574)). So the mark
shows the method of the chart, and not colibri.

## What the reports show

Each run below is a latency run of `bench.yml` on the `ubuntu-24.04-arm` runner, with two jobs
of 5 rounds. The table gives colibri's highest sustained rate over h3 in each job, under the rule
of today and under point 1 below. The column "Rule of today" is the value of each job's report.

| Release | Run | Job | CPU part | Rule of today (req/s) | Point 1 (req/s) |
| --- | --- | ---: | --- | ---: | ---: |
| v0.28.1 | [49052406599](https://github.com/c4milo/colibri/actions/runs/49052406599) | 1 | 0xd49 | 60,000 | 60,000 |
| v0.28.1 | [49052406599](https://github.com/c4milo/colibri/actions/runs/49052406599) | 2 | 0xd49 | 60,000 | 60,000 |
| v0.28.1 | [49486392574](https://github.com/c4milo/colibri/actions/runs/49486392574) | 1 | 0xd49 | 60,000 | 60,000 |
| v0.28.1 | [49486392574](https://github.com/c4milo/colibri/actions/runs/49486392574) | 2 | 0xd49 | 40,000 | 40,000 |
| v0.28.2 | [49442485539](https://github.com/c4milo/colibri/actions/runs/49442485539) | 1 | 0xd49 | 40,000 | 60,000 |
| v0.28.2 | [49442485539](https://github.com/c4milo/colibri/actions/runs/49442485539) | 2 | 0xd84 | ≥ 80,000 | ≥ 80,000 |
| v0.28.2 | [49467904149](https://github.com/c4milo/colibri/actions/runs/49467904149) | 1 | 0xd49 | 40,000 | 60,000 |
| v0.28.2 | [49467904149](https://github.com/c4milo/colibri/actions/runs/49467904149) | 2 | 0xd49 | 40,000 | 40,000 |
| v0.28.3 | [49486290980](https://github.com/c4milo/colibri/actions/runs/49486290980) | 1 | 0xd49 | 40,000 | 60,000 |
| v0.28.3 | [49486290980](https://github.com/c4milo/colibri/actions/runs/49486290980) | 2 | 0xd49 | 40,000 | 60,000 |

Point 1 changes no value of h11, h2 or h2-tls in these ten reports. Run 49052406599 drew
v0.28.1's charts, run 49467904149 drew v0.28.2's, and run 49486290980 drew v0.28.3's.

A report gives the lowest, the median and the highest round of each rate. At 60,000 req/s over
h3, the jobs on part 0xd49 give 27 such p99 values, in two groups:

- **The round holds.** The p99 is 0.11 to 1.68 ms.
- **The round falls behind.** The p99 is 184 to 1,035 ms.

No value falls between the two groups. In the seven jobs with a round that fell behind, the
lowest round reached 49,646 to 59,395 req/s. The server's core is 0.95 busy or more at that
rate. So 60,000 req/s is at the limit of colibri's h3 server on that CPU.

## The four faults

1. **One round decides a rate.** A rate holds only where paila reaches 95% of it in every round.
   One round of five that falls behind moves the job's value down one step.
2. **The worse job decides the mark.** `bench/chart_jobs.py` draws the worse job's point, and
   `latency.json` keeps that one value. The bar charts keep the value of each job, and mark a
   change only where every job moved (decision 185, rule 5). The latency chart does not.
3. **One step of the ladder is far more than 5%.** Near h3's limit the rates are 40,000, 60,000
   and 80,000 req/s. So a value that moves one step always passes the threshold of a mark.
4. **A chart compares the CPU model of the first job alone.** `chart_jobs.combine` joins the
   machines of the jobs with `; `. `Change.read` in `bench/chart_change.py` keeps the text before
   the first comma. So a run whose second job ran on part 0xd84 still compares with the previous
   release. Design §8 step 13u says that values of two CPU models do not compare.

## Proposal

The five points below answer the five questions of
[colibri#179](https://github.com/c4milo/colibri/issues/179). The owner has not ruled on them.

1. **A rate holds where the median round reaches 95% of it.** The other two conditions stay:
   the median p99 stays under the bound, and every request gets 200. The p99 already reads the
   median round, so the reach then reads the rounds in the same way.
2. **The latency chart marks a change only where every job moved, as the bar charts do.**
   `latency.json` keeps the highest sustained rate of each job, for each protocol. A value gets
   a mark only where every job moved against every job of the previous release, in one
   direction. The chart still draws the worse job's point, as step 13f.7 ruled. The rule of
   decision 185 for a rate where paila set the latency stays.
3. **A chart compares only where every job of both releases names one CPU model.** Each chart's
   file names the CPU model of each job. Where two models differ, the chart marks nothing and
   says so, as it does today for a change of the first job's model. This point applies to the
   three charts.
4. **The rates, the jobs and the rounds stay as they are.** Points 1 and 2 remove the false marks of
   these runs without more runner time. A step of 10,000 req/s is still 17% at 60,000 req/s, so
   smaller steps alone do not prevent a mark from one step.
5. **The first release under points 1 and 2 marks no latency change.** The chart records its
   method beside each value (design §8 step 13u). The rule of the reach is part of that method.
   Point 3 changes no method.

Suppose that v0.28.1's chart had used points 1 and 2 too. Then v0.28.2's chart would draw 40,000
req/s and mark nothing, since its job 1 held 60,000 req/s as v0.28.1's two jobs did. v0.28.3's chart
would draw 60,000 req/s and mark nothing, since v0.28.2's job 1 held 60,000 req/s too. Point 1 alone
makes it worse: v0.28.3 would mark h3 ▲50% against v0.28.2's 40,000 req/s. Point 2 alone leaves
v0.28.2's ▼33%, since both of its jobs held 40,000 req/s under the rule of today.

## What it costs

- A rate where two rounds of five fall behind still holds. The report's tables keep the lowest
  round of each rate, so a reader still sees that rounds fell behind.
- A change of h3's latency that only one job shows gets no mark. A real change then needs two
  releases, or a paired measure such as run 49523864462, to show.
- The step that builds this changes `bench/report_latency.py`, `bench/chart.py`,
  `bench/chart_jobs.py` and `bench/chart_change.py`, and their tests. Each change gets its
  mutations, as for step 13f.7.

## Alternatives

- **A rate holds where four rounds of five reach 95% of it.** This depends on the count of rounds,
  and the p99 reads the median round. Two rules over the same rounds then disagree.
- **More rounds or more jobs.** v0.23.0's latency jobs ran 80 and 84 minutes (design §8
  step 13f.7), and each release tag already takes about four hours of runner time (decision 185).
  More rounds narrow the median, but they do not prevent one job from setting the mark.
- **Smaller steps between 40,000 and 80,000 req/s.** Each step adds a load to each ladder of each
  server. A step of 20% or 17% still passes the threshold of 5%.
- **No mark on the latency chart.** The chart then says nothing of a real change of a limit, such as
  a fall from 60,000 to 40,000 req/s in every job.
- **The worse job of each release, as today.** One job of one release sets the mark, and v0.28.1
  alone held 60,000 req/s in three jobs and 40,000 req/s in one.

## The question that stays open

A round at 60,000 req/s over h3 holds with a p99 under 2 ms, or falls behind by 184 ms or more.
This proposal changes how the chart reads such rounds. It does not say why a round falls behind
by hundreds of milliseconds and not by a few. At that rate each report gives a median of no UDP
drop. A separate step can measure it with the `--waits` mode (design §8 step 13j) over h3.
