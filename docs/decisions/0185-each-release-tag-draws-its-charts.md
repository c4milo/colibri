# Decision 185: each release tag draws its charts

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-01 (design §8 step 94). It amends
[decision 47](0047-every-check-runs-on-each-push.md) as amended on 2026-09-30, under which
`.github/workflows/bench.yml` runs when a person starts it and in no push job, and the README's
section on its charts.

Until v0.25.0, a person drew the README's three charts after each release. They started three runs
of `bench.yml` on the tag, drew each chart with `bench/chart.py`, wrote the numbers of each run into
the README and docs/performance.md, and committed the SVGs to `docs/images/`. connect-zig and stdx
already draw their charts on each tag. The owner asked whether colibri did too, and ruled that it
should, as connect-zig does:

1. **Each `v*` tag runs the charts' three runs.** A push of a tag starts `bench.yml`, which runs
   the CPU, throughput and latency runs of the charts, each on the judge's two runners, as a person
   started them by hand. A person still starts every other run.
2. **The job `charts` publishes them.** Once every run of the tag passed, it runs
   `bench/chart_release.py`. The script draws each chart against the same chart's file of values
   of the previous release. It attaches each chart and its file to the tag's GitHub release, and
   puts a section "Charts" in the release's notes, which names each run and each value of colibri
   that moved 5% or more. It writes the files as the one commit of the branch `charts`. GitHub
   serves a release's files as downloads, which no page shows as an image, so the README shows each
   chart from that branch.
3. **A second job writes to the repository.** `charts` writes the release and the branch `charts`,
   and never main. Before, the line coverage badge's job of `ci.yml` was the one job that wrote.
4. **The README and docs/performance.md quote no number of a chart.** They say how each chart is
   measured and how to read it. The release's notes carry what moved, so a new release's charts
   leave no text stale.
5. **A mark compares every job, and only what the server set.** The first draft of v0.25.0's notes
   marked h2 over TLS ▼7% in CPU time, and h2 and h2 over TLS ▼50% and h3 ▲100% in latency. The
   judge's A/B in turns of v0.25.0 against v0.24.0 found no input that lost. The two jobs of
   v0.24.0's CPU run gave h2 over TLS 2,049 and 2,258 ns, and v0.25.0's gave 2,186 and 2,392 ns.
   At 160,000 req/s oha was the limit in both releases: the server ran 29% to 33% of its core. The
   owner ruled:
   - a bar chart's file keeps colibri's value in each job, and a value gets a mark only when every
     job moved 5% or more against every job of the previous release, in one direction;
   - a throughput bar marked ≥, the load tool's value, gets no mark;
   - the latency chart's file keeps the rates where oha set colibri's latency, and a change across
     such a rate, in either release, gets no mark. The notes name both rates of a change.

   v0.24.0's files in `docs/images/` take each job's value and oha's rates from its runs 316, 317
   and 318, so that v0.25.0 compares under the rule. Once v0.25.0's release held its own files,
   the owner ruled to remove `docs/images/` and the fallback that read it (design §8 step 94). v0.25.0's notes mark h3 ▲100%, 20,000 to 40,000
   req/s: in v0.24.0's second job, a request at 40,000 req/s did not get 200.

A person names a tag in the workflow's input `release` to run the same for that tag, and names its
three runs in `reports`, in the order cpu, throughput and latency, to draw their reports with no
job measuring. v0.25.0's charts came from three runs a person started, through that input.

Amended by the owner on 2026-12-03, for design §8 step 13f.10: paila, and not oha, loads the
servers of the latency run. v0.26.0's notes marked h3 ▼50% in latency, 40,000 to 20,000 req/s. In
the second job of [run 47175736441](https://github.com/c4milo/colibri/actions/runs/47175736441),
three requests at 40,000 req/s over h3 failed with "Remote is closing the connection". oha made
that error itself: at its deadline it closes each h3 connection, and a request that it sends after
that fails. colibri sent no GOAWAY. So rule 5 marked a change that the load tool made. The owner
ruled:

- **paila is the one load tool of the latency run.** paila aborts no request at its deadline. It
  waits up to 5 s for each request in flight, and names the side that was the limit of its load.
  Rule 5 reads that verdict: a rate where paila named itself the limit is the load tool's rate.
- **The first release under paila marks no latency change.** The latency chart's method holds its
  load, and the load names its tool. So that release's chart measured under another method than
  the release before it, and marks nothing. The release after it compares as rule 5 says.

Amended on 2026-12-20, for design §8 step 131 and
[decision 193](0193-websocket-has-a-benchmark-a-chart-and-a-gate.md) as amended: a release draws
six charts, and its notes show them.

- **A tag runs six runs.** Decision 193 added the WebSocket chart's run, and its amendment the
  runs of WebSocket throughput and latency.
- **The section "Charts" shows each chart as an image.** The owner asked for the charts in the
  notes of v0.29.0. A release's files are downloads, so each image comes from the commit that
  the job wrote to the branch `charts`, named by its hash: a later release's commit does not
  change an earlier release's notes.
- **The job keeps that commit under `refs/charts/<tag>`.** The branch `charts` holds one commit,
  so the next release leaves this one's commit with no branch. The ref keeps it reachable.

## What it costs

- Each release tag runs six jobs on the judge's runners, about four hours of runner time. Since
  the amendment of 2026-12-20 it runs twelve.
- The job `charts` holds `contents: write` for the length of one run of a script.

## Alternatives

- **The charts drawn by hand, as before.** A release's charts waited for a person and a commit,
  and the text beside them named numbers that the next release made stale.
- **The charts in `docs/images/` on main, written by the job.** A job that pushes to main writes
  where every change is reviewed. The branch `charts` holds the files alone.
- **The charts as the release's files alone.** GitHub serves them as downloads, and the README
  could not show them.
- **A mark from the first job of each release, as before.** It compares two runners, and marked
  noise four times in v0.25.0's first draft.
- **A mark past the spread of each value's rounds.** The rounds of one job ran on one runner, and
  their spread was 1% where the two jobs differed by 9%.
