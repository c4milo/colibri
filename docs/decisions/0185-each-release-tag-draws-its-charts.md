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

A person names a tag in the workflow's input `release` to run the same for that tag, and names its
three runs in `reports`, in the order cpu, throughput and latency, to draw their reports with no
job measuring. v0.25.0's charts came from three runs a person started, through that input.

## What it costs

- Each release tag runs six jobs on the judge's runners, about four hours of runner time.
- The job `charts` holds `contents: write` for the length of one run of a script.

## Alternatives

- **The charts drawn by hand, as before.** A release's charts waited for a person and a commit,
  and the text beside them named numbers that the next release made stale.
- **The charts in `docs/images/` on main, written by the job.** A job that pushes to main writes
  where every change is reviewed. The branch `charts` holds the files alone.
- **The charts as the release's files alone.** GitHub serves them as downloads, and the README
  could not show them.
