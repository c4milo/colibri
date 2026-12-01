# Design §8 step 94: each release tag draws its charts, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 185](../../decisions/0185-each-release-tag-draws-its-charts.md)). A push of a `v*` tag
runs the three runs of the README's charts, and a job draws them and publishes them with the
release. No library code changes.

## What changes

- **`.github/workflows/bench.yml`** runs on a push of a `v*` tag too. Its matrix then runs the
  charts `cpu`, `throughput` and `latency`, each on both runners, under the inputs that each chart
  reads: `--competitors --h11 --h3`, the same with `--throughput`, and `--latency`. Each artifact is
  named `bench-report-<chart>-<job>`. A run a person starts keeps its inputs and its artifacts
  `bench-report-<job>`. The input `release` runs the same as a tag's push for a tag a person
  names, and `reports` names its three runs to draw their reports with no job measuring.
- **The job `charts`**, `bench/chart_release.py (x86-64 Linux, release)`, runs once every run of
  the tag passed, with `contents: write`. It takes the reports and runs
  `python3 bench/chart_release.py reports <tag> <runs> --publish`.
- **`bench/chart_release.py`** finds the previous release by version order. It takes that release's
  files of values from its assets, or else from `docs/images/` of the tree when they name that
  release, as the last charts drawn by hand left them. It draws each chart with `bench/chart.py`,
  writes the notes' section "Charts", and with `--publish` attaches the files to the release, puts
  the section in its notes in place of an earlier one, and writes the files as the one commit of
  the branch `charts`.
- **The README and docs/performance.md** show each chart from the branch `charts`, say how each is
  measured and how to read it, and quote no number of it.
- **CLAUDE.md** names the second job that writes to the repository, and the release charts'
  command. `tools/ci.sh` runs `python3 bench/chart_release.py --test`.

## Check

`python3 bench/chart_release.py --test`, on bench/chart.py's synthetic reports:

- the previous release is the tag before in version order, so v0.3.0 comes before v0.24.0;
- each chart is drawn under the tag, with the run that names it, and the latency chart reads both
  jobs;
- the notes name each run, each value that moved 5% or more with ▲ or ▼, and a previous release on
  another CPU model;
- a second run replaces the notes' section and keeps the notes after it;
- the previous release's own files come before the charts drawn by hand, which stand in only when
  they name that release.

## Mutations

Each against `python3 bench/chart_release.py --test`, each CAUGHT:

- the previous tag taken in the order of the text;
- a later tag counted as previous;
- the latency chart reading the first job alone;
- every value counted as moved;
- a chart on another CPU model still compared;
- a second run adding a section;
- a second run dropping the notes after its section;
- the charts drawn by hand standing in for any release;
- the charts drawn by hand coming before the release's own files;
- one run naming two charts;
- the notes linking no run.
