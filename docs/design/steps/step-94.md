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
- **`bench/chart.py` and `bench/chart_change.py`** mark a value only where every job moved
  (decision 185, rule 5). Each bar chart takes the reports of each job, draws the first, and keeps
  colibri's value in each job, and whether the load tool set it. The latency chart keeps the rates
  where oha set colibri's latency. A change across such a rate, or of a ≥ bar, gets no mark.
  `bench/chart_release.py` gives every chart both jobs, and its notes name both rates of a latency
  change. v0.24.0's files of values in `docs/images/` take both jobs and oha's rates from its runs
  316, 317 and 318.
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
  they name that release, and a file an earlier run left does not stand in;
- every chart reads both jobs, and the notes name both rates of a latency change.

`python3 bench/chart.py --test` checks the rule of decision 185, rule 5:

- a value is marked only when every pair of jobs moved one way, and the mark gives the least change;
- a ≥ bar in either job of either release is not marked;
- a fall across a rate where oha set the latency, in either release, is not marked, and the same
  fall with no rate of oha's is;
- the jobs of one chart name one commit.

On v0.25.0's runs 46697833937, 46697855475 and 46697876535, drawn against v0.24.0's files, the
notes mark h3 ▲100%, 20,000 to 40,000 req/s, and nothing else. The first draft, under the rule of
step 13u, marked h2 over TLS ▼7% in CPU time, and h2 ▼50% and h2 over TLS ▼50% in latency too.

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

Each against `python3 bench/chart.py --test` and `python3 bench/chart_release.py --test`, each
CAUGHT:

- the least change taken from the first pair of jobs alone;
- jobs that disagree on the direction still giving a change;
- the greatest change in place of the least;
- a floor still compared;
- oha's rates still compared;
- the rates between two values taken from the lower one and short of the higher one;
- the previous release's rates of oha's ignored;
- a record keeping no facts;
- a previous value of zero still divided by;
- a throughput floor read from the first job alone;
- the latency chart recording no rate of oha's;
- the jobs of two commits taken;
- a bar chart drawn from the second job;
- the release drawing each bar chart from the first job alone;
- a file an earlier run left kept as the previous release's;
- the notes naming no rates.

## `docs/images/` removed, 2026-12-01

v0.25.0's release holds its charts and their files of values, so the next release compares with
those. Nothing read `docs/images/` but the fallback for a release with no files, and the README
shows no image from it. The owner ruled to remove the folder, and the fallback went with it:

- `bench/chart_release.py` takes the previous release's files from its assets alone. A chart whose
  file the release lacks compares with nothing.
- `bench/chart.py` writes `<chart>.svg` in the current folder when the command names no output.
- The two mutations of the fallback above went with its code. Three mutations of
  `previous_values`, each against `python3 bench/chart_release.py --test`, each CAUGHT: a chart
  whose file the release lacks still found; a file an earlier run left kept; and no file of the
  release found.
