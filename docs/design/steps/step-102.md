# Design §8 step 102: each chart names the version and the commit it measured, ruled 2026-12-04

[Design §8, the build plan](../../design.md#8-build-plan)

A reader of a chart in the README or in a release could not tell which version it measured. The
subtitle named the run and the commit, and no version. The owner ruled on 2026-12-04 that each
chart names its version and commit on the image itself. stdx, connect-zig and paila use the same
form. No library code changes.

## The ruling

- **Text.** `colibri <version>, commit <commit>`, as `colibri v0.26.3, commit 5e94ced4`. A run on
  a release tag names the tag. A run past a tag names the tag and the count of commits after it,
  as `colibri v0.26.3+4, commit 1a2b3c4d`.
- **Place.** The first line under the title, in the subtitle's font. The line of the run and the
  machine no longer names the commit, so the commit shows once.
- **Source.** The measured checkout, not the drawer's. The bench run writes the version beside the
  commit in its report. A chart exits when it has no version.

## What changes

- **`bench/run_version.sh`**, which `bench/run.sh` and `bench/run_latency.sh` source, gives
  `colibri_version`: `git describe --tags --match 'v[0-9]*'` at the checkout, with `-<n>-g<hash>`
  written as `+<n>`, or `unknown` when no tag is in the history. bench.yml checks out the whole
  history, tags included.
- **`bench/run.sh` and `bench/run_latency_machine.sh`** write `version=` beside the commit in the
  header of each report. The CPU report shows it as `- version:`.
- **`bench/chart.py`** reads the version of each job's report, and draws the line. All jobs of a
  chart must name one version. A report from before this step names none, and the chart takes the
  tag that `--release` names. A chart exits when it has no version of the form `v<x>.<y>.<z>` or
  `v<x>.<y>.<z>+<n>`, or when the report's version and the `--release` tag differ.

## Checks

`python3 bench/chart.py --test`:

- each chart's first line under its title is `colibri v0.2.0, commit 0123abcd`, and the commit
  shows once in the chart;
- a report past a tag draws `colibri v0.2.0+4, commit 0123abcd`;
- a report with no version draws the same chart under `--release v0.2.0`;
- a chart exits on no version, on `unknown` with no `--release`, on a commit in place of a version,
  on a `--release` tag that is not the report's version, and on two jobs of two versions;
- `bench/run_version.sh` names `unknown` with no commit and with no tag, `v0.2.0` on the tag,
  `v0.2.0+3` three commits after it, and does not take a tag that is no release;
- `bench/run.sh` and `bench/run_latency_machine.sh` write `version=` into the header.

`python3 bench/chart_release.py --test` passes unchanged: its reports name the release they draw.

## Mutations

15, each `CAUGHT` against `python3 bench/chart.py --test` and `python3 bench/chart_release.py --test`:

- the CPU chart draws no version line;
- the latency chart draws no version line;
- the throughput chart draws the line after the other lines;
- the line drops the version;
- the line drops the commit;
- a `--release` tag that differs from the report's version is accepted;
- the `--release` tag wins over the report's version;
- a version of any form is accepted;
- two jobs of two versions are accepted;
- the run's line names the commit again;
- `run_version.sh` keeps `-<n>-g<hash>`;
- `run_version.sh` takes any tag;
- `run_version.sh` prints nothing where no tag is in the history;
- `bench/run.sh` writes no `version=`;
- `bench/run_latency_machine.sh` writes no `version=`.
