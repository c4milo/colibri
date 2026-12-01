"""The charts of a release, drawn and published once the runs of bench.yml on its tag have ended
(decision 185, design §8 step 94). It draws bench/chart.py's three charts from the runs' reports,
each against the same chart's file of values of the previous release, and writes what moved into
a section of the release's notes. With `--publish` it also:
- attaches each chart and its file of values to the tag's GitHub release;
- puts the section in the release's notes, in place of an earlier one;
- writes the files as the one commit of the branch `charts`, which the README shows each chart from.

    python3 bench/chart_release.py <reports> <tag> <runs> [--publish]
    python3 bench/chart_release.py --test

<reports> holds a folder `bench-report-<chart>-<job>` for each job of each run, with its
`bench-report.md`, as `gh run download` writes the artifacts of a run on a tag. <runs> names the
run of each chart: one run for all three, or three joined by commas in the order cpu, throughput,
latency. The charts and their files of values go to `<reports>/charts`, and the section to
`<reports>/charts/notes.md`, and to the run's summary when GITHUB_STEP_SUMMARY names a file.

The previous release is the tag before <tag> in version order. Its files of values are its
release's assets. A release with none, as v0.24.0 before this script, takes them from
`docs/images/` of the tree, where the last charts drawn by hand left them.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import chart
import chart_change

# The charts in the order <runs> names their runs, and each one's title in the notes.
CHARTS = (("cpu", "CPU time a request"), ("throughput", "Throughput"), ("latency", "Latency"))
# The heading of the notes' section that this script writes, and replaces on a second run.
SECTION = "## Charts"
# A release tag: v and three numbers.
TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
# The repository whose runs the notes link to.
REPOSITORY = "c4milo/colibri"
# The branch that holds the latest release's charts, and the name its one commit carries.
BRANCH = "charts"
AUTHOR = ("github-actions[bot]", "41898182+github-actions[bot]@users.noreply.github.com")
# The folder of the charts drawn by hand before this script, which the fallback reads.
HAND_DRAWN = pathlib.Path("docs/images")


def version(tag):
    """The three numbers of a release tag, or None for another name."""
    match = TAG.match(tag)
    return None if match is None else tuple(int(part) for part in match.groups())


def previous_tag(tag, tags):
    """The release tag before `tag` in version order, or None when it is the first."""
    current = version(tag)
    earlier = [name for name in tags if version(name) is not None and version(name) < current]
    return max(earlier, key=version, default=None)


def report_paths(reports, kind):
    """The report of each job of chart `kind`, in the order of the jobs."""
    folders = sorted(pathlib.Path(reports).glob(f"bench-report-{kind}-*"), key=lambda folder: folder.name)
    paths = [folder / "bench-report.md" for folder in folders if (folder / "bench-report.md").exists()]
    if not paths:
        raise SystemExit(f"chart_release.py: {reports} holds no report of the {kind} chart")
    return paths


def run_of(runs):
    """The run of each chart, from one run for all three or three joined by commas."""
    named = runs.split(",")
    if len(named) == 1:
        named = named * len(CHARTS)
    if len(named) != len(CHARTS) or not all(run.isdigit() for run in named):
        raise SystemExit(f"chart_release.py: {runs} names no run, or not one for each of three charts")
    return {kind: run for (kind, _), run in zip(CHARTS, named)}


def release_download(tag, folder):
    """Puts the files of values that release `tag` holds in `folder`. A release with none, or no
    release, puts nothing there."""
    subprocess.run(["gh", "release", "download", tag, "--pattern", "*.json", "--dir", str(folder)],
                   check=False, capture_output=True)


def previous_values(previous, folder, tree=".", download=release_download):
    """Puts the previous release's file of values of each chart in `folder`, from its release's
    assets, or else from the charts drawn by hand when they name that release. Gives the files.
    It empties `folder` first, so that a file an earlier run left there does not stand in."""
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    if previous is None:
        return {}
    download(previous, folder)
    found = {}
    for kind, _ in CHARTS:
        path = folder / f"{kind}.json"
        if not path.exists():
            hand_drawn = pathlib.Path(tree) / HAND_DRAWN / f"{kind}.json"
            values = chart_change.load(hand_drawn)
            if values is None or values.get("release") != previous:
                continue
            shutil.copyfile(hand_drawn, path)
        found[kind] = path
    return found


def draw(reports, tag, runs, previous, out):
    """Draws each chart into `out` with bench/chart.py, against the previous file of values. Each
    chart reads every job: the latency chart draws the worse job's point, and each bar chart draws
    the first job and compares every job with the previous release's."""
    out.mkdir(parents=True, exist_ok=True)
    for kind, _ in CHARTS:
        given = ",".join(str(path) for path in report_paths(reports, kind))
        arguments = ["chart.py", kind, given, runs[kind], str(out / f"{kind}.svg"), "--release", tag]
        if kind in previous:
            arguments += ["--previous", str(previous[kind])]
        chart.main(arguments)


def changes(kind, out, previous):
    """The sentence of the notes that says what moved in chart `kind` since the previous release."""
    current = json.loads((out / f"{kind}.json").read_text())
    change = chart_change.Change(chart_change.load(previous.get(kind)))
    if change.given is None:
        return "No earlier release's values compare with it."
    change.read(current["machine"], current["commit"])
    change.records = current["values"]
    if change.other_machine:
        return f"{change.tag} ran on another CPU model, so it marks no change."
    if change.other_method():
        return f"{change.tag}'s chart measured under another method, so it marks no change."
    moved = []
    for key, record in current["values"].items():
        share = change.share(key)
        if chart_change.moved(share):
            arrow = "▲" if share > 0 else "▼"
            # The latency chart's value is a rate of the ladder oha offers: the notes name both.
            rates = f" ({change.was(key):,} to {record['value']:,} req/s)" if kind == "latency" else ""
            moved.append(f"{record['label']} {arrow}{abs(share) * 100:.0f}%{rates}")
    if not moved:
        return f"No value of colibri moved 5% or more since {change.tag}."
    return f"Since {change.tag}: " + ", ".join(moved) + "."


def notes(out, previous, runs):
    """The notes' section: each chart, the run it came from, and what moved since the previous
    release."""
    lines = [SECTION, "", "The charts of the README, drawn from the runs of `bench.yml` on this tag. ▲ marks "
             "colibri's value 5% or more better than the previous release's in every job, and ▼ one that much "
             "worse. A value that the load tool and not the server set is not marked.", ""]
    for kind, title in CHARTS:
        link = f"https://github.com/{REPOSITORY}/actions/runs/{runs[kind]}"
        lines.append(f"- **{title}** ([run {runs[kind]}]({link})): {changes(kind, out, previous)}")
    return "\n".join(lines) + "\n"


def with_section(body, section):
    """The release's notes with `section` in place of an earlier one of its heading, or after the
    notes when they hold none."""
    lines = (body or "").rstrip("\n").split("\n") if body else []
    if SECTION in lines:
        start = lines.index(SECTION)
        end = next((index for index in range(start + 1, len(lines)) if lines[index].startswith("## ")), len(lines))
        kept = lines[:start] + section.rstrip("\n").split("\n") + ([""] + lines[end:] if end < len(lines) else [])
        return "\n".join(kept) + "\n"
    return "\n".join(lines + ([""] if lines else []) + section.rstrip("\n").split("\n")) + "\n"


def publish(out, tag, section):
    """Attaches the charts to the release, puts the section in its notes, and writes the branch."""
    files = sorted(str(path) for path in out.glob("*") if path.suffix in (".svg", ".json"))
    subprocess.run(["gh", "release", "upload", tag, *files, "--clobber"], check=True)
    body = subprocess.run(["gh", "release", "view", tag, "--json", "body", "--jq", ".body"],
                          check=True, capture_output=True, text=True).stdout
    notes_file = out / "release-notes.md"
    notes_file.write_text(with_section(body, section))
    subprocess.run(["gh", "release", "edit", tag, "--notes-file", str(notes_file)], check=True)
    write_branch(files, tag)


def write_branch(files, tag):
    """Writes `files` as the one commit of the branch, in a worktree of its own."""
    with tempfile.TemporaryDirectory() as scratch:
        tree = pathlib.Path(scratch, "charts")
        subprocess.run(["git", "worktree", "add", "--detach", str(tree)], check=True, capture_output=True)
        try:
            git = ["git", "-C", str(tree), "-c", f"user.name={AUTHOR[0]}", "-c", f"user.email={AUTHOR[1]}"]
            subprocess.run([*git, "checkout", "-q", "--orphan", f"{BRANCH}-{tag}"], check=True)
            subprocess.run([*git, "rm", "-rqf", "."], check=True)
            for path in files:
                shutil.copy(path, tree)
            subprocess.run([*git, "add", "-A"], check=True)
            subprocess.run([*git, "commit", "-qm", f"The charts of {tag}"], check=True)
            subprocess.run([*git, "push", "-q", "--force", "origin", f"HEAD:refs/heads/{BRANCH}"], check=True)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(tree)], check=False)


def main(argv):
    if argv[1:] == ["--test"]:
        test()
        return
    publishing = "--publish" in argv
    argv = [argument for argument in argv if argument != "--publish"]
    if len(argv) != 4 or version(argv[2]) is None:
        sys.exit(__doc__)
    reports, tag, runs = pathlib.Path(argv[1]), argv[2], run_of(argv[3])
    tags = subprocess.run(["git", "tag", "--list", "v*"], check=True, capture_output=True, text=True).stdout.split()
    out = reports / "charts"
    previous = previous_values(previous_tag(tag, tags), reports / "previous")
    draw(reports, tag, runs, previous, out)
    section = notes(out, previous, runs)
    (out / "notes.md").write_text(section)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as file:
            file.write(section)
    print(section, end="")
    if publishing:
        publish(out, tag, section)


def reports_folder(scratch, kinds=("cpu", "throughput", "latency"), jobs=2):
    """A folder of reports as a run on a tag downloads them, from bench/chart.py's test reports."""
    texts = {"cpu": chart.CPU_REPORT, "throughput": chart.THROUGHPUT_REPORT, "latency": chart.LATENCY_REPORT}
    for kind in kinds:
        for job in range(1, jobs + 1):
            folder = pathlib.Path(scratch, f"bench-report-{kind}-{job}")
            folder.mkdir(parents=True)
            (folder / "bench-report.md").write_text(texts[kind])
    return pathlib.Path(scratch)


def test_names():
    tags = ["v0.3.0", "v0.24.0", "v0.25.0", "v0.25.1", "charts", "v1.0"]
    assert previous_tag("v0.25.1", tags) == "v0.25.0" and previous_tag("v0.24.0", tags) == "v0.3.0"
    assert previous_tag("v0.3.0", tags) is None and previous_tag("v0.26.0", tags) == "v0.25.1"
    assert run_of("7") == {"cpu": "7", "throughput": "7", "latency": "7"}
    assert run_of("1,2,3") == {"cpu": "1", "throughput": "2", "latency": "3"}
    for wrong in ("1,2", "a", "1,2,x"):
        try:
            run_of(wrong)
        except SystemExit:
            continue
        raise AssertionError(f"{wrong} named the runs")


def test_section():
    section = "## Charts\n\nnew\n"
    assert with_section("", section) == section
    assert with_section("intro\n", section) == "intro\n\n## Charts\n\nnew\n"
    # A second run replaces its section and keeps the notes after it.
    body = "intro\n\n## Charts\n\nold\n\n## Checked\n\nkept\n"
    assert with_section(body, section) == "intro\n\n## Charts\n\nnew\n\n## Checked\n\nkept\n", with_section(body, section)
    assert with_section("intro\n\n## Charts\n\nold\n", section) == "intro\n\n## Charts\n\nnew\n"


def test_drawn():
    with tempfile.TemporaryDirectory() as scratch:
        reports = reports_folder(scratch)
        runs = run_of("41,42,43")
        out = reports / "charts"
        draw(reports, "v0.2.0", runs, {}, out)
        for kind, _ in CHARTS:
            values = json.loads((out / f"{kind}.json").read_text())
            assert values["release"] == "v0.2.0" and values["run"] == runs[kind], values
        # Every chart read both jobs.
        assert "the worse of its 2 jobs" in (out / "latency.svg").read_text()
        for kind in ("cpu", "throughput"):
            values = json.loads((out / f"{kind}.json").read_text())["values"]
            assert all(len(record["jobs"]) == 2 for record in values.values()), values
        first = notes(out, {}, runs)
        assert "([run 42](https://github.com/c4milo/colibri/actions/runs/42))" in first, first
        assert first.count("No earlier release's values compare with it.") == 3, first
        # Against itself, nothing moved.
        again = notes(out, {kind: out / f"{kind}.json" for kind, _ in CHARTS}, runs)
        assert again.count("No value of colibri moved 5% or more since v0.2.0.") == 3, again
        # A chart with no report stops the run.
        shutil.rmtree(reports / "bench-report-throughput-1")
        shutil.rmtree(reports / "bench-report-throughput-2")
        try:
            draw(reports, "v0.2.0", runs, {}, out)
        except SystemExit as error:
            assert "no report of the throughput chart" in str(error), error
        else:
            raise AssertionError("a chart with no report was drawn")


def test_moved():
    with tempfile.TemporaryDirectory() as scratch:
        out = pathlib.Path(scratch)
        record = {"version": 1, "chart": "cpu", "machine": "Neoverse-N2", "run": "2", "commit": "b", "release": "v0.2.0"}
        values = {"h2": {"label": "h2", "value": 90.0, "higher_is_better": False},
                  "h3": {"label": "h3", "value": 106.0, "higher_is_better": False},
                  "h11": {"label": "h11", "value": 100.0, "higher_is_better": False}}
        (out / "cpu.json").write_text(json.dumps({**record, "values": values}))
        was = {key: {**value, "value": 100.0} for key, value in values.items()}
        previous = out / "previous.json"
        previous.write_text(json.dumps({**record, "release": "v0.1.0", "values": was}))
        assert changes("cpu", out, {"cpu": previous}) == "Since v0.1.0: h2 ▲10%, h3 ▼6%.", changes("cpu", out, {"cpu": previous})
        # The previous release's second job overlaps this one's: nothing moved.
        was["h2"]["jobs"], was["h3"]["jobs"] = [100.0, 88.0], [100.0, 107.0]
        previous.write_text(json.dumps({**record, "release": "v0.1.0", "values": was}))
        assert changes("cpu", out, {"cpu": previous}) == "No value of colibri moved 5% or more since v0.1.0."
        previous.write_text(json.dumps({**record, "release": "v0.1.0", "machine": "Neoverse-V2", "values": was}))
        assert changes("cpu", out, {"cpu": previous}) == "v0.1.0 ran on another CPU model, so it marks no change."
        # A latency value is a rate of oha's ladder, and the notes name both rates.
        method = {"rates": [20000, 40000, 80000], "jobs": 2, "load": None}
        latency = {"h3": {"label": "h3", "value": 40000, "higher_is_better": True, "method": method, "limited": [80000]}}
        (out / "latency.json").write_text(json.dumps({**record, "chart": "latency", "values": latency}))
        earlier = out / "previous-latency.json"
        earlier.write_text(json.dumps({**record, "chart": "latency", "release": "v0.1.0",
                                       "values": {"h3": {**latency["h3"], "value": 20000}}}))
        assert changes("latency", out, {"latency": earlier}) == "Since v0.1.0: h3 ▲100% (20,000 to 40,000 req/s)."


def test_previous():
    with tempfile.TemporaryDirectory() as scratch:
        tree = pathlib.Path(scratch, "tree")
        (tree / HAND_DRAWN).mkdir(parents=True)
        for kind, _ in CHARTS:
            values = {"version": 1, "chart": kind, "machine": "m", "run": "1", "commit": "a", "release": "v0.1.0", "values": {}}
            (tree / HAND_DRAWN / f"{kind}.json").write_text(json.dumps(values))
        # A release with no assets: the charts drawn by hand stand in when they name the release.
        nothing = lambda tag, folder: None
        found = previous_values("v0.1.0", pathlib.Path(scratch, "previous"), tree, nothing)
        assert sorted(found) == ["cpu", "latency", "throughput"], found
        assert previous_values("v0.0.9", pathlib.Path(scratch, "older"), tree, nothing) == {}
        # A file an earlier run left in the folder does not stand in for the release's.
        left = pathlib.Path(scratch, "left")
        left.mkdir()
        (left / "cpu.json").write_text(json.dumps({"version": 1, "release": "v0.0.9", "values": {}}))
        assert previous_values("v0.0.9", left, tree, nothing) == {} and not (left / "cpu.json").exists()
        assert previous_values(None, pathlib.Path(scratch, "none"), tree, nothing) == {}

        # A release's own file comes first.
        def assets(tag, folder):
            (folder / "cpu.json").write_text(json.dumps({"version": 1, "release": tag, "values": {}}))
        found = previous_values("v0.1.0", pathlib.Path(scratch, "assets"), tree, assets)
        assert json.loads(found["cpu"].read_text()) == {"version": 1, "release": "v0.1.0", "values": {}}, found


def test():
    test_names()
    test_section()
    test_drawn()
    test_moved()
    test_previous()
    print("chart_release.py: ok")


if __name__ == "__main__":
    main(sys.argv)
