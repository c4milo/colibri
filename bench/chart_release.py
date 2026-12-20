"""The charts of a release, drawn and published once the runs of bench.yml on its tag have ended
(decision 185, design §8 steps 94, 128 and 131). It draws bench/chart.py's six charts from the runs' reports,
each against the same chart's file of values of the previous release, and writes what moved into
a section of the release's notes. With `--publish` it also:
- attaches each chart and its file of values to the tag's GitHub release;
- writes the files as the one commit of the branch `charts`, which the README shows each chart from;
- names that commit `refs/charts/<tag>` too, so that it stays when the next release writes the branch;
- puts the section in the release's notes, in place of an earlier one, with each chart shown from
  that commit.

    python3 bench/chart_release.py <reports> <tag> <runs> [--publish]
    python3 bench/chart_release.py --test

<reports> holds a folder `bench-report-<chart>-<job>` for each job of each run, with its
`bench-report.md`, as `gh run download` writes the artifacts of a run on a tag. <runs> names the
run of each chart: one run for all six, or six joined by commas in the order cpu, throughput,
latency, websocket, websocket-throughput, websocket-latency. The charts and their files of values go to `<reports>/charts`, and the section to
`<reports>/charts/notes.md`, and to the run's summary when GITHUB_STEP_SUMMARY names a file.

The previous release is the tag before <tag> in version order. Its files of values are its
release's assets, and a chart whose file the release lacks compares with nothing.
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
CHARTS = (("cpu", "CPU time a request"), ("throughput", "Throughput"), ("latency", "Latency"),
          ("websocket", "WebSocket CPU time a message"), ("websocket-throughput", "WebSocket throughput"),
          ("websocket-latency", "WebSocket latency"))
# The unit of the rate that the notes name beside a mark of a latency chart.
RATE_UNITS = {"latency": "req/s", "websocket-latency": "msg/s"}
# Where GitHub serves a file of a commit as itself, so that a page shows a chart as an image.
RAW = "https://raw.githubusercontent.com"
# The title of a chart for a reader who does not see it, which its image in the notes carries.
SVG_TITLE = re.compile(r'<title id="t">([^<]*)</title>')
# The heading of the notes' section that this script writes, and replaces on a second run.
SECTION = "## Charts"
# A release tag: v and three numbers.
TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
# The repository whose runs the notes link to.
REPOSITORY = "c4milo/colibri"
# The branch that holds the latest release's charts, and the name its one commit carries.
BRANCH = "charts"
AUTHOR = ("github-actions[bot]", "41898182+github-actions[bot]@users.noreply.github.com")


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
    """The report of each job of chart `kind`, in the order of the jobs. A folder's name ends
    with its job's number, so the websocket chart takes no folder of websocket-throughput."""
    prefix = f"bench-report-{kind}-"
    folders = sorted((folder for folder in pathlib.Path(reports).glob(f"{prefix}*") if folder.name[len(prefix):].isdigit()),
                     key=lambda folder: folder.name)
    paths = [folder / "bench-report.md" for folder in folders if (folder / "bench-report.md").exists()]
    if not paths:
        raise SystemExit(f"chart_release.py: {reports} holds no report of the {kind} chart")
    return paths


def run_of(runs):
    """The run of each chart, from one run for all of them or one for each, joined by commas."""
    named = runs.split(",")
    if len(named) == 1:
        named = named * len(CHARTS)
    if len(named) != len(CHARTS) or not all(run.isdigit() for run in named):
        raise SystemExit(f"chart_release.py: {runs} names no run, or not one for each of {len(CHARTS)} charts")
    return {kind: run for (kind, _), run in zip(CHARTS, named)}


def release_download(tag, folder):
    """Puts the files of values that release `tag` holds in `folder`. A release with none, or no
    release, puts nothing there."""
    subprocess.run(["gh", "release", "download", tag, "--pattern", "*.json", "--dir", str(folder)],
                   check=False, capture_output=True)


def previous_values(previous, folder, download=release_download):
    """Puts the previous release's file of values of each chart in `folder`, from its release's
    assets, and gives the files it found. It empties `folder` first, so that a file an earlier run
    left there does not stand in."""
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    if previous is None:
        return {}
    download(previous, folder)
    found = {}
    for kind, _ in CHARTS:
        path = folder / f"{kind}.json"
        if path.exists():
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
    change.read(current.get("models") or [current["machine"]], current["commit"])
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
            # A latency chart's mark compares the busy shares at one rate: the notes name it.
            rate = f" at {change.busy_compared(key)[0]:,} {RATE_UNITS[kind]}" if "busy" in record else ""
            moved.append(f"{record['label']} {arrow}{abs(share) * 100:.0f}%{rate}")
    if not moved:
        return f"No value of colibri moved 5% or more since {change.tag}.{change.left_out_words()}"
    return f"Since {change.tag}: " + ", ".join(moved) + f".{change.left_out_words()}"


def notes(out, previous, runs, commit=None):
    """The notes' section: each chart, the run it came from, and what moved since the previous
    release. With `commit`, the commit of the branch that holds the charts, each chart follows
    its line as an image."""
    lines = [SECTION, "", "The charts of the README, drawn from the runs of `bench.yml` on this tag. ▲ marks "
             "colibri's value 5% or more better than the previous release's in every job, and ▼ one that much "
             "worse. A value that the load tool and not the server set is not marked. Each latency chart marks "
             "colibri's busy share at the highest rate each job held, and no highest sustained rate. A mark reads "
             "only the jobs of the previous release's CPU model.", ""]
    for kind, title in CHARTS:
        link = f"https://github.com/{REPOSITORY}/actions/runs/{runs[kind]}"
        lines.append(f"- **{title}** ([run {runs[kind]}]({link})): {changes(kind, out, previous)}")
        if commit is not None:
            lines += ["", f"  ![{shown_as(out, kind)}]({RAW}/{REPOSITORY}/{commit}/{kind}.svg)", ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def shown_as(out, kind):
    """The words that stand for chart `kind` where its image does not show: the chart's own title."""
    title = SVG_TITLE.search((out / f"{kind}.svg").read_text())
    if title is None:
        raise SystemExit(f"chart_release.py: {kind}.svg holds no title")
    # A bracket would end the image's words in Markdown.
    return title.group(1).replace("[", "(").replace("]", ")")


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


def publish(out, tag, previous, runs):
    """Attaches the charts to the release, writes the branch, and puts the section in the release's
    notes, with each chart shown from the branch's commit."""
    files = sorted(str(path) for path in out.glob("*") if path.suffix in (".svg", ".json"))
    subprocess.run(["gh", "release", "upload", tag, *files, "--clobber"], check=True)
    commit = write_branch(files, tag)
    body = subprocess.run(["gh", "release", "view", tag, "--json", "body", "--jq", ".body"],
                          check=True, capture_output=True, text=True).stdout
    notes_file = out / "release-notes.md"
    notes_file.write_text(with_section(body, notes(out, previous, runs, commit)))
    subprocess.run(["gh", "release", "edit", tag, "--notes-file", str(notes_file)], check=True)


def write_branch(files, tag):
    """Writes `files` as the one commit of the branch, in a worktree of its own, and gives the
    commit. The next release writes the branch anew, so the ref `refs/charts/<tag>` names the commit
    too: the release's notes show each chart from it. GitHub serves a commit that no ref names
    until it collects it, so a push of that ref that fails warns and does not stop the release."""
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
            commit = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
            subprocess.run([*git, "push", "-q", "--force", "origin", f"HEAD:refs/heads/{BRANCH}"], check=True)
            kept = subprocess.run([*git, "push", "-q", "--force", "origin", f"HEAD:refs/{BRANCH}/{tag}"], check=False)
            if kept.returncode != 0:
                print(f"chart_release.py: warning: no ref refs/{BRANCH}/{tag} keeps commit {commit}", file=sys.stderr)
            return commit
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
        publish(out, tag, previous, runs)


def reports_folder(scratch, jobs=2):
    """A folder of reports as a run on a tag downloads them, from bench/chart.py's test reports."""
    texts = dict(chart.TEST_REPORTS)
    for kind, _ in CHARTS:
        for job in range(1, jobs + 1):
            folder = pathlib.Path(scratch, f"bench-report-{kind}-{job}")
            folder.mkdir(parents=True)
            (folder / "bench-report.md").write_text(texts[kind])
    return pathlib.Path(scratch)


def test_names():
    tags = ["v0.3.0", "v0.24.0", "v0.25.0", "v0.25.1", "charts", "v1.0"]
    assert previous_tag("v0.25.1", tags) == "v0.25.0" and previous_tag("v0.24.0", tags) == "v0.3.0"
    assert previous_tag("v0.3.0", tags) is None and previous_tag("v0.26.0", tags) == "v0.25.1"
    assert run_of("7") == {kind: "7" for kind, _ in CHARTS} and len(CHARTS) == 6
    assert run_of("1,2,3,4,5,6") == {"cpu": "1", "throughput": "2", "latency": "3", "websocket": "4",
                                     "websocket-throughput": "5", "websocket-latency": "6"}
    for wrong in ("1,2", "a", "1,2,3,4", "1,2,3,4,5,x", "1,2,3,4,5,6,7"):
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
        runs = run_of("41,42,43,44,45,46")
        out = reports / "charts"
        draw(reports, "v0.2.0", runs, {}, out)
        for kind, _ in CHARTS:
            values = json.loads((out / f"{kind}.json").read_text())
            assert values["release"] == "v0.2.0" and values["run"] == runs[kind], values
        # Every chart read both jobs, and the websocket chart took the reports of its own run alone.
        for kind, said in (("latency", "the worse of its 2 jobs"), ("websocket-latency", "the higher p99 of its 2 jobs")):
            assert said in (out / f"{kind}.svg").read_text(), kind
        assert [path.parent.name for path in report_paths(reports, "websocket")] == ["bench-report-websocket-1", "bench-report-websocket-2"]
        for kind in ("cpu", "throughput", "websocket", "websocket-throughput"):
            values = json.loads((out / f"{kind}.json").read_text())["values"]
            assert all(len(record["jobs"]) == 2 for record in values.values()), values
        first = notes(out, {}, runs)
        assert "([run 42](https://github.com/c4milo/colibri/actions/runs/42))" in first, first
        assert "- **WebSocket CPU time a message** ([run 44](https://github.com/c4milo/colibri/actions/runs/44))" in first, first
        assert "- **WebSocket latency** ([run 46](https://github.com/c4milo/colibri/actions/runs/46))" in first, first
        assert first.count("No earlier release's values compare with it.") == len(CHARTS) and "![" not in first, first
        test_shown(out, runs, first)
        # Against itself, nothing moved.
        again = notes(out, {kind: out / f"{kind}.json" for kind, _ in CHARTS}, runs)
        assert again.count("No value of colibri moved 5% or more since v0.2.0.") == len(CHARTS), again
        # A release from before the WebSocket charts holds no file of their values, and each
        # then compares with nothing.
        earlier = notes(out, {kind: out / f"{kind}.json" for kind, _ in CHARTS[:3]}, runs)
        assert earlier.count("No value of colibri moved 5% or more since v0.2.0.") == 3, earlier
        assert earlier.count("No earlier release's values compare with it.") == 3, earlier
        # A chart with no report stops the run.
        shutil.rmtree(reports / "bench-report-throughput-1")
        shutil.rmtree(reports / "bench-report-throughput-2")
        try:
            draw(reports, "v0.2.0", runs, {}, out)
        except SystemExit as error:
            assert "no report of the throughput chart" in str(error), error
        else:
            raise AssertionError("a chart with no report was drawn")


def test_shown(out, runs, plain):
    # With the commit that holds the charts, each chart follows its line as an image from that
    # commit, under the chart's own title, and the lines are the ones of the notes without it.
    shown = notes(out, {}, runs, "0123abcd")
    assert [line for line in shown.splitlines() if line and not line.startswith("  ![")] == [line for line in plain.splitlines() if line]
    assert shown.count("](https://raw.githubusercontent.com/c4milo/colibri/0123abcd/") == len(CHARTS), shown
    assert ("- **WebSocket latency** ([run 46](https://github.com/c4milo/colibri/actions/runs/46)): No earlier release's values "
            "compare with it.\n\n  ![The latency distribution of each WebSocket server at one rate, colibri against other servers]"
            "(https://raw.githubusercontent.com/c4milo/colibri/0123abcd/websocket-latency.svg)\n") in shown, shown
    # The section that holds the images takes the place of an earlier one whole.
    body = with_section("intro\n\n" + plain + "\n## Checked\n\nkept\n", shown)
    assert body == "intro\n\n" + shown + "\n## Checked\n\nkept\n", body
    for kind, _ in CHARTS:
        assert "[" not in shown_as(out, kind) and shown_as(out, kind), kind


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
        test_moved_latency(out, record)


def test_moved_latency(out, record):
    # The highest sustained rate doubles and gets no mark (decision 190, ruling 2). The busy share
    # falls 10% at 40,000 req/s, the highest rate every job of both releases held, and the notes
    # name that rate (ruling 1).
    method = {"rates": [20000, 40000, 80000], "jobs": 2, "load": None}
    latency = {"h3": {"label": "h3", "value": 40000, "higher_is_better": True, "method": method, "unmarked": True},
               "h3 busy": {"label": "h3 busy share", "value": 0.72, "higher_is_better": False, "method": method,
                           "busy": {"20000": [0.4, 0.4], "40000": [0.72, 0.7]}}}
    current = {**record, "chart": "latency", "models": ["Neoverse-N2", "Neoverse-N2"], "values": latency}
    (out / "latency.json").write_text(json.dumps(current))
    was = {"h3": {**latency["h3"], "value": 20000},
           "h3 busy": {**latency["h3 busy"], "busy": {"20000": [0.4, 0.4], "40000": [0.8, 0.8]}}}
    earlier = out / "previous-latency.json"
    earlier.write_text(json.dumps({**record, "chart": "latency", "release": "v0.1.0", "values": was}))
    assert changes("latency", out, {"latency": earlier}) == "Since v0.1.0: h3 busy share ▲10% at 40,000 req/s."
    # A second job on another CPU model is left out of the mark, and the notes say so.
    current["models"] = ["Neoverse-N2", "0xd84"]
    current["values"]["h3 busy"]["busy"]["40000"] = [0.72, 0.9]
    (out / "latency.json").write_text(json.dumps(current))
    assert changes("latency", out, {"latency": earlier}) == ("Since v0.1.0: h3 busy share ▲10% at 40,000 req/s. "
                                                            "No mark reads job 2, which ran on another CPU model.")
    # The WebSocket latency chart's rate is of messages.
    (out / "websocket-latency.json").write_text(json.dumps({**current, "chart": "websocket-latency"}))
    assert changes("websocket-latency", out, {"websocket-latency": earlier}).startswith("Since v0.1.0: h3 busy share ▲10% at 40,000 msg/s.")


def test_previous():
    with tempfile.TemporaryDirectory() as scratch:
        # A release with no assets, or no previous release, compares with nothing.
        nothing = lambda tag, folder: None
        assert previous_values("v0.1.0", pathlib.Path(scratch, "previous"), nothing) == {}
        assert previous_values(None, pathlib.Path(scratch, "none"), nothing) == {}

        # Each file a release holds is found, and a chart whose file it lacks is not.
        def assets(tag, folder):
            (folder / "cpu.json").write_text(json.dumps({"version": 1, "release": tag, "values": {}}))
        found = previous_values("v0.1.0", pathlib.Path(scratch, "assets"), assets)
        assert sorted(found) == ["cpu"], found
        assert json.loads(found["cpu"].read_text()) == {"version": 1, "release": "v0.1.0", "values": {}}, found
        # A file an earlier run left in the folder does not stand in for the release's.
        left = pathlib.Path(scratch, "left")
        left.mkdir()
        (left / "cpu.json").write_text(json.dumps({"version": 1, "release": "v0.0.9", "values": {}}))
        assert previous_values("v0.0.9", left, nothing) == {} and not (left / "cpu.json").exists()


def test():
    test_names()
    test_section()
    test_drawn()
    test_moved()
    test_previous()
    print("chart_release.py: ok")


if __name__ == "__main__":
    main(sys.argv)
