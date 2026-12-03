"""What changed since the previous release, for the charts of bench/chart.py (design §8 step 13u).

A chart records each value it draws for colibri in a file of values beside its SVG,
`<chart>.json`, which a release keeps with its charts (decision 185). A chart drawn with
`--previous <file>`, the same chart's file of the previous release, marks colibri's values:

- a dashed line across colibri's bar at the previous release's value;
- after the bar's label, ▲ and the change when the value is `threshold` or more better, and ▼
  when it is that much worse. The latency chart marks colibri's highest sustained rate after
  each panel's name, and draws no line.

A mark compares every job of each release, and marks only what the server and not the load tool
set (decision 185, rule 5). Two runs of bench.yml run on different runners, and
the two jobs of one run differed by up to 9% on one input, so one job of each release does not
show a change:

- a bar chart's file keeps colibri's value of each job, and a value is marked only when every job
  of this release is `threshold` or more better than every job of the previous one, or that much
  worse. The mark gives the least of those changes;
- a value the load tool set, a throughput bar marked ≥ in a job, is a floor, and is not marked;
- the latency chart's file keeps each rate where the load tool and not the server set colibri's
  latency, and a change of the highest sustained rate across such a rate, in either release, is
  not marked.

Two values of runs on different CPU models do not compare, so a chart whose machine differs from
the previous one's marks nothing, and says so. Two values a chart measured under different methods
do not compare either. The latency chart records its method beside each value: the rates the load
tool offered, the load, which names the tool since design §8 step 13f.10, and the count of jobs
whose reports it read (design §8 steps 13f.7 and 13f.8). A
chart whose method differs from the previous release's marks nothing, and says so. connect-zig's charts mark their
changes the same way, with the same threshold and colors.
"""

import json
import pathlib

# The least change, as a share of the previous value, that a chart marks better or worse.
threshold = 0.05
# The digits of a share that a comparison with the threshold reads, so that 105 against 100,
# whose quotient a float holds as a hair over 5%, counts as 5% exactly.
share_digits = 9
# The version of the file of values: a reader refuses a file of another version.
format_version = 1
# The command-line options that name the previous release's file of values and this release.
previous_option = "--previous"
release_option = "--release"
# The style of the marks, which bench/chart.py adds to its style sheet.
STYLE = """.better { fill: #1a7f37; } .worse { fill: #cf222e; }
@media (prefers-color-scheme: dark) { .better { fill: #3fb950; } .worse { fill: #f85149; } }
.was { stroke: var(--ink2); stroke-width: 1.5; stroke-dasharray: 2 2; }"""
# The height a chart adds for its line that explains the marks.
NOTE_HEIGHT = 22


def moved(share):
    """Whether a change moved by the threshold or more."""
    return share is not None and round(abs(share), share_digits) >= threshold


def jobs_of(record):
    """The value of each job that a record keeps, or its one value."""
    return record.get("jobs") or [record["value"]]


def limited_between(previous, record):
    """Whether the load tool and not the server set a value, or, for the latency chart, set the
    latency at a rate above the lower value and at or below the higher one, in either release."""
    if previous.get("floor") or record.get("floor"):
        return True
    low, high = sorted((previous["value"], record["value"]))
    rates = set(previous.get("limited", [])) | set(record.get("limited", []))
    return any(low < rate <= high for rate in rates)


def least_share(values, previous_values, higher_is_better):
    """The least change of any value against any previous value, as a share of the previous
    value: below zero when worse, and zero when two pairs disagree on the direction."""
    shares = []
    for value in values:
        for previous in previous_values:
            change = value / previous - 1
            shares.append(change if higher_is_better else -change)
    if all(share > 0 for share in shares):
        return min(shares)
    if all(share < 0 for share in shares):
        return max(shares)
    return 0.0


def option_value(arguments, option):
    """The arguments without `<option> <value>`, and the value, or None when the option is absent."""
    if option not in arguments:
        return arguments, None
    index = arguments.index(option)
    if index + 1 >= len(arguments):
        raise SystemExit(f"chart.py: {option} names no value")
    return arguments[:index] + arguments[index + 2 :], arguments[index + 1]


def load(path):
    """A file of values, or None when it names no file or holds another version."""
    if path is None or not pathlib.Path(path).exists():
        return None
    values = json.loads(pathlib.Path(path).read_text())
    return values if values.get("version") == format_version else None


class Change:
    """The values a chart draws for colibri, and their changes since the previous release."""

    def __init__(self, previous=None):
        self.given = previous
        self.previous = None
        self.other_machine = False
        self.machine = None
        self.commit = None
        self.records = {}
        self.tag = None if previous is None else previous.get("release") or f"run {previous.get('run')}"

    def read(self, machine, commit):
        """Takes the machine and the commit of this chart's report, and keeps the previous
        release's values only when they ran on the same CPU model. The machine names the CPU model
        first and the kernel after a comma, and a new kernel on the runner does not stop a
        comparison."""
        self.machine, self.commit = machine.split(",")[0].strip(), commit
        same_machine = self.given is not None and self.given.get("machine") == self.machine
        self.previous = self.given if same_machine else None
        self.other_machine = self.given is not None and not same_machine

    def record(self, key, label, value, higher_is_better, method=None, jobs=None, floor=False, limited=None):
        """Keeps a value the chart draws, under a key that names it in every release's file, with
        the method it was measured under when the chart names one. `jobs` is the value of each job,
        `floor` says the load tool set the value in a job, and `limited` lists the rates where the
        load tool set the latency."""
        self.records[key] = {"label": label, "value": value, "higher_is_better": higher_is_better}
        if method is not None:
            self.records[key]["method"] = method
        facts = {"jobs": jobs, "floor": floor, "limited": limited}
        self.records[key].update({name: fact for name, fact in facts.items() if fact})

    def was(self, key):
        """The previous release's value of `key`, or None, also where it was measured under
        another method than this chart's value."""
        if self.previous is None:
            return None
        record = self.previous["values"].get(key)
        if record is None or record.get("method") != self.records.get(key, {}).get("method"):
            return None
        return record["value"]

    def other_method(self):
        """Whether the previous release measured a value this chart records under another method."""
        if self.previous is None:
            return False
        values = self.previous["values"]
        return any(key in values and values[key].get("method") != record.get("method")
                   for key, record in self.records.items())

    def share(self, key):
        """How much better every job's value of `key` is than every job's value of the previous
        release, as a share of it: below zero when it is worse. None when there is nothing to
        compare, or when the load tool set either value."""
        was, record = self.was(key), self.records.get(key)
        if not was or record is None:
            return None
        previous = self.previous["values"][key]
        if limited_between(previous, record) or not all(jobs_of(previous)):
            return None
        return least_share(jobs_of(record), jobs_of(previous), record["higher_is_better"])

    def mark(self, key):
        """The text after a label: ▲ or ▼ and the change, or nothing."""
        change = self.share(key)
        if not moved(change):
            return ""
        kind, arrow = ("better", "▲") if change > 0 else ("worse", "▼")
        return f' <tspan class="{kind}">{arrow}{abs(change) * 100:.0f}%</tspan>'

    def line(self, key, x_of, top, height):
        """A dashed line across a bar at the previous release's value, where `x_of` places a value."""
        was = self.was(key)
        if was is None:
            return None
        x = x_of(was)
        return f'<line class="was" x1="{x:.1f}" y1="{top - 2:.1f}" x2="{x:.1f}" y2="{top + height + 2:.1f}"/>'

    def note(self, what, lines):
        """The line that explains the marks, or None when the chart draws none. `what` names the
        value a mark compares, such as `colibri's value`, and `lines` says whether the chart draws
        the previous release's values as dashed lines."""
        if self.other_method():
            return (f"{self.tag}'s chart offered other rates or another load, or read another count of jobs, "
                    "so this chart marks no change since it.")
        if self.previous is not None:
            dashed = f", and a dashed line {self.tag}'s value" if lines else ""
            return (f"▲ marks {what} {threshold * 100:.0f}% or more better than {self.tag}'s, ▼ one "
                    f"that much worse{dashed}.")
        if self.other_machine:
            return f"{self.tag} ran on another CPU model, so this chart marks no change since it."
        return None

    def note_height(self, what, lines):
        return NOTE_HEIGHT if self.note(what, lines) else 0

    def draw_note(self, parts, what, lines, x, height):
        """The line that explains the marks, at the foot of a chart whose height includes it."""
        note = self.note(what, lines)
        if note:
            parts.append(f'<text class="sub" x="{x}" y="{height - 12}">{note}</text>')

    def write(self, svg_path, chart_name, run, release):
        """Writes the values beside the chart's SVG, as `<chart>.json`."""
        values = {
            "version": format_version,
            "chart": chart_name,
            "machine": self.machine,
            "run": run,
            "commit": self.commit,
            "release": release,
            "values": self.records,
        }
        pathlib.Path(svg_path).with_suffix(".json").write_text(json.dumps(values, indent=1) + "\n")


def test():
    # Every pair of jobs must agree on the direction, and the least change is the one given.
    assert round(least_share([90.0, 95.0], [100.0], False), 9) == 0.05
    assert round(least_share([110.0, 120.0], [100.0, 104.0], True), 9) == round(110 / 104 - 1, 9)
    assert least_share([110.0, 99.0], [100.0], True) == 0.0 and least_share([100.0], [100.0], True) == 0.0
    assert round(least_share([80.0, 90.0], [100.0], True), 9) == -0.1
    # A floor in either release, or a rate the tool limited between the two values, stops a comparison.
    plain = {"value": 4000}
    assert not limited_between(plain, {"value": 2000})
    assert limited_between({"value": 4000, "floor": True}, {"value": 2000})
    assert limited_between(plain, {"value": 2000, "floor": True})
    assert limited_between({"value": 4000, "limited": [4000]}, {"value": 2000})
    assert limited_between(plain, {"value": 2000, "limited": [4000, 8000]})
    # A rate the tool limited at the lower value, or above the higher one, leaves the change to compare.
    assert not limited_between(plain, {"value": 2000, "limited": [2000, 8000]})
    assert jobs_of({"value": 3}) == [3] and jobs_of({"value": 3, "jobs": [3, 4]}) == [3, 4]
    # A record keeps only the facts it was given.
    change = Change()
    change.record("a", "a", 1.0, True, jobs=[1.0, 2.0], floor=False, limited=[])
    change.record("b", "b", 1.0, True, floor=True, limited=[4000])
    assert change.records["a"] == {"label": "a", "value": 1.0, "higher_is_better": True, "jobs": [1.0, 2.0]}, change.records
    assert change.records["b"]["floor"] is True and change.records["b"]["limited"] == [4000], change.records
    # A previous value of zero in a job compares with nothing.
    change = Change({"machine": "m", "release": "v0.1.0", "values": {"a": {"value": 1.0, "jobs": [1.0, 0.0]}}})
    change.read("m", "c")
    change.record("a", "a", 2.0, True)
    assert change.share("a") is None
