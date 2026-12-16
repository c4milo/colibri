"""What changed since the previous release, for the charts of bench/chart.py (design §8 step 13u).

A chart records each value it draws for colibri in a file of values beside its SVG,
`<chart>.json`, which a release keeps with its charts (decision 185). A chart drawn with
`--previous <file>`, the same chart's file of the previous release, marks colibri's values:

- a dashed line across colibri's bar at the previous release's value;
- after the bar's label, ▲ and the change when the value is `threshold` or more better, and ▼
  when it is that much worse. The latency chart marks the share of colibri's core that ran
  (its busy share) after each panel's name, and draws no line.

A mark compares every job of each release, and marks only what the server and not the load tool
set (decision 185, rule 5). Two runs of bench.yml run on different runners, and
the two jobs of one run differed by up to 9% on one input, so one job of each release does not
show a change:

- a bar chart's file keeps colibri's value of each job, and a value is marked only when every job
  of this release is `threshold` or more better than every job of the previous one, or that much
  worse. The mark gives the least of those changes;
- a value the load tool set, a throughput bar marked ≥ in a job, is a floor, and is not marked;
- the latency chart's file keeps colibri's busy share in each job at each rate that the job held,
  where the load tool did not set the latency. A mark compares the busy shares at the highest rate
  that every job of both releases held with a share under `BUSY_FULL`: a full core shows no change
  of cost (decision 190, ruling 1 as amended). The file keeps the highest
  sustained rate too, which no mark compares: near a limit it measures the runner (ruling 2).

Two values of runs on different CPU models do not compare. A chart's file names the CPU model of
each job, and a mark reads only the jobs of the previous release's model. The note names each job
it leaves out, and a chart with no job of that model marks nothing and says so (decision 190,
ruling 3). Two values a chart measured under different methods
do not compare either. The latency chart records its method beside each value: the rates the load
tool offered, the load, which names the tool since design §8 step 13f.10, and the count of jobs
whose reports it read (design §8 steps 13f.7 and 13f.8). A
chart whose method differs from the previous release's marks nothing, and says so. connect-zig's charts mark their
changes the same way, with the same threshold and colors.
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import report_throughput

# The least change, as a share of the previous value, that a chart marks better or worse.
threshold = 0.05
# The digits of a share that a comparison with the threshold reads, so that 105 against 100,
# whose quotient a float holds as a hair over 5%, counts as 5% exactly.
share_digits = 9
# The busy share at which a server's core was full, as bench/report_throughput.py reads it. A
# mark of the latency chart compares no share at or above it.
BUSY_FULL = report_throughput.BUSY_FULL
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


def model_of(machine):
    """The CPU model of a machine, which names the model first and the kernel after a comma."""
    return machine.split(",")[0].strip()


def of_model(values, models, model):
    """The values of the jobs that ran on `model`, where `models` names each job's model in order.
    A file before decision 190 names no model of each job, so all of its values count."""
    if not models:
        return list(values)
    return [value for value, each in zip(values, models) if each == model]


def job_words(numbers):
    """`job 2` or `jobs 2 and 3`, for the jobs a note names."""
    if len(numbers) == 1:
        return f"job {numbers[0]}"
    return "jobs " + ", ".join(str(number) for number in numbers[:-1]) + f" and {numbers[-1]}"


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
        self.models = []
        self.left_out = []
        self.commit = None
        self.records = {}
        self.tag = None if previous is None else previous.get("release") or f"run {previous.get('run')}"

    def read(self, machines, commit):
        """Takes the machine of each job of this chart's reports and their commit. It keeps the
        previous release's values only when a job ran on that release's CPU model, and a mark
        then reads the jobs of that model alone (decision 190, ruling 3). A machine names the CPU
        model first and the kernel after a comma, and a new kernel does not stop a comparison."""
        self.models, self.commit = [model_of(machine) for machine in machines], commit
        model = None if self.given is None else self.given.get("machine")
        same_machine = model is not None and model in self.models
        self.machine = model if same_machine else self.models[0]
        self.previous = self.given if same_machine else None
        self.other_machine = self.given is not None and not same_machine
        self.left_out = [number for number, each in enumerate(self.models, 1) if same_machine and each != model]

    def compared(self, values, previous_values):
        """This release's values and the previous release's, each of the jobs on the compared model."""
        return (of_model(values, self.models, self.machine),
                of_model(previous_values, self.previous.get("models"), self.machine))

    def record(self, key, label, value, higher_is_better, method=None, jobs=None, floor=False, limited=None,
               busy=None, unmarked=False):
        """Keeps a value the chart draws, under a key that names it in every release's file, with
        the method it was measured under when the chart names one. `jobs` is the value of each job,
        `floor` says the load tool set the value in a job, and `limited` lists the rates where the
        load tool set the latency. `busy` is {rate: [busy share of each job, or None where the job
        did not hold the rate]}, which a mark of the busy share compares, and `unmarked` keeps a
        value that no mark compares."""
        self.records[key] = {"label": label, "value": value, "higher_is_better": higher_is_better}
        if method is not None:
            self.records[key]["method"] = method
        facts = {"jobs": jobs, "floor": floor, "limited": limited, "busy": busy, "unmarked": unmarked}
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
        """How much better every compared job's value of `key` is than every compared job's value
        of the previous release, as a share of it: below zero when it is worse. None when there is
        nothing to compare, when the load tool set either value, or when no mark compares it."""
        was, record = self.was(key), self.records.get(key)
        if not was or record is None or record.get("unmarked"):
            return None
        previous = self.previous["values"][key]
        if "busy" in record:
            compared = self.busy_compared(key)
            return None if compared is None else least_share(compared[1], compared[2], record["higher_is_better"])
        if limited_between(previous, record):
            return None
        values, previous_values = self.compared(jobs_of(record), jobs_of(previous))
        if not values or not previous_values or not all(previous_values):
            return None
        return least_share(values, previous_values, record["higher_is_better"])

    def busy_compared(self, key):
        """The highest rate that every compared job of both releases held with a share under
        BUSY_FULL, and the busy shares of each release's compared jobs there, or None (decision 190,
        ruling 1 as amended)."""
        busy, previous_busy = self.records[key]["busy"], self.previous["values"][key].get("busy", {})
        for rate in sorted(set(busy) & set(previous_busy), key=int, reverse=True):
            shares, previous_shares = self.compared(busy[rate], previous_busy[rate])
            every = shares + previous_shares
            if shares and previous_shares and all(every) and max(every) < BUSY_FULL:
                return int(rate), shares, previous_shares
        return None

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
                    f"that much worse{dashed}.{self.left_out_words()}")
        if self.other_machine:
            return f"{self.tag} ran on another CPU model, so this chart marks no change since it."
        return None

    def left_out_words(self):
        """The sentence that names the jobs of another CPU model, which no mark reads, or nothing."""
        if not self.left_out:
            return ""
        return f" No mark reads {job_words(self.left_out)}, which ran on another CPU model."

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
            "models": self.models,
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
    change.read(["m"], "c")
    change.record("a", "a", 2.0, True)
    assert change.share("a") is None
    # The previous release's job of another CPU model is left out too, and a file before decision
    # 190 names no model of each job, so each of its values counts.
    previous = {"machine": "m", "models": ["m", "n"], "release": "v0.1.0",
                "values": {"a": {"value": 100.0, "jobs": [100.0, 120.0], "higher_is_better": True}}}
    change = Change(previous)
    change.read(["m, Linux 7.0"], "c")
    change.record("a", "a", 110.0, True, jobs=[110.0])
    assert round(change.share("a"), 9) == 0.1 and change.models == ["m"] and change.left_out == [], change.share("a")
    del previous["models"]
    assert change.share("a") == 0.0
    assert of_model([1, 2], [], "m") == [1, 2] and job_words([2]) == "job 2" and job_words([1, 2, 3]) == "jobs 1, 2 and 3"
    # A busy share of zero, or a job that did not hold the rate, compares at a lower rate.
    change = Change({"machine": "m", "release": "v0.1.0", "values": {"b": {"value": 0.5, "busy": {"1": [0.5], "2": [0.0]}}}})
    change.read(["m"], "c")
    change.record("b", "b", 0.5, False, busy={"1": [0.55], "2": [0.6], "3": [0.9]})
    assert change.busy_compared("b") == (1, [0.55], [0.5]), change.busy_compared("b")
    # A full core shows no change of cost: a share of BUSY_FULL in either release compares at a
    # lower rate, and one just under it compares.
    change.previous["values"]["b"]["busy"].update({"4": [0.9], "5": [0.94]})
    change.records["b"]["busy"].update({"4": [0.949], "5": [BUSY_FULL]})
    assert change.busy_compared("b") == (4, [0.949], [0.9]), change.busy_compared("b")
