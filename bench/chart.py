"""The charts of the README's Performance section, drawn from the reports of bench/run.sh.

`cpu` reads the report of `bench/run.sh --competitors --h11 --h3`. For each load of many requests
it draws the CPU time a request of each server: the time the server's threads ran, in user space
and in the kernel, over the requests the load sent. Shorter is better.

`throughput` reads the report of `bench/run.sh --throughput`: for each load of many requests, the
requests a second each server reached under h2load or wrk at full speed, and a bar marked ≥ where
the server's core was not full, so the load tool was the limit. Longer is better.

`latency` reads the report of `bench/run.sh --latency`, and draws each server's p99 at each rate
the load tool offered: paila since design §8 step 13f.10, and oha before it. A filled point is a
rate the server sustained: every request answered 200, 95% of the rate reached in every round,
and p99 under the bound. A hollow point is a rate it did not sustain. It takes the reports of each
job of one run, joined by commas, and then counts a rate as sustained only where every job
sustained it, and draws the worse job's point (bench/chart_jobs.py, design §8 step 13f.7). It
leaves out each rate that the report's column `paila the limit`, or `oha the limit`, marks: the
load tool and not the server set its latency there (design §8 step 13f.8). A rate it leaves out
that the server held still counts as held, since the tool's limit only adds latency and takes
rate away.

`websocket` reads the report of `bench/run.sh --websocket --competitors` (design §8 step 128). For
each WebSocket load it draws the CPU time a message of each server: the time the server's threads
ran over the messages that it echoed. Shorter is better.

Each bar chart gives every other server's value as a multiple of colibri's, each panel on its own
scale. Its title says where colibri is best, where another server ties it, and where another
server is better. Two servers tie when their values differ by no more than the larger of their two
spreads, the noise bench/report.py judges a change by.

<run> is the number of the run of bench.yml that wrote the report. The subtitle names it with the
machine the report names, as docs/performance.md asks of a published number. The first line under
each title names colibri's version and commit, as `colibri v0.26.3, commit 5e94ced4` (design §8
step 102). The version is the report's `version`, which bench/run.sh writes from `git describe`
at the measured commit: a release tag, or a tag and the count of commits after it, as `v0.26.3+4`.
A report from before step 102 names none, and the chart takes the tag that `--release` names. A
chart exits when it has no version, or when the report's version and the tag differ.

Each bar chart takes the reports of each job of one run too, joined by commas. It draws the first
job's report, and its file of values keeps colibri's value of each job.

Each chart writes its SVG to out.svg, or to `<chart>.svg` in the current folder when the command
names none. It writes colibri's values beside the SVG, as `<chart>.json`, under the release that
`--release` names. With `--previous`, the same chart's file of the previous release, each chart
marks colibri's values that moved 5% or more since then with ▲ or ▼, in every job, where the server
and not the load tool set them (bench/chart_change.py, design §8 steps 13u and 94). The latency
chart marks the share of colibri's core that ran, at the highest rate that every job of both
releases held. It marks no change of a highest sustained rate, which near a limit measures the
runner. A mark reads only the jobs of the previous release's CPU model (decision 190).

    python3 bench/chart.py cpu <report.md>[,<report.md>...] <run> [out.svg] [--release <tag>] [--previous <file>]
    python3 bench/chart.py throughput <report.md>[,<report.md>...] <run> [out.svg] [--release <tag>] [--previous <file>]
    python3 bench/chart.py latency <report.md>[,<report.md>...] <run> [out.svg] [--release <tag>] [--previous <file>]
    python3 bench/chart.py websocket <report.md>[,<report.md>...] <run> [out.svg] [--release <tag>] [--previous <file>]
    python3 bench/chart.py --test
"""

import json
import math
import pathlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import chart_change
import chart_jobs
import report_latency

# The loads of many requests the CPU chart draws, and each panel's title.
CPU_INPUTS = (
    ("h11-many", "h11"),
    ("h11-tls-many", "h11 over TLS"),
    ("h2-many", "h2"),
    ("h2-tls-many", "h2 over TLS"),
    ("h3-many", "h3"),
)
# The loads the WebSocket chart draws (design §8 step 128), and each panel's title.
WEBSOCKET_INPUTS = (
    ("websocket-small-many", "64-byte messages"),
    ("websocket-large-many", "16 KiB messages"),
    ("websocket-deflate-many", "compressed 1 KiB messages"),
)
# The protocols of the latency report, and each panel's title.
LATENCY_PROTOCOLS = (("h11", "h11"), ("h2", "h2"), ("h2-tls", "h2 over TLS"), ("h3", "h3"))
# Each server's name in a report, and its name in a chart. The judge's report names colibri
# `change`.
NAMES = {"change": "colibri", "httpz": "http.zig", "fastify": "Fastify", "nethttp": "net/http",
         "chi": "net/http + chi", "uwebsockets": "uWebSockets"}
# The version a report names: a release tag, or a tag and the count of commits after it. The CPU
# report writes it as `- version: v0.26.3`, and the other reports as `version=v0.26.3`.
VERSION = re.compile(r"^(?:- version: |version=)(.*)$", re.M)
VERSION_FORM = re.compile(r"v\d+\.\d+\.\d+(\+\d+)?")
# The CPU parts the latency report names by their MIDR part number.
CPU_PARTS = {"0xd49": "Neoverse-N2"}
# The share of a rate that the load tool must reach for the rate to count as sustained, as
# bench/report_latency.py counts it.
REACHED_SHARE = 0.95
# For each load tool of the latency run: the column of bench/report_latency.py's tables that says
# the tool and not the server set a rate's latency (design §8 step 13f.8), the words that say how
# it measures, and the line under the title on the rates the chart leaves out. A report names its
# tool above its tables, paila since design §8 step 13f.10 and oha before it.
LOAD_TOOLS = {
    "paila": (report_latency.LIMIT_COLUMN, "each timed from its planned instant",
              "A rate where paila named itself the limit, since its own sends left late, measures paila, and the chart leaves it out."),
    "oha": ("oha the limit", "with its latency correction",
            "A rate where the report's column says oha set the latency measures oha, and the chart leaves it out."),
}
# The color of each server in the latency chart, one categorical slot each, in a fixed order:
# blue, orange, aqua, yellow and magenta. The bar charts draw colibri in blue and every other
# server in gray.
SLOTS = {"colibri": "--s1", "net/http + chi": "--s2", "axum": "--s3", "http.zig": "--s4", "Fastify": "--s5"}
NANOSECONDS_PER_MICROSECOND = 1000.0
# A message's time from this many nanoseconds up shows one decimal of a microsecond, and two below.
MESSAGE_TWO_DECIMALS_BELOW = 10000.0
# The longest title line the charts' width holds at the title's font.
TITLE_LEN_MAX = 88
WIDTH = 840
PAD = 24

STYLE = '''<style>
svg { --surface:#fcfcfb; --ink:#0b0b0b; --ink2:#52514e; --muted:#8a8984; --grid:#e4e3df; --other:#a3a29c;
  --s1:#2a78d6; --s2:#eb6834; --s3:#1baf7a; --s4:#eda100; --s5:#e87ba4; }
@media (prefers-color-scheme: dark) {
  svg { --surface:#1a1a19; --ink:#f0efec; --ink2:#c3c2b7; --muted:#8f8e86; --grid:#33332f; --other:#6b6a64;
    --s1:#3987e5; --s2:#d95926; --s3:#199e70; --s4:#c98500; --s5:#d55181; }
}
text { font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: var(--ink); }
.title { font-size: 16px; font-weight: 600; }
.sub { font-size: 12.5px; fill: var(--ink2); }
.panel { font-size: 14px; font-weight: 600; }
.row { font-size: 12.5px; fill: var(--ink2); }
.val { font-size: 11px; font-weight: 600; }
.tick { font-size: 11px; fill: var(--muted); }
.legend { font-size: 12.5px; fill: var(--ink2); }
''' + chart_change.STYLE + '''
</style>'''
# What a bar chart's marks compare, as its note at the foot names it.
BARS_MARKED = "colibri's value in every job"
# What the latency chart's marks compare (decision 190, ruling 1).
LATENCY_MARKED = "colibri's busy share at the highest rate each job held"
# The column of bench/report_latency.py's tables that gives the share of the server's core that ran.
BUSY_COLUMN = report_latency.BUSY_FIGURES[0][0]


def number(text):
    """The first number of a cell such as `6,215.1 (3.38%)` or `2000.00 (1990.00–2010.00)`."""
    return float(text.split()[0].replace(",", ""))


def name_of(variant):
    return NAMES.get(variant, variant)


def cells_of(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def joined(labels):
    return labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1]


def svg_head(height, title, description):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" '
            f'height="{height}" role="img" aria-labelledby="t d">',
            f'<title id="t">{title}</title>', f'<desc id="d">{description}</desc>', STYLE,
            f'<rect width="{WIDTH}" height="{height}" rx="8" fill="var(--surface)"/>']


def heading(title, lines):
    """The title and the lines under it, and the height they take. A title longer than the chart's
    width holds at its font breaks after its first clause."""
    title_lines = [title]
    if len(title) > TITLE_LEN_MAX:
        cut = max(title.rfind(mark, 0, TITLE_LEN_MAX) for mark in (", and ", "; ", ", "))
        if cut < 0:
            # No clause ends within the width, so the line ends with its last whole word.
            cut = title.rfind(" ", 0, TITLE_LEN_MAX) - 1
        title_lines = [title[:cut + 1], title[cut + 2:]]
    parts, y = [], 34
    for line in title_lines:
        parts.append(f'<text class="title" x="{PAD}" y="{y}">{line}</text>')
        y += 22
    for line in lines:
        parts.append(f'<text class="sub" x="{PAD}" y="{y}">{line}</text>')
        y += 18
    return parts, y


def nice_step(high, ticks_max):
    """The smallest of 1, 2 and 5 times a power of ten that marks [0, high] with ticks_max ticks."""
    power = 10 ** math.floor(math.log10(high / ticks_max))
    for factor in (1, 2, 5, 10):
        if high / (factor * power) <= ticks_max:
            return factor * power
    return 10 * power


def bar(x, y, width, height, fill):
    """A bar anchored at x whose far end is rounded."""
    width = max(width, 1)
    radius = min(4, width / 2)
    return (f'<path d="M{x},{y} h{width - radius:.1f} a{radius},{radius} 0 0 1 {radius},{radius} '
            f'v{height - 2 * radius} a{radius},{radius} 0 0 1 {-radius},{radius} h{-(width - radius):.1f} z" '
            f'fill="var({fill})"/>')


def verdict_title(values, labels, lower_wins, what):
    """The panels where colibri is best, the ones where another server ties it, and the ones where
    another server is better. `values` maps each panel to {server: (value, spread)}."""
    best, tied, lost = [], [], []
    for key, label in labels:
        if key not in values:
            continue
        colibri, colibri_spread = values[key]["colibri"]
        sign = 1 if lower_wins else -1
        verdicts = []
        for server, (value, spread) in values[key].items():
            if server == "colibri":
                continue
            noise = max(spread, colibri_spread)
            # Positive: the other server is worse than colibri, past the noise.
            margin = sign * (value - colibri) / colibri
            verdicts.append("lost" if margin < -noise else ("tied" if margin <= noise else "best"))
        (lost if "lost" in verdicts else tied if "tied" in verdicts else best).append(label)
    if len(best) == len(values):
        return f"colibri {what} in each load"
    title = f"colibri {what} in {joined(best)}" if best else "colibri"
    if tied:
        title += f", and ties for it in {joined(tied)}" if best else f" ties for {what.split(' ', 1)[1]} in {joined(tied)}"
    if lost:
        title += f"; another server is better in {joined(lost)}"
    return title


def bars_chart(values, labels, lower_wins, title, lines, unit, axis, description, at_least=None, change=None, facts=None):
    """Panels of bars, two to a row: one panel for each label, colibri first and in blue, the other
    servers in gray, best first, each with its value as a multiple of colibri's. `change` records
    colibri's values and marks each one that moved since the previous release, and `facts` holds
    what it records beside each panel's value: chart_change.Change.record's `jobs` and `floor`."""
    change = change or chart_change.Change()
    panels = [(key, label) for key, label in labels if key in values]
    head, top = heading(title, lines)
    columns, panel_w, gap_x = 2, 384, 24
    rows_y = [top + 16]
    for first in range(0, len(panels), columns):
        rows_max = max(len(values[key]) for key, _ in panels[first:first + columns])
        rows_y.append(rows_y[-1] + 30 + rows_max * 27 + 28)
    height = rows_y[-1] + change.note_height(BARS_MARKED, True)
    parts = svg_head(height, title, description) + head
    for index, (key, label) in enumerate(panels):
        left = PAD + (index % columns) * (panel_w + gap_x)
        marked = (at_least or {}).get(key, ())
        place = (left, rows_y[index // columns], panel_w)
        parts += bars_panel(values[key], (key, label), place, lower_wins, (unit, axis), marked, change, (facts or {}).get(key, {}))
    change.draw_note(parts, BARS_MARKED, True, PAD, height)
    parts.append('</svg>')
    return "\n".join(parts) + "\n"


def bars_panel(servers, panel, place, lower_wins, units, at_least, change, facts):
    """One panel of bars. `panel` is its key and its title, `place` its left, its top and its width,
    and `units` the value's unit and the axis's name."""
    (key, label), (left, y0, panel_w), (unit, axis) = panel, place, units
    bar_h, bar_gap, label_w = 18, 9, 104
    parts = [f'<text class="panel" x="{left}" y="{y0 + 14}">{label}</text>']
    bar_left = left + label_w
    # The room right of the longest bar holds its label.
    bar_room = panel_w - label_w - 120
    colibri = servers["colibri"][0]
    change.record(key, label, colibri, not lower_wins, **facts)
    was = change.was(key)
    # The scale holds the previous release's value too, so that its line stays inside the panel.
    high = max([value for value, _ in servers.values()] + ([was] if was else []))
    step = nice_step(high, 4)
    scale = bar_room / (math.ceil(high / step) * step)
    others = sorted((s for s in servers if s != "colibri"), key=lambda s: servers[s][0], reverse=not lower_wins)
    order = ["colibri"] + others
    rows_y = y0 + 28
    axis_y = rows_y + len(order) * (bar_h + bar_gap)
    tick = 0.0
    while tick <= high + step / 2:
        x = bar_left + tick * scale
        parts.append(f'<line x1="{x:.1f}" y1="{rows_y - 4}" x2="{x:.1f}" y2="{axis_y - bar_gap + 4}" '
                     'stroke="var(--grid)" stroke-width="1"/>')
        parts.append(f'<text class="tick" x="{x:.1f}" y="{axis_y + 10}" text-anchor="middle">{unit(tick, axis=True)}</text>')
        tick += step
    parts.append(f'<text class="tick" x="{left + panel_w - 4}" y="{axis_y + 10}" text-anchor="end">{axis}</text>')
    for row, server in enumerate(order):
        y = rows_y + row * (bar_h + bar_gap)
        value = servers[server][0]
        fill = "--s1" if server == "colibri" else "--other"
        parts.append(f'<text class="row" x="{bar_left - 8}" y="{y + bar_h / 2 + 4:.1f}" text-anchor="end">{server}</text>')
        parts.append(bar(bar_left, y, value * scale, bar_h, fill))
        # The other server's cost as a multiple of colibri's, or colibri's rate as a multiple of
        # the other server's, so that each reads as how far apart the two are.
        ratio = value / colibri if lower_wins else colibri / value
        digits = 1 if ratio >= 10 else 2
        multiple = f"{ratio:.{digits}f}× colibri" if lower_wins else f"colibri {ratio:.{digits}f}×"
        times = "" if server == "colibri" else f", {multiple}"
        label_x, mark = bar_left + value * scale + 6, ""
        if server == "colibri":
            line = change.line(key, lambda held: bar_left + held * scale, y, bar_h)
            if line:
                parts.append(line)
                # The label starts past the line when the previous value lies beyond the bar.
                label_x = max(label_x, bar_left + was * scale + 6)
            mark = change.mark(key)
        parts.append(f'<text class="val" x="{label_x:.1f}" y="{y + bar_h / 2 + 4:.1f}">'
                     f'{"≥ " if server in at_least else ""}{unit(value)}{times}{mark}</text>')
    return parts


def read_cpu(text, inputs=CPU_INPUTS):
    """{input: {server: (nanoseconds a request, spread)}} for each of `inputs` that the report
    holds, and the machine and the commit."""
    values, header = {}, {}
    for line in text.splitlines():
        match = re.fullmatch(r"- ([\w ,]+): (.*)", line.strip())
        if match:
            header.setdefault(match.group(1), match.group(2))
        if not line.startswith("|"):
            continue
        cells = cells_of(line)
        # | input | request | variant | rounds | instructions | user | cycles | system calls | CPU |
        if len(cells) == 9 and cells[0] in dict(inputs):
            spread = float(re.search(r"\(([0-9.]+)%\)", cells[8]).group(1)) / 100
            values.setdefault(cells[0], {})[name_of(cells[2])] = (number(cells[8]), spread)
    machine = ", ".join(header[key] for key in ("cpu", "kernel") if key in header)
    return values, machine, header.get("change", "unknown")


def microseconds(nanoseconds, axis=False):
    return f"{nanoseconds / NANOSECONDS_PER_MICROSECOND:g}" if axis else f"{nanoseconds / NANOSECONDS_PER_MICROSECOND:.1f} µs"


def h3_stacks(values):
    """The subtitle's line that says what axum serves h3 through, when the h3 panel holds axum."""
    return ["Over h3, axum serves through quinn and the h3 crate."] if "axum" in values.get("h3-many", {}) else []


def jobs(readings):
    """The readings of each job of one run, which must name one commit, and colibri's value of
    each panel in each job: {panel: [value]}. A reading's values are its first item."""
    commits = {reading[-1] for reading in readings}
    if len(commits) != 1:
        sys.exit(f"chart.py: the reports name different commits: {sorted(commits)}")
    each = {}
    for reading in readings:
        for panel, servers in reading[0].items():
            if "colibri" in servers:
                each.setdefault(panel, []).append(servers["colibri"][0])
    return each


def cost_readings(texts, inputs, change):
    """The first job's values of `inputs`, its machine and its commit, and the facts of each
    panel: colibri's value in each job. `change` reads each job's machine."""
    readings = [read_cpu(text, inputs) for text in texts]
    values, machine, commit = readings[0]
    require_colibri(values)
    change.read([reading[1] for reading in readings], commit)
    return values, machine, commit, {panel: {"jobs": each} for panel, each in jobs(readings).items()}


def cpu_chart(texts, run, change=None, release=None):
    """The CPU chart of the first job's report, which records colibri's value in each job."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    values, machine, commit, facts = cost_readings(texts, CPU_INPUTS, change)
    title = verdict_title(values, CPU_INPUTS, True, "takes the least CPU time a request")
    lines = [version_line(texts, commit, release),
             "The time the server's threads ran, in user space and in the kernel, over the requests of the load. Shorter is better.",
             "Each server runs on a core of its own. From two other cores, wrk sends 16 connections, and h2load 16 of 10 streams each.",
             *h3_stacks(values),
             f"One run of bench.yml measured all: run {run}, {machine}."]
    return bars_chart(values, CPU_INPUTS, True, title, lines, microseconds, "µs a request",
                      f"{title}. " + described(values, CPU_INPUTS, microseconds), change=change, facts=facts)


def message_time(nanoseconds, axis=False):
    """A message's CPU time in microseconds: an echo of a short message takes under one."""
    if axis:
        return f"{nanoseconds / NANOSECONDS_PER_MICROSECOND:g}"
    digits = 2 if nanoseconds < MESSAGE_TWO_DECIMALS_BELOW else 1
    return f"{nanoseconds / NANOSECONDS_PER_MICROSECOND:.{digits}f} µs"


def no_deflate(values):
    """The subtitle's line that names each server with no bar among the compressed messages, since
    its library has no permessage-deflate."""
    compressed = values.get("websocket-deflate-many")
    if compressed is None:
        return []
    without = sorted({server for servers in values.values() for server in servers} - set(compressed))
    return [f"{joined(without)} {'has' if len(without) == 1 else 'have'} no permessage-deflate."] if without else []


def websocket_chart(texts, run, change=None, release=None):
    """The WebSocket chart of the first job's report (design §8 step 128), which records colibri's
    value in each job."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    values, machine, commit, facts = cost_readings(texts, WEBSOCKET_INPUTS, change)
    title = verdict_title(values, WEBSOCKET_INPUTS, True, "takes the least CPU time a message")
    lines = [version_line(texts, commit, release),
             "The time the server's threads ran, in user space and in the kernel, over the messages that it echoed. Shorter is better.",
             "Each server runs on a core of its own, and sends each binary message back. From two other cores, a client of 8",
             "connections keeps 16 messages on their way on each, and 4 of the 16 KiB ones. The compressed messages run under",
             "permessage-deflate with no context takeover.",
             *no_deflate(values),
             f"One run of bench.yml measured all: run {run}, {machine}."]
    return bars_chart(values, WEBSOCKET_INPUTS, True, title, lines, message_time, "µs a message",
                      f"{title}. " + described(values, WEBSOCKET_INPUTS, message_time), change=change, facts=facts)


def version_line(texts, commit, release):
    """The first line under a chart's title: colibri's version and commit, as
    `colibri v0.26.3, commit 5e94ced4` (design §8 step 102). Every job's report must name one
    version, or none; a report with none takes the tag `release` names."""
    named = {match.group(1).strip() if match else None for match in (VERSION.search(text) for text in texts)}
    if len(named) != 1:
        sys.exit(f"chart.py: the reports name different versions: {sorted(map(str, named))}")
    version = named.pop()
    if version is None or version == "unknown":
        version = release
    if version is None or not VERSION_FORM.fullmatch(version):
        sys.exit(f"chart.py: the report names no version of colibri, and no --release names one: {version}")
    if release is not None and version != release:
        sys.exit(f"chart.py: the report measured {version}, not the release {release}")
    return f"colibri {version}, commit {commit}"


def require_colibri(values):
    if not values or any("colibri" not in servers or len(servers) < 2 for servers in values.values()):
        sys.exit("chart.py: the report holds no panel with colibri and another server")


def described(values, labels, unit):
    return "; ".join(f"{label}: " + ", ".join(f"{server} {unit(value)}" for server, (value, _) in values[key].items())
                     for key, label in labels if key in values) + "."


def load_tool(text):
    """The load tool that a report of bench/run.sh --latency names above its tables."""
    return "paila" if re.search(r"^paila=", text, re.M) else "oha"


def read_latency(text):
    """The bound, the machine, the commit, {protocol: {server: [point]}}, where each point is
    (rate, reached, reached spread, p99, every answer 200, sustained, the load tool the limit), and
    {protocol: {rate: busy share}} of colibri, from a report with the busy shares of design §8
    step 13s."""
    match = re.search(r"median p99 stays under ([0-9.]+) ms", text)
    if not match:
        sys.exit("chart.py: the report names no bound on p99")
    bound = float(match.group(1))
    header = dict(re.findall(r"^(\w+)=(.*)$", text, re.M))
    machine = ", ".join(value for value in (CPU_PARTS.get(header.get("cpu"), header.get("cpu")), header.get("kernel")) if value)
    commit = header.get("colibri", "unknown").split(",")[0]
    runs, busy, protocol, limit_column, busy_column = {}, {}, None, None, None
    limit_name = LOAD_TOOLS[load_tool(text)][0]
    for line in text.splitlines():
        if line.startswith("## "):
            protocol = line[3:].strip()
            continue
        if not line.startswith("|") or protocol not in dict(LATENCY_PROTOCOLS):
            continue
        cells = cells_of(line)
        if cells[0] == "Server":
            # A report before design §8 step 13f.8 has no column that says oha set the latency.
            limit_column = cells.index(limit_name) if limit_name in cells else None
            busy_column = cells.index(BUSY_COLUMN) if BUSY_COLUMN in cells else None
            continue
        # | server | rate | reached | p50 | p99 | p99.9 | all 200 |, and since design §8 step 13s the
        # busy shares, which a point does not need.
        if len(cells) < 7 or not cells[1].isdigit():
            continue
        rate, reached = int(cells[1]), number(cells[2])
        low, high = (float(value) for value in re.search(r"\(([0-9.]+)–([0-9.]+)\)", cells[2]).groups())
        p99, answered = number(cells[4]), cells[6] == "yes"
        held = answered and low >= REACHED_SHARE * rate and p99 <= bound
        limited = limit_column is not None and cells[limit_column] == "yes"
        point = (rate, reached, (high - low) / reached, p99, answered, held, limited)
        runs.setdefault(protocol, {}).setdefault(name_of(cells[0]), []).append(point)
        if busy_column is not None and name_of(cells[0]) == "colibri" and cells[busy_column] != "—":
            busy.setdefault(protocol, {})[rate] = float(cells[busy_column])
    return bound, machine, commit, runs, busy


def requests_a_second(value, axis=False):
    if axis:
        if value >= 1_000_000:
            return f"{value / 1_000_000:g}M"
        return f"{value / 1000:g}k" if value else "0"
    return f"{value:,.0f} req/s"


def read_throughput(text):
    """{input: {server: (requests a second, spread)}}, the servers each load tool held back, and the
    machine and the commit, from a report of bench/run.sh --throughput."""
    header = dict(re.findall(r"^(\w+)=(.*)$", text, re.M))
    values, at_least, input_name = {}, {}, None
    for line in text.splitlines():
        if line.startswith("## "):
            input_name = line[3:].strip()
            continue
        if not line.startswith("|") or input_name not in dict(CPU_INPUTS):
            continue
        cells = cells_of(line)
        # | server | rounds | requests a second | busy | limit |
        if len(cells) != 5 or not cells[1].isdigit():
            continue
        server = name_of(cells[0])
        spread = float(re.search(r"\(([0-9.]+)%\)", cells[2]).group(1)) / 100
        values.setdefault(input_name, {})[server] = (number(cells[2]), spread)
        if cells[4] == "load":
            at_least.setdefault(input_name, set()).add(server)
    machine = ", ".join(value for value in (header.get("cpu"), header.get("kernel")) if value)
    return values, at_least, machine, header.get("change", "unknown")


def throughput_chart(texts, run, change=None, release=None):
    """The throughput chart of the first job's report, which records colibri's value in each job,
    and whether the load tool held colibri back in a job."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    readings = [read_throughput(text) for text in texts]
    values, at_least, machine, commit = readings[0]
    require_colibri(values)
    facts = {panel: {"jobs": each, "floor": any("colibri" in reading[1].get(panel, ()) for reading in readings)}
             for panel, each in jobs(readings).items()}
    change.read([reading[2] for reading in readings], commit)
    title = verdict_title(values, CPU_INPUTS, False, "serves the most requests a second on one core")
    load = re.search(r"^throughput=(\d+) s a load, (\d+) connections, (\d+) streams", texts[0], re.M)
    if not load:
        sys.exit("chart.py: the report names no load of --throughput")
    seconds, connections, streams = load.groups()
    lines = [version_line(texts, commit, release),
             f"h2load, or wrk for h11, loads each server at full speed for {seconds} s from two other cores, with {connections} connections",
             f"and {streams} streams on each h2 or h3 connection. Each server runs on a core of its own. Longer is better. A bar",
             "marked ≥ is a server whose core was not full, so the load tool was the limit.",
             *h3_stacks(values),
             f"One run of bench.yml measured all: run {run}, {machine}."]
    return bars_chart(values, CPU_INPUTS, False, title, lines, requests_a_second, "requests a second",
                      f"{title}. " + described(values, CPU_INPUTS, requests_a_second), at_least, change, facts)


def latency_chart(texts, run, change=None, release=None):
    """The latency chart of one report, or of the reports of each job of one run."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    readings = [read_latency(text) for text in texts]
    bound, machine, commit, runs = chart_jobs.combine(readings)
    require_colibri(runs)
    change.read([reading[1] for reading in readings], commit)
    panels = [(key, label) for key, label in LATENCY_PROTOCOLS if key in runs]
    offered = sorted({point[0] for key, _ in panels for points in runs[key].values() for point in points})
    load = re.search(r"^load=(.*)$", texts[0], re.M)
    method = {"rates": offered, "jobs": len(texts), "load": load.group(1) if load else None}
    for key, label in panels:
        # colibri's highest sustained rate, which no mark compares (decision 190, ruling 2), and its
        # busy share in each job, which a panel's name marks against the previous release where it
        # offered the same rates and load and read as many jobs (ruling 1).
        rate, _ = highest(runs[key].get("colibri", []))
        if rate:
            limited = [point[0] for point in runs[key]["colibri"] if point[6]]
            change.record(key, label, rate, True, method, limited=limited, unmarked=True)
        busy = busy_of_jobs(readings, key)
        if busy:
            highest_busy = busy[max(busy, key=int)]
            change.record(f"{key} busy", f"{label} busy share", max(share for share in highest_busy if share),
                          False, method, busy=busy)
    # The points the load tool did not limit, the ones the chart draws.
    drawn = {key: {server: [point for point in points if not point[6]] for server, points in runs[key].items()}
             for key, _ in panels}
    left_out = any(point[6] for key, _ in panels for points in runs[key].values() for point in points)
    servers = [name for name in SLOTS if any(name in runs[key] for key, _ in panels)]
    tool = load_tool(texts[0])
    _, method_words, limit_note = LOAD_TOOLS[tool]
    title = f"p99 latency at each rate {tool} offers, with the bound of {bound:g} ms"
    head, top = heading(title, [
        version_line(texts, commit, release),
        f"{tool} sends GET requests over the GitHub API's routes at fixed rates, {method_words}. A filled point is a rate",
        f"the server sustained: every answer 200, 95% of the rate reached, and p99 under {bound:g} ms. chi is a router on Go's",
        f"net/http, and over h3 runs on quic-go, and axum on quinn. Each server runs on a core of its own. One run of bench.yml",
        f"measured all: run {run}, {machine}."] + jobs_note(len(texts)) + ([limit_note] if left_out else []))
    plot_h, columns, panel_w, gap_x = 150, 2, 372, 48
    legend_y, top = top + 4, top + 40
    height = top + math.ceil(len(panels) / columns) * (plot_h + 72) + 8
    height += change.note_height(LATENCY_MARKED, False)
    rates = sorted({point[0] for key, _ in panels for points in drawn[key].values() for point in points})
    p99s = [point[3] for key, _ in panels for points in drawn[key].values() for point in points]
    y_range = (10 ** math.floor(math.log10(min(p99s))), 10 ** math.ceil(math.log10(max(max(p99s), bound * 10))))
    description = "; ".join(f"{label}: " + ", ".join(
        f"{server} sustains " + sustained(runs[key][server]) for server in servers if server in runs[key])
        for key, label in panels)
    parts = svg_head(height, "The p99 latency of each server at fixed rates, colibri against other servers",
                     f"{title}. {description}.") + head
    legend_x = PAD
    for server in servers:
        parts.append(f'<rect x="{legend_x}" y="{legend_y}" width="12" height="12" rx="2" fill="var({SLOTS[server]})"/>')
        parts.append(f'<text class="legend" x="{legend_x + 18}" y="{legend_y + 10}">{server}</text>')
        legend_x += 18 + 7 * len(server) + 24
    for index, (key, label) in enumerate(panels):
        left = PAD + 40 + (index % columns) * (panel_w + gap_x)
        y0 = top + (index // columns) * (plot_h + 72)
        parts += latency_panel(drawn[key], label + change.mark(f"{key} busy"), (left, y0, panel_w - 40, plot_h), rates, y_range, bound)
    change.draw_note(parts, LATENCY_MARKED, False, PAD, height)
    parts.append('</svg>')
    return "\n".join(parts) + "\n"


def busy_of_jobs(readings, protocol):
    """{rate: [colibri's busy share in each job]} at each rate that some job held where the load
    tool did not set the latency. A job that did not hold the rate, or gave no busy share, has None
    there (decision 190, ruling 1). Rates are text, as JSON keeps them."""
    each = {}
    for index, reading in enumerate(readings):
        shares = reading[4].get(protocol, {})
        for point in reading[3].get(protocol, {}).get("colibri", []):
            if point[5] and not point[6] and point[0] in shares:
                each.setdefault(str(point[0]), [None] * len(readings))[index] = shares[point[0]]
    return each


def jobs_note(count):
    """The subtitle's line on the jobs, when the chart combines the reports of more than one job."""
    if count == 1:
        return []
    return [f"Each point is the worse of its {count} jobs, and holds only where each job held it."]


def highest(points):
    """A server's highest sustained rate, or None, and whether the load tool limited the next rate,
    which makes the rate a floor: bench/report_latency.py's rule. A rate the tool limited that the
    server held counts, though the chart does not draw it."""
    held = [point[0] for point in points if point[5]]
    if not held:
        return None, False
    above = sorted(point for point in points if point[0] > max(held))
    return max(held), bool(above) and above[0][6]


def sustained(points):
    rate, floor = highest(points)
    if rate is None:
        return "no rate"
    return f"{'at least ' if floor else ''}{rate:,} req/s"


def latency_panel(servers, label, box, rates, y_range, bound):
    left, y0, plot_w, plot_h = box
    y_low, y_high = y_range
    top = y0 + 24

    def sx(rate):
        return left + (math.log10(rate) - math.log10(rates[0])) / (math.log10(rates[-1]) - math.log10(rates[0])) * plot_w

    def sy(ms):
        ms = min(max(ms, y_low), y_high)
        return top + plot_h - (math.log10(ms) - math.log10(y_low)) / (math.log10(y_high) - math.log10(y_low)) * plot_h

    parts = [f'<text class="panel" x="{left - 40}" y="{y0 + 10}">{label}</text>']
    for power in range(round(math.log10(y_low)), round(math.log10(y_high)) + 1):
        ms = 10.0 ** power
        y = sy(ms)
        is_bound = math.isclose(ms, bound)
        stroke = "var(--ink2)" if is_bound else "var(--grid)"
        dash = ' stroke-dasharray="4 3"' if is_bound else ""
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" y2="{y:.1f}" stroke="{stroke}" stroke-width="1"{dash}/>')
        parts.append(f'<text class="tick" x="{left - 6}" y="{y + 4:.1f}" text-anchor="end">{ms:g} ms</text>')
    for rate in rates:
        parts.append(f'<text class="tick" x="{sx(rate):.1f}" y="{top + plot_h + 16}" text-anchor="middle">{rate / 1000:g}k</text>')
    parts.append(f'<text class="tick" x="{left + plot_w}" y="{top + plot_h + 32}" text-anchor="end">requests a second offered</text>')
    for server in (name for name in reversed(list(SLOTS)) if name in servers):
        fill = SLOTS[server]
        points = [(sx(point[0]), sy(point[3]), point[5]) for point in sorted(servers[server])]
        parts.append(f'<polyline points="{" ".join(f"{x:.1f},{y:.1f}" for x, y, _ in points)}" fill="none" '
                     f'stroke="var({fill})" stroke-width="2"/>')
        for x, y, held in points:
            inside = f"var({fill})" if held else "var(--surface)"
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{inside}" stroke="var({fill})" stroke-width="2"/>')
    return parts


CPU_REPORT = """## bench/run.sh

- cpu: Neoverse-N2
- kernel: Linux 7.0
- change: 0123abcd
- version: v0.2.0

| Input | Unit | Variant | Rounds | Instructions | User | Cycles | System calls | CPU ns |
|---|---|---|---|---|---|---|---|---|
| h11-many | request | change | 5 | 1 | 1 | 1 | 1 | 6,000.0 (1.00%) |
| h11-many | request | httpz | 5 | 1 | 1 | 1 | 1 | 12,000.0 (1.00%) |
| h11-many | request | nginx | 5 | 1 | 1 | 1 | 1 | 9,000.0 (1.00%) |
| h2-many | request | change | 5 | 1 | 1 | 1 | 1 | 2,000.0 (1.00%) |
| h2-many | request | hyper | 5 | 1 | 1 | 1 | 1 | 1,000.0 (1.00%) |
| h2-one | connection | change | 5 | 1 | 1 | 1 | 1 | 99,000.0 (1.00%) |
| h2-routes-many | request | change | 5 | 1 | 1 | 1 | 1 | 3,000.0 (1.00%) |
| h3-many | quic-go | 0.1262 | 1.65% | wins |
"""

LATENCY_REPORT = """# Latency at fixed rates (design §8 step 13f)

```text
kernel=Linux 7.0
cpu=0xd49
colibri=0123abcd, zig 0.16.0
version=v0.2.0
paila=paila 0.1.0, v0.1.0 97189c2c
```

## Highest sustained rate

The highest rate whose median p99 stays under 10 ms, with every request answered 200 and 95% of the rate reached in every round.

## h2

| Server | Rate | Reached req/s | p50 | p99 | p99.9 | All 200 |
|---|---|---|---|---|---|---|
| chi | 1000 | 1000.00 (999.00–1000.00) | 0.20 (0.20–0.20) | 0.50 (0.50–0.50) | 1.00 (1.00–1.00) | yes |
| chi | 2000 | 1500.00 (1400.00–1600.00) | 0.20 (0.20–0.20) | 0.50 (0.50–0.50) | 1.00 (1.00–1.00) | yes |
| chi | 4000 | 4000.00 (3999.00–4000.00) | 0.20 (0.20–0.20) | 0.60 (0.60–0.60) | 1.00 (1.00–1.00) | no |
| colibri | 1000 | 1000.00 (999.00–1000.00) | 0.10 (0.10–0.10) | 0.30 (0.30–0.30) | 0.40 (0.40–0.40) | yes |
| colibri | 2000 | 2000.00 (1999.00–2000.00) | 0.10 (0.10–0.10) | 0.40 (0.40–0.40) | 0.50 (0.50–0.50) | yes |
| colibri | 4000 | 4000.00 (3999.00–4000.00) | 0.10 (0.10–0.10) | 20.00 (19.00–21.00) | 30.00 (30.00–30.00) | yes |

## h3

| Server | Rate | Reached req/s | p50 | p99 | p99.9 | All 200 |
|---|---|---|---|---|---|---|
| chi | 1000 | 1000.00 (900.00–1100.00) | 0.20 (0.20–0.20) | 0.50 (0.50–0.50) | 1.00 (1.00–1.00) | yes |
| colibri | 1000 | 1000.00 (990.00–1010.00) | 0.10 (0.10–0.10) | 0.30 (0.30–0.30) | 0.40 (0.40–0.40) | yes |
"""


THROUGHPUT_REPORT = """# Throughput at full load (design §8 step 13q)

```text
cpu=Neoverse-N2
kernel=Linux 7.0
change=0123abcd
version=v0.2.0
throughput=10 s a load, 32 connections, 100 streams on each h2 or h3 connection, 2 load threads
```

## h2-many

| Server | Rounds | Requests a second | Busy | Limit |
|---|---|---|---|---|
| change | 3 | 400,000.0 (2.00%) | 0.62 | load |
| hyper | 3 | 190,000.0 (2.00%) | 0.99 | server |

## h11-many

| Server | Rounds | Requests a second | Busy | Limit |
|---|---|---|---|---|
| change | 3 | 150,000.0 (2.00%) | 0.97 | server |
| nginx | 3 | 149,000.0 (2.00%) | 0.98 | server |
"""


def test_cpu():
    cpu = cpu_chart(CPU_REPORT, "77")
    assert ">colibri takes the least CPU time a request in h11; another server is better in h2<" in cpu, cpu
    assert ">6.0 µs</text>" in cpu and "9.0 µs, 1.50× colibri<" in cpu and "12.0 µs, 2.00× colibri<" in cpu, cpu
    assert "1.0 µs, 0.50× colibri<" in cpu and "99.0" not in cpu, cpu
    assert "run 77, Neoverse-N2, Linux 7.0." in cpu and ">http.zig<" in cpu, cpu
    # colibri's bar is first in its panel, and the other servers follow, the best first.
    h11 = cpu[cpu.index(">h11<"):cpu.index(">h2<")]
    assert h11.index(">colibri<") < h11.index(">nginx<") < h11.index(">http.zig<"), h11
    tied = CPU_REPORT.replace("9,000.0 (1.00%)", "6,100.0 (2.00%)")
    assert ">colibri ties for the least CPU time a request in h11; another server is better in h2<" in cpu_chart(tied, "77")
    # The subtitle names quinn only when axum serves h3.
    assert "quinn" not in cpu, cpu
    with_axum = cpu_chart(CPU_REPORT + "| h3-many | request | change | 5 | 1 | 1 | 1 | 1 | 4,000.0 (1.00%) |\n"
                          "| h3-many | request | axum | 5 | 1 | 1 | 1 | 1 | 20,000.0 (1.00%) |\n", "77")
    assert ">Over h3, axum serves through quinn and the h3 crate.<" in with_axum and ">axum<" in with_axum, with_axum


WEBSOCKET_REPORT = """## bench/run.sh

- cpu: Neoverse-N2
- kernel: Linux 7.0
- change: 0123abcd
- version: v0.2.0

| Input | Unit | Variant | Rounds | Instructions | User | Cycles | System calls | CPU ns |
|---|---|---|---|---|---|---|---|---|
| websocket-small-many | message | change | 5 | 1 | 1 | 1 | 1 | 800.0 (1.00%) |
| websocket-small-many | message | uwebsockets | 5 | 1 | 1 | 1 | 1 | 400.0 (1.00%) |
| websocket-small-many | message | gorilla | 5 | 1 | 1 | 1 | 1 | 4,000.0 (1.00%) |
| websocket-small-many | message | tungstenite | 5 | 1 | 1 | 1 | 1 | 3,200.0 (1.00%) |
| websocket-large-many | message | change | 5 | 1 | 1 | 1 | 1 | 10,000.0 (1.00%) |
| websocket-large-many | message | tungstenite | 5 | 1 | 1 | 1 | 1 | 10,100.0 (2.00%) |
| websocket-deflate-many | message | change | 5 | 1 | 1 | 1 | 1 | 7,000.0 (1.00%) |
| websocket-deflate-many | message | gorilla | 5 | 1 | 1 | 1 | 1 | 21,000.0 (1.00%) |
| websocket-deflate-many | message | uwebsockets | 5 | 1 | 1 | 1 | 1 | 7,700.0 (1.00%) |
| h2-many | request | change | 5 | 1 | 1 | 1 | 1 | 2,000.0 (1.00%) |
| websocket-small-many | gorilla | 0.2000 | 1.65% | wins |
"""


def test_websocket():
    drawn = websocket_chart(WEBSOCKET_REPORT, "77")
    assert (">colibri takes the least CPU time a message in compressed 1 KiB messages,<" in drawn
            and ">and ties for it in 16 KiB messages; another server is better in 64-byte messages<" in drawn), drawn
    # A time under 10 µs shows two decimals, and one from 10 µs up.
    assert ">0.80 µs</text>" in drawn and "0.40 µs, 0.50× colibri<" in drawn and "4.00 µs, 5.00× colibri<" in drawn, drawn
    assert ">10.0 µs</text>" in drawn and "21.0 µs, 3.00× colibri<" in drawn and "µs a message<" in drawn, drawn
    assert "run 77, Neoverse-N2, Linux 7.0." in drawn and ">uWebSockets<" in drawn and ">2.0" not in drawn, drawn
    # colibri's bar is first in its panel, and the other servers follow, the best first.
    small = drawn[drawn.index(">64-byte messages<"):drawn.index(">16 KiB messages<")]
    assert small.index(">colibri<") < small.index(">uWebSockets<") < small.index(">tungstenite<") < small.index(">gorilla<"), small
    # A title whose first clause is longer than the width breaks after a word, and keeps each
    # character: colibri ties in two loads and loses the third.
    tied = WEBSOCKET_REPORT.replace("| websocket-small-many | message | change | 5 | 1 | 1 | 1 | 1 | 800.0 (1.00%) |",
                                    "| websocket-small-many | message | change | 5 | 1 | 1 | 1 | 1 | 800.0 (60.00%) |")
    tied = tied.replace("| websocket-large-many | message | tungstenite | 5 | 1 | 1 | 1 | 1 | 10,100.0 (2.00%) |",
                        "| websocket-large-many | message | tungstenite | 5 | 1 | 1 | 1 | 1 | 5,000.0 (2.00%) |")
    tied = tied.replace("| websocket-deflate-many | message | uwebsockets | 5 | 1 | 1 | 1 | 1 | 7,700.0 (1.00%) |",
                        "| websocket-deflate-many | message | uwebsockets | 5 | 1 | 1 | 1 | 1 | 7,000.0 (1.00%) |")
    assert tied != WEBSOCKET_REPORT
    broken = websocket_chart(tied, "77")
    assert (">colibri ties for the least CPU time a message in 64-byte messages and compressed 1 KiB<" in broken
            and ">messages; another server is better in 16 KiB messages<" in broken), broken
    # The subtitle names the server that has no bar among the compressed messages.
    assert ">tungstenite has no permessage-deflate.<" in drawn, drawn
    whole = WEBSOCKET_REPORT + "| websocket-deflate-many | message | tungstenite | 5 | 1 | 1 | 1 | 1 | 9,000.0 (1.00%) |\n"
    assert "no permessage-deflate" not in websocket_chart(whole, "77")
    # The CPU chart draws no WebSocket load, and the WebSocket chart no other.
    assert "messages" not in cpu_chart(CPU_REPORT + WEBSOCKET_REPORT.split("|---|\n")[1], "77")
    # A release marks colibri's time a message that moved 5% or more.
    slower = WEBSOCKET_REPORT.replace("| change | 5 | 1 | 1 | 1 | 1 | 800.0", "| change | 5 | 1 | 1 | 1 | 1 | 880.0")
    svg, held = drawn_with("websocket", slower, WEBSOCKET_REPORT)
    assert '0.88 µs <tspan class="worse">▼10%</tspan>' in svg and svg.count("<tspan class=") == 1, svg
    assert held["chart"] == "websocket" and held["release"] == "v0.2.0", held
    assert held["values"]["websocket-small-many"] == {"label": "64-byte messages", "value": 880.0, "higher_is_better": False,
                                                      "jobs": [880.0]}, held


def test_latency():
    throughput = throughput_chart(THROUGHPUT_REPORT, "79")
    # colibri's core was not full, so its bar is a floor; hyper's was.
    assert ">colibri serves the most requests a second on one core in h2, and ties for it in h11<" in throughput, throughput
    assert ">≥ 400,000 req/s<" in throughput and ">190,000 req/s, colibri 2.11×<" in throughput, throughput
    assert ">nginx<" in throughput and "run 79, Neoverse-N2, Linux 7.0." in throughput, throughput
    assert "for 10 s from two other cores, with 32 connections" in throughput and "and 100 streams" in throughput, throughput
    assert requests_a_second(1_000_000, True) == "1M" and requests_a_second(500_000, True) == "500k"
    assert "quinn" not in throughput, throughput
    with_axum = throughput_chart(THROUGHPUT_REPORT + "\n## h3-many\n\n| Server | Rounds | Requests a second | Busy | Limit |\n"
                                 "|---|---|---|---|---|\n| change | 3 | 280,000.0 (2.00%) | 0.98 | server |\n"
                                 "| axum | 3 | 50,000.0 (2.00%) | 0.99 | server |\n", "79")
    assert ">Over h3, axum serves through quinn and the h3 crate.<" in with_axum and "colibri 5.60×" in with_axum, with_axum
    latency = latency_chart(LATENCY_REPORT, "78")
    # A report with the busy shares of design §8 step 13s draws the same chart.
    wider = re.sub(r"^(\|.*\| (yes|no) \|)$", r"\1 0.10 | 1.20 | 0.70 | 0 |", LATENCY_REPORT, flags=re.M)
    assert wider != LATENCY_REPORT and latency_chart(wider, "78") == latency, wider
    assert "h2: colibri sustains 2,000 req/s, net/http + chi sustains 1,000 req/s" in latency, latency
    # chi's 2,000 and 4,000 in h2, its 1,000 in h3, which reached 900 in a round, and colibri's 4,000,
    # whose p99 passed the bound.
    assert latency.count('fill="var(--surface)" stroke') == 4 and "net/http + chi sustains no rate" in latency, latency
    assert ">10 ms<" in latency and "stroke-dasharray" in latency and "run 78, Neoverse-N2" in latency, latency
    assert "Neoverse-N2, Linux 7.0." in latency and "jobs" not in latency, latency
    # Two jobs: the second's colibri held 2,000 req/s at a p99 past the bound, so the chart holds
    # 1,000 alone, and says it combined both jobs.
    second = LATENCY_REPORT.replace("| 0.40 (0.40–0.40) | 0.50 (0.50–0.50) | yes |", "| 12.00 (11.00–13.00) | 14.00 (14.00–14.00) | yes |")
    assert second != LATENCY_REPORT, second
    both = latency_chart([LATENCY_REPORT, second], "78")
    assert "h2: colibri sustains 1,000 req/s," in both and "the worse of its 2 jobs" in both, both
    assert latency_chart([LATENCY_REPORT, LATENCY_REPORT], "78") != latency
    test_limit(latency)
    test_oha_report()
    chart_jobs.test()


def with_limit(report, limited, column=report_latency.LIMIT_COLUMN):
    """The report with the column of design §8 step 13f.8, which says yes for each row of
    `limited`, each a (server, rate) of the h2 table."""
    lines = []
    for line in report.splitlines():
        cells = cells_of(line) if line.startswith("|") else []
        if cells[:1] == ["Server"] and "Rate" in cells:
            line += f" {column} |"
        elif line.startswith("|---|---|---|"):
            line += "---|"
        elif len(cells) > 1 and cells[1].isdigit():
            line += f" {'yes' if (cells[0], int(cells[1])) in limited else 'no'} |"
        lines.append(line)
    return "\n".join(lines) + "\n"


def with_busy(report, shares):
    """The report with the column of colibri's busy share of design §8 step 13s, from `shares`,
    {(server, rate): busy share} of each table, and a dash for each other row."""
    lines = []
    for line in report.splitlines():
        cells = cells_of(line) if line.startswith("|") else []
        if cells[:1] == ["Server"] and "Rate" in cells:
            line += f" {BUSY_COLUMN} |"
        elif line.startswith("|---|---|---|"):
            line += "---|"
        elif len(cells) > 1 and cells[1].isdigit():
            share = shares.get((cells[0], int(cells[1])))
            line += f" {'—' if share is None else f'{share:.2f}'} |"
        lines.append(line)
    return "\n".join(lines) + "\n"


# colibri's busy share at each rate of the latency fixture: it holds 1,000 and 2,000 req/s over h2.
BUSY = {("colibri", 1000): 0.30, ("colibri", 2000): 0.50, ("colibri", 4000): 0.99, ("chi", 1000): 0.60}


def test_busy():
    # colibri's busy share at 2,000 req/s over h2, the highest rate it held in both releases, rises
    # 10%, which is worse (decision 190, ruling 1).
    previous = with_busy(LATENCY_REPORT, BUSY)
    costlier = with_busy(LATENCY_REPORT, {**BUSY, ("colibri", 2000): 0.55, ("chi", 1000): 0.90})
    latency, values = drawn_with("latency", costlier, previous)
    assert '>h2 <tspan class="worse">▼10%</tspan><' in latency and latency.count("<tspan class=") == 1, latency
    assert "▲ marks colibri's busy share at the highest rate each job held 5% or more better than v0.1.0's" in latency
    assert values["values"]["h2 busy"]["busy"] == {"1000": [0.3], "2000": [0.55]}, values
    assert values["values"]["h3 busy"]["busy"] == {"1000": [0.3]} and values["models"] == ["Neoverse-N2"], values
    assert values["values"]["h2 busy"]["value"] == 0.55 and not values["values"]["h2 busy"]["higher_is_better"], values
    # A share 10% lower is better.
    assert '>h2 <tspan class="better">▲10%</tspan><' in drawn_with("latency", with_busy(LATENCY_REPORT, {**BUSY, ("colibri", 2000): 0.45}), previous)[0]
    # colibri no longer holds 2,000 req/s: the mark compares 1,000, the highest rate both releases held.
    slower = with_busy(LATENCY_REPORT.replace("| colibri | 2000 | 2000.00 (1999.00–2000.00) | 0.10 (0.10–0.10) | 0.40",
                                              "| colibri | 2000 | 2000.00 (1999.00–2000.00) | 0.10 (0.10–0.10) | 40.00"),
                       {**BUSY, ("colibri", 1000): 0.33, ("colibri", 2000): 0.40})
    latency, values = drawn_with("latency", slower, previous)
    assert '>h2 <tspan class="worse">▼10%</tspan><' in latency and values["values"]["h2"]["value"] == 1000, latency
    assert values["values"]["h2 busy"]["busy"] == {"1000": [0.33]}, values
    # paila set the latency at 2,000 req/s in this release: the mark compares 1,000.
    limited = with_limit(with_busy(LATENCY_REPORT, {**BUSY, ("colibri", 1000): 0.33}), {("colibri", 2000)})
    assert '>h2 <tspan class="worse">▼10%</tspan><' in drawn_with("latency", limited, previous)[0]
    test_busy_jobs(previous, costlier)


def test_busy_jobs(previous, costlier):
    previous = [previous, previous]
    # A second job on another CPU model, whose share fell, is left out of the mark, and the note
    # names it (decision 190, ruling 3).
    other = with_busy(LATENCY_REPORT, {**BUSY, ("colibri", 2000): 0.40}).replace("cpu=0xd49", "cpu=0xd84")
    latency, values = drawn_with("latency", [costlier, other], previous)
    assert '>h2 <tspan class="worse">▼10%</tspan><' in latency and values["models"] == ["Neoverse-N2", "0xd84"], latency
    assert "No mark reads job 2, which ran on another CPU model." in latency and values["machine"] == "Neoverse-N2", latency
    # The first job on another CPU model: the second job's share is compared.
    latency, values = drawn_with("latency", [other, costlier], previous)
    assert '>h2 <tspan class="worse">▼10%</tspan><' in latency and "No mark reads job 1," in latency, latency
    # A job of the same model whose share fell stops the mark, as rule 5 asks.
    same = other.replace("cpu=0xd84", "cpu=0xd49")
    assert "<tspan class=" not in drawn_with("latency", [costlier, same], previous)[0]
    # No job of the previous release's model marks nothing.
    latency = drawn_with("latency", [other, other], previous)[0]
    assert "<tspan class=" not in latency and "v0.1.0 ran on another CPU model" in latency, latency


def test_limit(latency):
    # paila set the latency of colibri's 4,000 over h2, which the chart leaves out: colibri holds
    # 2,000 at least, and the line says why one fewer point is drawn.
    limited = latency_chart(with_limit(LATENCY_REPORT, {("colibri", 4000)}), "78")
    assert "h2: colibri sustains at least 2,000 req/s," in limited, limited
    assert latency.count("<circle") == limited.count("<circle") + 1, limited
    assert (">A rate where paila named itself the limit, since its own sends left late, measures paila, and the chart "
            "leaves it out.</text>") in limited, limited
    assert ">p99 latency at each rate paila offers, with the bound of 10 ms<" in latency, latency
    assert "paila sends GET requests over the GitHub API's routes at fixed rates, each timed from its planned instant." in latency
    # With no rate of paila's, the column changes nothing, and no line speaks of its limit.
    assert latency_chart(with_limit(LATENCY_REPORT, set()), "78") == latency and "measures paila" not in latency
    # paila set colibri's 2,000, which colibri held all the same: it counts, though the chart does
    # not draw it, and paila did not set the 4,000 colibri failed, so 2,000 is no floor.
    second = latency_chart(with_limit(LATENCY_REPORT, {("colibri", 2000)}), "78")
    assert "h2: colibri sustains 2,000 req/s," in second and latency.count("<circle") == second.count("<circle") + 1, second
    # chi failed at 2,000 itself, so its 1,000 is no floor though paila set its 4,000.
    third = latency_chart(with_limit(LATENCY_REPORT, {("chi", 4000)}), "78")
    assert "net/http + chi sustains 1,000 req/s" in third and "at least" not in third, third
    # Where paila set every 4,000, the axis stops at 2,000, and a p99 of seconds there sets no scale.
    slow = LATENCY_REPORT.replace("| 20.00 (19.00–21.00) | 30.00", "| 2000.00 (1900.00–2100.00) | 3000.00")
    assert slow != LATENCY_REPORT, slow
    every = latency_chart(with_limit(slow, {("colibri", 4000), ("chi", 4000)}), "78")
    assert ">2k<" in every and ">4k<" not in every and ">100 ms<" in every and ">1000 ms<" not in every, every
    # A job where paila set a rate leaves the rate out of the chart that combines both jobs.
    both = latency_chart([with_limit(LATENCY_REPORT, set()), with_limit(LATENCY_REPORT, {("colibri", 4000)})], "78")
    assert "colibri sustains at least 2,000 req/s" in both, both


def test_oha_report():
    # A report from before design §8 step 13f.10 names oha above its tables, and its column says
    # where oha set the latency. The chart reads that column and names oha.
    before = LATENCY_REPORT.replace("paila=paila 0.1.0, v0.1.0 97189c2c", "oha=v1.16.0 c156bf3d, with h3")
    assert before != LATENCY_REPORT, before
    limited = latency_chart(with_limit(before, {("colibri", 4000)}, "oha the limit"), "78")
    assert "h2: colibri sustains at least 2,000 req/s," in limited, limited
    assert ">p99 latency at each rate oha offers, with the bound of 10 ms<" in limited, limited
    assert "at fixed rates, with its latency correction. A filled point" in limited and "paila" not in limited, limited
    assert ">A rate where the report's column says oha set the latency measures oha, and the chart leaves it out.<" in limited
    # paila's column means nothing in oha's report, and oha's nothing in paila's.
    assert "at least" not in latency_chart(with_limit(before, {("colibri", 4000)}), "78")
    assert "at least" not in latency_chart(with_limit(LATENCY_REPORT, {("colibri", 4000)}, "oha the limit"), "78")


def drawn_with(kind, report, previous_report, release="v0.1.0"):
    """Draws `previous_report`, or the previous reports of each job, through main into a scratch
    folder, so that it writes its file of values, and then `report`, or the reports of each job,
    against that file. Gives the SVG and the second file of values."""
    with tempfile.TemporaryDirectory() as scratch:
        folder = pathlib.Path(scratch)
        previous_reports = [previous_report] if isinstance(previous_report, str) else previous_report
        for index, text in enumerate(previous_reports):
            # The previous release's report names that release.
            (folder / f"previous-{index}.md").write_text(VERSION.sub(lambda line: line.group(0).replace("v0.2.0", release), text))
        previous = ",".join(str(folder / f"previous-{index}.md") for index in range(len(previous_reports)))
        reports = [report] if isinstance(report, str) else report
        for index, text in enumerate(reports):
            (folder / f"current-{index}.md").write_text(text)
        current = ",".join(str(folder / f"current-{index}.md") for index in range(len(reports)))
        main(["chart.py", kind, previous, "1", str(folder / "previous.svg"), "--release", release])
        main(["chart.py", kind, current, "2", str(folder / "current.svg"),
              "--previous", str(folder / "previous.json"), "--release", "v0.2.0"])
        return (folder / "current.svg").read_text(), json.loads((folder / "current.json").read_text())


def test_change():
    # colibri's h11 time falls 10%, which is better, and its h2 time rises 5% exactly, which is worse.
    faster = CPU_REPORT.replace("| change | 5 | 1 | 1 | 1 | 1 | 6,000.0", "| change | 5 | 1 | 1 | 1 | 1 | 5,400.0")
    faster = faster.replace("| change | 5 | 1 | 1 | 1 | 1 | 2,000.0", "| change | 5 | 1 | 1 | 1 | 1 | 2,100.0")
    cpu, values = drawn_with("cpu", faster, CPU_REPORT)
    h11 = cpu[cpu.index(">h11<"):cpu.index(">h2<")]
    assert '5.4 µs <tspan class="better">▲10%</tspan>' in h11 and 'class="was"' in h11, h11
    assert '2.1 µs <tspan class="worse">▼5%</tspan>' in cpu[cpu.index(">h2<"):], cpu
    # Only colibri's bars carry a mark, and the note names the previous release.
    assert cpu.count('class="was"') == 2 and cpu.count("<tspan class=") == 2, cpu
    assert "▲ marks colibri's value in every job 5% or more better than v0.1.0's, ▼ one that much worse, and a dashed line" in cpu, cpu
    assert values["version"] == 1 and values["chart"] == "cpu" and values["release"] == "v0.2.0", values
    assert values["values"]["h11-many"] == {"label": "h11", "value": 5400.0, "higher_is_better": False, "jobs": [5400.0]}, values
    # A change under 5% draws the line and no mark.
    near = CPU_REPORT.replace("| change | 5 | 1 | 1 | 1 | 1 | 6,000.0", "| change | 5 | 1 | 1 | 1 | 1 | 5,710.0")
    assert "<tspan class=" not in drawn_with("cpu", near, CPU_REPORT)[0]
    # A new kernel on the same CPU model still compares.
    assert "▲10%" in drawn_with("cpu", faster.replace("Linux 7.0", "Linux 7.1"), CPU_REPORT)[0]
    # A run on another CPU model marks nothing, and says so.
    other = drawn_with("cpu", faster.replace("Neoverse-N2", "Neoverse-V2"), CPU_REPORT)[0]
    assert "<tspan class=" not in other and 'class="was"' not in other, other
    assert "v0.1.0 ran on another CPU model, so this chart marks no change since it." in other, other
    # A rate that rises is better: colibri's h11 rate goes from 150,000 to 165,000.
    throughput, values = drawn_with("throughput", THROUGHPUT_REPORT.replace("150,000.0", "165,000.0"), THROUGHPUT_REPORT)
    assert '>165,000 req/s <tspan class="better">▲10%</tspan>' in throughput, throughput
    # colibri's h2 rate is the load tool's, a floor, so no rise of it is marked.
    assert values["values"]["h2-many"]["floor"] is True and "floor" not in values["values"]["h11-many"], values
    floor = drawn_with("throughput", THROUGHPUT_REPORT.replace("400,000.0", "440,000.0"), THROUGHPUT_REPORT)[0]
    assert ">≥ 440,000 req/s<" in floor and "<tspan class=" not in floor, floor
    # A floor in the second job alone is a floor too.
    second_floor = THROUGHPUT_REPORT.replace("150,000.0 (2.00%) | 0.97 | server", "150,000.0 (2.00%) | 0.97 | load")
    raised = THROUGHPUT_REPORT.replace("150,000.0", "165,000.0")
    assert "<tspan class=" not in drawn_with("throughput", [raised, second_floor.replace("150,000.0", "165,000.0")], THROUGHPUT_REPORT)[0]
    # The latency chart draws colibri's highest sustained rate, which falls from 2,000 to 1,000
    # req/s over h2, and marks no change of it (decision 190, ruling 2).
    slower = LATENCY_REPORT.replace("| colibri | 2000 | 2000.00 (1999.00–2000.00) | 0.10 (0.10–0.10) | 0.40",
                                    "| colibri | 2000 | 2000.00 (1999.00–2000.00) | 0.10 (0.10–0.10) | 40.00")
    latency, values = drawn_with("latency", with_busy(slower, BUSY), with_busy(LATENCY_REPORT, BUSY))
    assert ">h2<" in latency and "<tspan class=" not in latency and 'class="was"' not in latency, latency
    assert "▲ marks colibri's busy share at the highest rate each job held 5% or more better than v0.1.0's, ▼ one that much worse." in latency
    assert values["values"]["h2"]["value"] == 1000 and values["values"]["h3"]["value"] == 1000, values
    assert values["values"]["h2"]["unmarked"] is True and chart_change.Change().share("h2") is None, values
    assert values["values"]["h2"]["method"] == {"rates": [1000, 2000, 4000], "jobs": 1, "load": None}, values
    # A previous release with no busy share, as each before decision 190, marks no latency change.
    assert "<tspan class=" not in drawn_with("latency", with_busy(slower, {**BUSY, ("colibri", 1000): 0.9}), LATENCY_REPORT)[0]
    # A release that offered other rates or another load, or read another count of jobs, does not
    # compare.
    fewer = "\n".join(line for line in slower.splitlines() if "| 4000 |" not in line)
    loaded = slower.replace("kernel=Linux 7.0", "kernel=Linux 7.0\nload=h11 128 connections")
    for report in ([slower, slower], fewer, loaded):
        other = drawn_with("latency", report, LATENCY_REPORT)[0]
        assert "<tspan class=" not in other and "▲ marks" not in other, other
        assert ("v0.1.0's chart offered other rates or another load, or read another count of jobs, so this chart "
                "marks no change since it.") in other, other
    loaded_busy = with_busy(loaded, {**BUSY, ("colibri", 1000): 0.33})
    assert "▼10%" in drawn_with("latency", loaded_busy, with_busy(LATENCY_REPORT.replace("kernel=Linux 7.0", "kernel=Linux 7.0\nload=h11 128 connections"), BUSY))[0]
    assert "the worse of its 2 jobs" in drawn_with("latency", [LATENCY_REPORT, slower], LATENCY_REPORT)[0]
    test_jobs(faster)
    test_limit_change()
    test_busy()
    # No previous file draws no mark and no note; a file of another version counts as none.
    assert "▲ marks" not in cpu_chart(CPU_REPORT, "77") and chart_change.Change(None).note("x", True) is None
    with tempfile.TemporaryDirectory() as scratch:
        stale = pathlib.Path(scratch, "old.json")
        stale.write_text(json.dumps({"version": 0, "values": {}}))
        assert chart_change.load(stale) is None and chart_change.moved(0.05) and not chart_change.moved(0.0499)


def test_jobs(faster):
    # A bar chart draws the first job and keeps each job's value. colibri's h11 time is 10% shorter
    # in the first job alone, so no job-to-job comparison agrees, and nothing is marked.
    cpu, values = drawn_with("cpu", [faster, CPU_REPORT], CPU_REPORT)
    assert values["values"]["h11-many"]["jobs"] == [5400.0, 6000.0] and ">5.4 µs<" in cpu, values
    assert "<tspan class=" not in cpu and 'class="was"' in cpu, cpu
    # A second job on another CPU model is left out, so the first job's change is marked, and the
    # note names the job left out (decision 190, ruling 3).
    cpu, values = drawn_with("cpu", [faster, CPU_REPORT.replace("Neoverse-N2", "Neoverse-V2")], CPU_REPORT)
    assert '5.4 µs <tspan class="better">▲10%</tspan>' in cpu and "No mark reads job 2, which ran on another CPU model." in cpu, cpu
    assert values["models"] == ["Neoverse-N2", "Neoverse-V2"] and values["machine"] == "Neoverse-N2", values
    # Where both jobs moved, the mark gives the lesser change.
    further = faster.replace("5,400.0", "5,100.0")
    assert '5.4 µs <tspan class="better">▲10%</tspan>' in drawn_with("cpu", [faster, further], CPU_REPORT)[0]
    # The jobs of one run name one commit.
    try:
        drawn_with("cpu", [faster, faster.replace("0123abcd", "4567cdef")], CPU_REPORT)
    except SystemExit as error:
        assert "different commits" in str(error), error
    else:
        raise AssertionError("a chart took the reports of two commits")


def test_limit_change():
    # The previous release held 4,000 req/s over h2 while paila set its latency there, and this one
    # does not hold it: the rate measures paila, so the fall to 2,000 is not marked.
    held = LATENCY_REPORT.replace("| 20.00 (19.00–21.00) | 30.00", "| 0.50 (0.50–0.50) | 30.00")
    assert held != LATENCY_REPORT, held
    previous = with_limit(held, {("colibri", 4000)})
    latency, values = drawn_with("latency", with_limit(LATENCY_REPORT, {("colibri", 4000)}), previous)
    assert values["values"]["h2"]["limited"] == [4000] and "limited" not in values["values"]["h3"], values
    assert ">h2<" in latency and "<tspan class=" not in latency, latency
    # paila set the latency of the previous release alone: still not marked.
    assert "<tspan class=" not in drawn_with("latency", with_limit(LATENCY_REPORT, set()), previous)[0]
    # Where paila set no rate in either release, the same fall is still not marked: no mark
    # compares the highest sustained rate (decision 190, ruling 2).
    unlimited = drawn_with("latency", with_limit(LATENCY_REPORT, set()), with_limit(held, set()))[0]
    assert ">h2<" in unlimited and "<tspan class=" not in unlimited, unlimited


def headings(svg):
    """The texts of a chart's title and of the lines under it, in order."""
    return re.findall(r'<text class="(?:title|sub)" [^>]*>([^<]*)</text>', svg)


def test_version():
    # Each chart's first line under its title names the version and the commit it measured, and
    # the commit shows once (design §8 step 102).
    label = "colibri v0.2.0, commit 0123abcd"
    for kind, report in (("cpu", CPU_REPORT), ("throughput", THROUGHPUT_REPORT), ("latency", LATENCY_REPORT),
                         ("websocket", WEBSOCKET_REPORT)):
        svg = CHARTS[kind](report, "77")
        lines = headings(svg)
        titles = svg.count('<text class="title"')
        assert lines[titles] == label, (kind, lines)
        assert svg.count("0123abcd") == 1, (kind, svg)
        assert CHARTS[kind](report, "77", release="v0.2.0") == svg, kind
        # A version past a tag, as bench/run.sh writes it.
        later = CHARTS[kind](report.replace("v0.2.0", "v0.2.0+4"), "77")
        assert headings(later)[titles] == "colibri v0.2.0+4, commit 0123abcd", (kind, later)
        # A report from before step 102 takes the tag of --release, and draws the same chart.
        before = "\n".join(line for line in report.splitlines() if not VERSION.fullmatch(line))
        assert before != report and CHARTS[kind](before, "77", release="v0.2.0") == svg, kind
        refused = {"no version": (before, None), "unknown": (report.replace("v0.2.0", "unknown"), None),
                   "another release": (report, "v0.3.0"), "no tag": (report.replace("v0.2.0", "0123abcd"), None),
                   "two versions": ([report, report.replace("v0.2.0", "v0.2.1")], None)}
        for name, (texts, release) in refused.items():
            try:
                CHARTS[kind](texts, "77", release=release)
            except SystemExit as error:
                assert "version" in str(error) or "release" in str(error), (kind, name, error)
            else:
                raise AssertionError(f"{kind}: a report with {name} drew a chart")


def checkout_version(folder):
    """What bench/run_version.sh names as the version of the checkout at `folder`."""
    script = pathlib.Path(__file__).parent / "run_version.sh"
    return subprocess.run(["bash", "-c", f'source "{script}"; colibri_version "$0"', str(folder)],
                          capture_output=True, text=True, check=True).stdout.strip()


def test_run_version():
    # bench/run_version.sh names a release tag, a tag and the commits after it, or `unknown`, in
    # the form version_line takes.
    with tempfile.TemporaryDirectory() as scratch:
        folder = pathlib.Path(scratch)
        assert checkout_version(folder) == "unknown"
        git = ["git", "-C", scratch, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
               "-c", "tag.gpgsign=false"]
        subprocess.run(["git", "init", "-q", scratch], check=True)
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "a"], check=True)
        assert checkout_version(folder) == "unknown"
        subprocess.run(git + ["tag", "v0.2.0"], check=True)
        assert checkout_version(folder) == "v0.2.0"
        for _ in range(3):
            subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "b"], check=True)
        assert checkout_version(folder) == "v0.2.0+3" and VERSION_FORM.fullmatch(checkout_version(folder))
        # A tag that is no release does not name the version.
        subprocess.run(git + ["tag", "nightly"], check=True)
        assert checkout_version(folder) == "v0.2.0+3"
    # bench/run.sh and bench/run_latency.sh write the version into each report's header.
    bench = pathlib.Path(__file__).parent
    for script in ("run.sh", "run_latency_machine.sh"):
        assert 'echo "version=$(colibri_version "$repository_root")"' in (bench / script).read_text(), script
    for script in ("run.sh", "run_latency.sh"):
        assert 'source "$repository_root/bench/run_version.sh"' in (bench / script).read_text(), script


def test():
    test_version()
    test_run_version()
    test_cpu()
    test_websocket()
    test_latency()
    test_change()
    chart_change.test()
    with tempfile.TemporaryDirectory() as scratch:
        for kind, report in (("cpu", CPU_REPORT), ("throughput", THROUGHPUT_REPORT), ("latency", LATENCY_REPORT),
                             ("websocket", WEBSOCKET_REPORT)):
            alone = "\n".join(line for line in report.splitlines() if "chi" not in line and "nginx" not in line
                              and "httpz" not in line and "hyper" not in line and "| uwebsockets |" not in line
                              and "| gorilla |" not in line and "| tungstenite |" not in line)
            path = pathlib.Path(scratch, f"{kind}.md")
            path.write_text(alone)
            try:
                main(["chart.py", kind, str(path), "1", str(pathlib.Path(scratch, "out.svg"))])
            except SystemExit as error:
                assert "colibri and another server" in str(error), error
            else:
                raise AssertionError(f"{kind}: a report with colibri alone drew a chart")
    print("chart.py: ok")


CHARTS = {"cpu": cpu_chart, "throughput": throughput_chart, "latency": latency_chart, "websocket": websocket_chart}


def main(argv):
    if argv[1:] == ["--test"]:
        test()
        return
    argv, previous = chart_change.option_value(argv, chart_change.previous_option)
    argv, release = chart_change.option_value(argv, chart_change.release_option)
    if len(argv) not in (4, 5) or argv[1] not in CHARTS:
        sys.exit(__doc__)
    if previous is not None and not pathlib.Path(previous).exists():
        sys.exit(f"chart.py: {previous} does not exist")
    kind, reports, run = argv[1:4]
    texts = [pathlib.Path(report).read_text() for report in reports.split(",")]
    out = argv[4] if len(argv) == 5 else f"{kind}.svg"
    change = chart_change.Change(chart_change.load(previous))
    pathlib.Path(out).write_text(CHARTS[kind](texts, run, change, release))
    change.write(out, kind, run, release)


if __name__ == "__main__":
    main(sys.argv)
