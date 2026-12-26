"""The charts of the README's Performance section, drawn from the reports of bench/run.sh.

`cpu` reads the report of `bench/run.sh --competitors --h11 --h3`. For each load of many requests
it draws the CPU time a request of each server: the time the server's threads ran, in user space
and in the kernel, over the requests the load sent. Shorter is better.

`throughput` reads the report of `bench/run.sh --throughput`: for each load of many requests, the
requests a second each server reached under h2load or wrk at full speed, and a bar marked ≥ where
the server's core was not full, so the load tool was the limit. Longer is better.

`latency` reads the report of `bench/run.sh --latency`, and draws latency distributions (design §8
step 134): for each protocol, one row for each server, which counts the server's responses by
their time at one rate, with its p50 and its p99. A server sustains a rate when every request was
answered 200, 95% of the rate was reached in every round, and p99 stayed under the bound. The
rate of a protocol is the highest that every server sustained in every job, where paila did not
name itself the limit (design §8 step 13f.8), and each row is of the job with the higher p99
there. It takes the reports of each job of one run, joined by commas (bench/chart_jobs.py, design
§8 step 13f.7). A report with no section of distributions, as each before step 134, draws no
chart.

`websocket` reads the report of `bench/run.sh --websocket --competitors` (design §8 step 128). For
each WebSocket load it draws the CPU time a message of each server: the time the server's threads
ran over the messages that it echoed. Shorter is better.

`websocket-throughput` reads the report of `bench/run.sh --websocket --competitors --throughput`
(design §8 step 131): for each WebSocket load, the messages a second that each server echoed while
the load kept its messages on their way, and a bar marked ≥ where the server's core was not full.
Longer is better. `websocket-latency` reads the report of `bench/run.sh --websocket --competitors
--latency`, and draws latency distributions: for each load, one row for each server, which counts
the server's echoes by their time at one rate, with its p50 and its p99, in the form of
`latency`. The file of values of each keeps colibri's highest sustained rate, and its
busy share in each job, which a mark compares.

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
    python3 bench/chart.py websocket-throughput <report.md>[,<report.md>...] <run> [out.svg] [--release <tag>] [--previous <file>]
    python3 bench/chart.py websocket-latency <report.md>[,<report.md>...] <run> [out.svg] [--release <tag>] [--previous <file>]
    python3 bench/chart.py --test
"""

import collections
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
import report_latency_bins
import report_latency_ladder
import report_throughput
import report_websocket_latency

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
# In a bar chart: the space right of the axis's last tick, the gap between a bar and its words,
# and the width of a character of the words, which are 11 px high and semibold. A browser draws
# a character of "145,506 msg/s, colibri 0.47×" 5.5 wide, and of "68,936 msg/s" 6.2.
BAR_WORDS_WIDTH = 120
BAR_WORDS_GAP = 6
VALUE_CHARACTER_WIDTH = 6.2
# For each load tool of the latency run: the column of bench/report_latency.py's tables that says
# the tool and not the server set a rate's latency (design §8 step 13f.8), the words that say how
# it measures, and the line under the title on the rates the chart leaves out. A report names its
# tool above its tables, paila since design §8 step 13f.10 and oha before it.
LOAD_TOOLS = {
    "paila": (report_latency.LIMIT_COLUMN, "each timed from its planned instant",
              "A rate where paila named itself the limit, since its own sends left late, measures paila, and the chart leaves it out."),
    "oha": ("oha the limit", "with its latency correction",
            "A rate where the report's column says oha set the latency measures oha, and the chart leaves it out."),
    "websocket-load": (report_websocket_latency.LIMIT_COLUMN, "each timed from its planned instant to the end of its echo",
                       "A rate where websocket-load named itself the limit, since its own sends left late, measures the load, "
                       "and the chart leaves it out."),
}
# The servers of the HTTP latency chart, in the order of its rows.
LATENCY_SERVERS = ("colibri", "net/http + chi", "axum", "http.zig", "Fastify")
# The servers of the WebSocket latency chart, in the order of its rows.
WEBSOCKET_SERVERS = ("colibri", "uWebSockets", "gorilla", "tungstenite", "ws")
# The lines of a report's header that say how each WebSocket run by rate loaded its servers, as
# bench/run_websocket_rates.sh writes them: the seconds and the connections of a load at full
# speed, and the connections of a ladder with the messages each keeps on their way.
WEBSOCKET_THROUGHPUT_LOAD = re.compile(r"^throughput=(\d+) s a load, (\d+) connections", re.M)
WEBSOCKET_LATENCY_LOAD = re.compile(r"^load=websocket-load, .* on (\d+) connections, (\d+) messages on their way", re.M)
NANOSECONDS_PER_MICROSECOND = 1000.0
# A message's time from this many nanoseconds up shows one decimal of a microsecond, and two below.
MESSAGE_TWO_DECIMALS_BELOW = 10000.0
# The longest title line the charts' width holds at the title's font.
TITLE_LEN_MAX = 88
# The characters of a line under the title that the chart's width holds at its font.
SUB_LEN_MAX = 132
WIDTH = 840
PAD = 24

STYLE = '''<style>
svg { --surface:#fcfcfb; --ink:#0b0b0b; --ink2:#52514e; --muted:#8a8984; --grid:#e4e3df; --other:#a3a29c;
  --s1:#2a78d6; }
@media (prefers-color-scheme: dark) {
  svg { --surface:#1a1a19; --ink:#f0efec; --ink2:#c3c2b7; --muted:#8f8e86; --grid:#33332f; --other:#6b6a64;
    --s1:#3987e5; }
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


def bar_words(server, servers, lower_wins, unit, at_least):
    """The words right of a server's bar: its value, with ≥ where the load held the server back,
    and for another server its cost as a multiple of colibri's, or colibri's rate as a multiple of
    its own, so that each reads as how far apart the two are."""
    value, colibri = servers[server][0], servers["colibri"][0]
    words = f'{"≥ " if server in at_least else ""}{unit(value)}'
    if server == "colibri":
        return words
    ratio = value / colibri if lower_wins else colibri / value
    digits = 1 if ratio >= 10 else 2
    return words + (f", {ratio:.{digits}f}× colibri" if lower_wins else f", colibri {ratio:.{digits}f}×")


def bars_scale(servers, words, space, high, was):
    """The width of one unit of a panel's bars, and the step of its axis. The axis's last tick
    lies BAR_WORDS_WIDTH from the panel's right, and where a bar's words are longer than the space
    right of it, every bar draws shorter, so that the words end inside the panel. colibri's words
    start past the line of the previous release's value, `was`, where that lies beyond its bar."""
    step = nice_step(high, 4)
    scales = [(space - BAR_WORDS_WIDTH) / (math.ceil(high / step) * step)]
    for server, (value, _) in servers.items():
        extent = max(value, was or 0) if server == "colibri" else value
        if extent > 0:
            scales.append((space - BAR_WORDS_GAP - VALUE_CHARACTER_WIDTH * len(words[server])) / extent)
    return min(scales), step


def bars_panel(servers, panel, place, lower_wins, units, at_least, change, facts):
    """One panel of bars. `panel` is its key and its title, `place` its left, its top and its width,
    and `units` the value's unit and the axis's name."""
    (key, label), (left, y0, panel_w), (unit, axis) = panel, place, units
    bar_h, bar_gap, label_w = 18, 9, 104
    parts = [f'<text class="panel" x="{left}" y="{y0 + 14}">{label}</text>']
    bar_left = left + label_w
    colibri = servers["colibri"][0]
    change.record(key, label, colibri, not lower_wins, **facts)
    was = change.was(key)
    words = {server: bar_words(server, servers, lower_wins, unit, at_least) for server in servers}
    words["colibri"] += re.sub(r"<[^>]*>", "", change.mark(key))
    # The scale holds the previous release's value too, so that its line stays inside the panel.
    high = max([value for value, _ in servers.values()] + ([was] if was else []))
    scale, step = bars_scale(servers, words, panel_w - label_w, high, was)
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
        label_x, mark = bar_left + value * scale + BAR_WORDS_GAP, ""
        if server == "colibri":
            line = change.line(key, lambda held: bar_left + held * scale, y, bar_h)
            if line:
                parts.append(line)
                # The label starts past the line when the previous value lies beyond the bar.
                label_x = max(label_x, bar_left + was * scale + BAR_WORDS_GAP)
            mark = change.mark(key)
        parts.append(f'<text class="val" x="{label_x:.1f}" y="{y + bar_h / 2 + 4:.1f}">'
                     f'{bar_words(server, servers, lower_wins, unit, at_least)}{mark}</text>')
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
    if re.search(r"^load=websocket-load", text, re.M):
        return "websocket-load"
    return "paila" if re.search(r"^paila=", text, re.M) else "oha"


def read_latency(text, panels=LATENCY_PROTOCOLS):
    """The bound, the machine, the commit, {protocol: {server: [point]}}, where each point is
    (rate, reached, reached spread, p99, every answer 200, sustained, the load tool the limit), and
    {protocol: {rate: busy share}} of colibri, from a report with the busy shares of design §8
    step 13s. `panels` names the tables it reads: the protocols, or the WebSocket loads of
    bench/report_websocket_latency.py, whose report names colibri's commit as `change`."""
    match = re.search(r"median p99 stays under ([0-9.]+) ms", text)
    if not match:
        sys.exit("chart.py: the report names no bound on p99")
    bound = float(match.group(1))
    header = dict(re.findall(r"^(\w+)=(.*)$", text, re.M))
    machine = ", ".join(value for value in (CPU_PARTS.get(header.get("cpu"), header.get("cpu")), header.get("kernel")) if value)
    commit = (header.get("colibri") or header.get("change") or "unknown").split(",")[0]
    runs, busy, protocol, limit_column, busy_column = {}, {}, None, None, None
    limit_name = LOAD_TOOLS[load_tool(text)][0]
    for line in text.splitlines():
        if line.startswith("## "):
            protocol = line[3:].strip()
            continue
        if not line.startswith("|") or protocol not in dict(panels):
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


def messages_a_second(value, axis=False):
    return requests_a_second(value, True) if axis else f"{value:,.0f} msg/s"


def read_throughput(text, inputs=CPU_INPUTS):
    """{input: {server: (requests a second, spread)}}, the servers each load tool held back, and the
    machine and the commit, from a report of bench/run.sh --throughput. `inputs` names the tables
    it reads."""
    header = dict(re.findall(r"^(\w+)=(.*)$", text, re.M))
    values, at_least, input_name = {}, {}, None
    for line in text.splitlines():
        if line.startswith("## "):
            input_name = line[3:].strip()
            continue
        if not line.startswith("|") or input_name not in dict(inputs):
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


def throughput_readings(texts, inputs, change):
    """The first job's rates of `inputs`, the servers its load tool held back, its machine and its
    commit, and the facts of each panel: colibri's value in each job, and whether the load tool
    held colibri back in a job. `change` reads each job's machine."""
    readings = [read_throughput(text, inputs) for text in texts]
    values, at_least, machine, commit = readings[0]
    require_colibri(values)
    facts = {panel: {"jobs": each, "floor": any("colibri" in reading[1].get(panel, ()) for reading in readings)}
             for panel, each in jobs(readings).items()}
    change.read([reading[2] for reading in readings], commit)
    return values, at_least, machine, commit, facts


def websocket_throughput_chart(texts, run, change=None, release=None):
    """The WebSocket throughput chart of the first job's report (design §8 step 131), which records
    colibri's value in each job, and whether the load held colibri back in a job."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    values, at_least, machine, commit, facts = throughput_readings(texts, WEBSOCKET_INPUTS, change)
    title = verdict_title(values, WEBSOCKET_INPUTS, False, "echoes the most messages a second on one core")
    if not WEBSOCKET_THROUGHPUT_LOAD.search(texts[0]):
        sys.exit("chart.py: the report names no load of --websocket --throughput")
    # The lines say what a bar is and no more: docs/performance.md says how the load runs.
    lines = [version_line(texts, commit, release),
             "Each server echoes binary messages on one core, at full load from two other cores. Longer is better.",
             "A bar marked ≥ is a floor: the server's core was not full, so the load was the limit.",
             *no_deflate(values),
             f"One run of bench.yml measured all: run {run}, {machine}."]
    # "messages a second" is as wide as the space right of the bars, and meets the last tick's name.
    return bars_chart(values, WEBSOCKET_INPUTS, False, title, lines, messages_a_second, "messages/s",
                      f"{title}. " + described(values, WEBSOCKET_INPUTS, messages_a_second), at_least, change, facts)


def throughput_chart(texts, run, change=None, release=None):
    """The throughput chart of the first job's report, which records colibri's value in each job,
    and whether the load tool held colibri back in a job."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    values, at_least, machine, commit, facts = throughput_readings(texts, CPU_INPUTS, change)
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


def record_rates(change, runs, readings, panels, texts):
    """Records what a latency chart keeps of colibri in each panel: its highest sustained rate,
    which no mark compares (decision 190, ruling 2), and its busy share in each job, which a
    panel's name marks against the previous release where it offered the same rates and load and
    read as many jobs (ruling 1)."""
    offered = sorted({point[0] for key, _ in panels for points in runs[key].values() for point in points})
    load = re.search(r"^load=(.*)$", texts[0], re.M)
    method = {"rates": offered, "jobs": len(texts), "load": load.group(1) if load else None}
    for key, label in panels:
        rate, _ = highest(runs[key].get("colibri", []))
        if rate:
            limited = [point[0] for point in runs[key]["colibri"] if point[6]]
            change.record(key, label, rate, True, method, limited=limited, unmarked=True)
        busy = busy_of_jobs(readings, key)
        if busy:
            highest_busy = busy[max(busy, key=int)]
            change.record(f"{key} busy", f"{label} busy share", max(share for share in highest_busy if share),
                          False, method, busy=busy)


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


def highest(points):
    """A server's highest sustained rate, or None, and whether the load tool limited the next rate,
    which makes the rate a floor: bench/report_latency.py's rule. A rate the tool limited that the
    server held counts, though the chart does not draw it."""
    held = [point[0] for point in points if point[5]]
    if not held:
        return None, False
    above = sorted(point for point in points if point[0] > max(held))
    return max(held), bool(above) and above[0][6]


# The latency charts (design §8 steps 131 and 134): the title of each, the sentence of a report
# that names the width of a bin, and the title of each table of distributions.
DISTRIBUTIONS_TITLE = "Latency of a WebSocket echo at the highest rate that every server sustained"
LATENCY_TITLE = "Latency of a request at the highest rate that every server sustained"
BIN_WIDTH = re.compile(re.escape(report_latency_bins.BIN_WIDTH).replace(re.escape("{}"), r"(\d+)"))
BY_TIME = " by time"
MICROSECONDS_PER_MILLISECOND = 1000.0
MILLISECONDS_PER_SECOND = 1000.0
# The decades of microseconds in a millisecond and in a second, for the axis of an echo's time.
MILLISECOND_DECADE = 3
SECOND_DECADE = 6
# The width of the servers' names, the gap between two loads, the height of a row and of its
# histogram, and the least width of a decade that holds a label at each decade.
# A bin that holds an echo is this high at least, so that a row shows how far its echoes reach:
# 1% of a row's echoes lie past its p99, over bins that would each draw under a pixel.
BIN_HEIGHT_LEAST = 1.5
# How dark the band of the rounds' p99 is over the surface.
BAND_OPACITY = 0.14
# The width of a character of the legend's words, about, which places the next mark.
LEGEND_CHARACTER_WIDTH = 6.5
# One server's echoes at one rate in one job: its p50 and its p99 in milliseconds, the medians of
# its rounds, its first bin and the echoes of each bin, the lowest and the highest p99 of the
# rounds, the share of its core that the server ran, or None, and the p99.9 of the load's own
# lateness in milliseconds, or None.
Row = collections.namedtuple("Row", "p50 p99 first echoes low high busy own")
# The heading of the load tool's own figures of one load or protocol, in a report of bench/run.sh
# --websocket --latency and of bench/run.sh --latency.
OWN_SECTION = re.compile(r"^### (\S+) under (?:websocket-load|paila)$")
# What a chart of distributions calls a server's answers: the WebSocket chart's echoes of
# messages, and the HTTP chart's responses to requests. `rate` writes a panel's rate, `axis`
# names the axis of time, and `none` is the row of a server that gave no answer.
Answers = collections.namedtuple("Answers", "rate axis none")
ECHOES = Answers(messages_a_second, "time of an echo", "no echo")
RESPONSES = Answers(requests_a_second, "time of a request", "no response")
# What the place of a server with no row says in a protocol's panel: http.zig serves no h2 and no
# TLS, and h3 is colibri's, chi's and axum's (bench/run_latency.sh).
LATENCY_ABSENT = {"h2": "no h2", "h2-tls": "no TLS", "h3": "no h3"}
# The panels in a row of the HTTP latency chart, and the width of its servers' names.
LATENCY_COLUMNS = 2
LATENCY_NAMES_WIDTH = 104
# The height of a panel's two lines of words over its rows, and of its axis under them.
PANEL_HEAD = 28
PANEL_FOOT = 44
# The space between two rows of panels.
PANELS_GAP = 20
# Half the width of the triangle of the load's own lateness, and its height.
OWN_HALF_WIDTH = 3.5
OWN_HEIGHT = 6
NAMES_WIDTH = 88
LOADS_GAP = 40
ROW_HEIGHT = 62
HISTOGRAM_HEIGHT = 34
DECADE_LABEL_WIDTH = 36


def read_distributions(text):
    """The bins of a decade, and {load: {server: {rate: (p50, p99, first bin, [echoes of each
    bin])}}}, the times in milliseconds, from the section of distributions of a report of
    bench/run.sh --websocket --latency, or of bench/run.sh --latency, whose loads are its
    protocols."""
    width = BIN_WIDTH.search(text)
    if not width:
        sys.exit("chart.py: the report holds no latency distribution, as each report of --latency before design §8 step 134")
    rows, load = {}, None
    for line in text.splitlines():
        if line.startswith("#"):
            load = line[4:-len(BY_TIME)] if line.startswith("### ") and line.endswith(BY_TIME) else None
            continue
        cells = cells_of(line) if line.startswith("|") else []
        # | server | rate | p50 | p99 | first bin | echoes in each bin |
        if load is None or len(cells) != 6 or not cells[1].isdigit():
            continue
        echoes = [] if cells[5] == "—" else [int(count) for count in cells[5].split()]
        rows.setdefault(load, {}).setdefault(name_of(cells[0]), {})[int(cells[1])] = (
            float(cells[2]), float(cells[3]), int(cells[4]), echoes)
    return int(width.group(1)), rows


def read_rounds(text, panels=WEBSOCKET_INPUTS):
    """{load: {server: {rate: (the lowest p99 of the rounds, the highest, the server's busy share
    or None)}}}, the times in milliseconds, from the tables by rate of a report of bench/run.sh
    --websocket --latency, or of bench/run.sh --latency with the protocols as `panels`."""
    rows, load, columns = {}, None, {}
    for line in text.splitlines():
        if line.startswith("#"):
            load = line[3:].strip() if line.startswith("## ") else None
            continue
        cells = cells_of(line) if line.startswith("|") else []
        if load not in dict(panels) or not cells:
            continue
        if cells[0] == "Server":
            columns = {name: index for index, name in enumerate(cells)}
        elif cells[1].isdigit():
            low, high = (float(value) for value in re.search(r"\(([0-9.]+)–([0-9.]+)\)", cells[columns["p99"]]).groups())
            busy = cells[columns[BUSY_COLUMN]] if BUSY_COLUMN in columns else "—"
            rows.setdefault(load, {}).setdefault(name_of(cells[0]), {})[int(cells[1])] = (low, high, None if busy == "—" else float(busy))
    return rows


def read_own(text):
    """{load: {server: {rate: the p99.9 of the load tool's own lateness in milliseconds, the median
    of the rounds}}}, from the tool's own figures of a report of bench/run.sh --websocket --latency
    or of bench/run.sh --latency."""
    rows, load = {}, None
    for line in text.splitlines():
        if line.startswith("#"):
            section = OWN_SECTION.match(line)
            load = section.group(1) if section else None
            continue
        cells = cells_of(line) if line.startswith("|") else []
        # | server | rate | own lateness p99.9 µs | late share | waited share | verdict | sent share |
        if load is not None and len(cells) > 2 and cells[1].isdigit():
            rows.setdefault(load, {}).setdefault(name_of(cells[0]), {})[int(cells[1])] = number(cells[2]) / MICROSECONDS_PER_MILLISECOND
    return rows


def common_rate(servers):
    """The rate whose distributions a load's panel draws, and whether every server sustained it:
    the highest rate that every server sustained with the load not the limit, or the lowest rate
    that every server was offered where there is none. None with no rate that each was offered."""
    held = set.intersection(*({point[0] for point in points if point[5] and not point[6]} for points in servers.values()))
    if held:
        return max(held), True
    offered = set.intersection(*({point[0] for point in points} for points in servers.values()))
    return (min(offered) if offered else None), False


def worst_row(jobs, load, server, rate):
    """A server's row at `rate`: that of the job with the highest p99, with the band of every
    job's rounds, or None where no job measured it. `jobs` holds what read_distributions,
    read_rounds and read_own give of each job's report."""
    rows = []
    for distributions, rounds, own in jobs:
        if rate in distributions.get(load, {}).get(server, {}):
            p50, p99, first, echoes = distributions[load][server][rate]
            low, high, busy = rounds.get(load, {}).get(server, {}).get(rate, (p99, p99, None))
            rows.append(Row(p50, p99, first, echoes, low, high, busy, own.get(load, {}).get(server, {}).get(rate)))
    if not rows:
        return None
    return max(rows, key=lambda row: row.p99)._replace(low=min(row.low for row in rows), high=max(row.high for row in rows))


def echo_time(milliseconds):
    """An echo's time in the unit that reads it best."""
    if milliseconds < 1:
        return f"{milliseconds * MICROSECONDS_PER_MILLISECOND:.0f} µs"
    if milliseconds < MILLISECONDS_PER_SECOND:
        return f"{milliseconds:.3g} ms"
    return f"{milliseconds / MILLISECONDS_PER_SECOND:.3g} s"


def decade_label(decade):
    """The time of a decade of microseconds, as the axis names it."""
    if decade < MILLISECOND_DECADE:
        return f"{10 ** decade:g} µs"
    if decade < SECOND_DECADE:
        return f"{10 ** (decade - MILLISECOND_DECADE):g} ms"
    return f"{10 ** (decade - SECOND_DECADE):g} s"


def websocket_latency_lines(texts, bound, run, machine):
    """The lines under the WebSocket latency chart's title. They say what a row is and no more: the
    legend names each mark, and docs/performance.md says how each is measured."""
    if not WEBSOCKET_LATENCY_LOAD.search(texts[0]):
        sys.exit("chart.py: the report names no load of --websocket --latency")
    return ["Each row counts a server's echoes by their time, from a message's planned instant to the end of its echo. Each load",
            f"runs at the highest rate that every server sustained with p99 under {bound:g} ms. core is the share of its core a server ran.",
            ] + measured_lines(texts, run, machine)


def websocket_latency_chart(texts, run, change=None, release=None):
    """The WebSocket latency chart of one report, or of the reports of each job of one run (design
    §8 step 131): each server's latency distribution at one rate of each load."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    readings = [read_latency(text, WEBSOCKET_INPUTS) for text in texts]
    bound, machine, commit, runs = chart_jobs.combine(readings)
    require_colibri(runs)
    change.read([reading[1] for reading in readings], commit)
    panels = [(key, label) for key, label in WEBSOCKET_INPUTS if key in runs]
    record_rates(change, runs, readings, panels, texts)
    width, jobs = distribution_jobs(texts, WEBSOCKET_INPUTS)
    servers = [name for name in WEBSOCKET_SERVERS if any(name in runs[key] for key, _ in panels)]
    # Each panel's rate, whether every server sustained it, and each server's row there.
    drawn = {}
    for key, _ in panels:
        rate, held = common_rate(runs[key])
        rows = {server: worst_row(jobs, key, server, rate) for server in servers if server in runs[key]}
        # A server with no row among the compressed messages has no permessage-deflate.
        absent = "no permessage-deflate" if key == "websocket-deflate-many" else "—"
        drawn[key] = (rate, held, {server: each for server, each in rows.items() if each}, absent)
    lines = [version_line(texts, commit, release)] + websocket_latency_lines(texts, bound, run, machine)
    if any(point[6] for key, _ in panels for points in runs[key].values() for point in points):
        lines.append(LOAD_TOOLS["websocket-load"][2])
    head, top = heading(DISTRIBUTIONS_TITLE, lines)
    panel_w = (WIDTH - 2 * PAD - NAMES_WIDTH - (len(WEBSOCKET_INPUTS) - 1) * LOADS_GAP) / len(WEBSOCKET_INPUTS)
    rows_top = top + 72
    height = rows_top + len(servers) * ROW_HEIGHT + 44 + change.note_height(LATENCY_MARKED, False)
    description = "; ".join(
        f"{label} at {messages_a_second(drawn[key][0])}: " + ", ".join(
            f"{server} p50 {echo_time(row.p50)} and p99 {echo_time(row.p99)}" for server, row in drawn[key][2].items())
        for key, label in panels if drawn[key][0])
    parts = svg_head(height, "The latency distribution of each WebSocket server at one rate, colibri against other servers",
                     f"{DISTRIBUTIONS_TITLE}. {description}.") + head
    parts += distribution_legend(top + 4, bound)
    scale = time_scale(drawn, width, bound)
    parts += server_names(servers, rows_top)
    for index, (key, label) in enumerate(panels):
        left = PAD + NAMES_WIDTH + index * (panel_w + LOADS_GAP)
        parts += distribution_panel(drawn[key], servers, label + change.mark(f"{key} busy"), (left, top + 44, panel_w), scale, ECHOES)
    change.draw_note(parts, LATENCY_MARKED, False, PAD, height)
    parts.append('</svg>')
    return "\n".join(parts) + "\n"


def distribution_jobs(texts, panels):
    """The bins of a decade, and what read_distributions, read_rounds and read_own give of each
    job's report, for the tables that `panels` names."""
    widths, distributions = zip(*(read_distributions(text) for text in texts))
    if len(set(widths)) != 1:
        sys.exit(f"chart.py: the reports count in bins of different widths: {sorted(set(widths))}")
    return widths[0], [(each, read_rounds(text, panels), read_own(text)) for each, text in zip(distributions, texts)]


def server_names(servers, rows_top):
    """The name of each server at the left of its row, for the panels whose rows start at
    `rows_top`."""
    parts = []
    for index, server in enumerate(servers):
        y = rows_top + index * ROW_HEIGHT + ROW_HEIGHT - 10 - HISTOGRAM_HEIGHT / 2
        parts.append(f'<text class="row" x="{PAD}" y="{y + 4:.1f}">{server}</text>')
    return parts


def measured_lines(texts, run, machine):
    """The last lines under a latency chart's title: the run of bench.yml and its machines. A
    reader of the chart knows no job of bench.yml, so the lines call each job's measurement a run."""
    if len(texts) == 1:
        return [f"One run of bench.yml measured all: run {run}, {machine}."]
    runs = f"Each row is the higher p99 of {len(texts)} runs. bench.yml run {run} measured all:"
    # Two machines name more than the chart's width holds beside the runs, so they take a line.
    return [f"{runs} {machine}."] if len(runs) + len(machine) + 2 <= SUB_LEN_MAX else [runs, f"{machine}."]


def latency_chart(texts, run, change=None, release=None):
    """The HTTP latency chart of one report, or of the reports of each job of one run (design §8
    step 134): each server's latency distribution at one rate of each protocol, in the form of
    the WebSocket latency chart."""
    texts = [texts] if isinstance(texts, str) else texts
    change = change or chart_change.Change()
    readings = [read_latency(text) for text in texts]
    bound, machine, commit, runs = chart_jobs.combine(readings)
    require_colibri(runs)
    change.read([reading[1] for reading in readings], commit)
    panels = [(key, label) for key, label in LATENCY_PROTOCOLS if key in runs]
    record_rates(change, runs, readings, panels, texts)
    width, jobs = distribution_jobs(texts, LATENCY_PROTOCOLS)
    servers = [name for name in LATENCY_SERVERS if any(name in runs[key] for key, _ in panels)]
    # Each panel's rate, whether every server sustained it, and each server's row there.
    drawn = {}
    for key, _ in panels:
        rate, held = common_rate(runs[key])
        rows = {server: worst_row(jobs, key, server, rate) for server in servers if server in runs[key]}
        drawn[key] = (rate, held, {server: each for server, each in rows.items() if each}, LATENCY_ABSENT.get(key, "—"))
    tool = load_tool(texts[0])
    lines = [version_line(texts, commit, release),
             f"{tool} sends GET requests over the GitHub API's routes at fixed rates. Each row counts a server's responses by their time,",
             f"from a request's planned instant to the end of its response. Each protocol runs at the highest rate that every server",
             f"sustained with p99 under {bound:g} ms. core is the share of its core a server ran. chi is a router on Go's net/http, and over",
             "h3 runs on quic-go, and axum on quinn."] + measured_lines(texts, run, machine)
    if any(point[6] for key, _ in panels for points in runs[key].values() for point in points):
        lines.append(LOAD_TOOLS[tool][2])
    head, top = heading(LATENCY_TITLE, lines)
    panel_w = (WIDTH - 2 * PAD - LATENCY_NAMES_WIDTH - (LATENCY_COLUMNS - 1) * LOADS_GAP) / LATENCY_COLUMNS
    block = PANEL_HEAD + len(servers) * ROW_HEIGHT + PANEL_FOOT
    blocks = math.ceil(len(panels) / LATENCY_COLUMNS)
    height = top + 44 + blocks * block + (blocks - 1) * PANELS_GAP + change.note_height(LATENCY_MARKED, False)
    description = "; ".join(
        f"{label} at {requests_a_second(drawn[key][0])}: " + ", ".join(
            f"{server} p50 {echo_time(row.p50)} and p99 {echo_time(row.p99)}" for server, row in drawn[key][2].items())
        for key, label in panels if drawn[key][0])
    parts = svg_head(height, "The latency distribution of each server at one rate of each protocol, colibri against other servers",
                     f"{LATENCY_TITLE}. {description}.") + head
    parts += distribution_legend(top + 4, bound)
    scale = time_scale(drawn, width, bound)
    for index, (key, label) in enumerate(panels):
        y0 = top + 44 + (index // LATENCY_COLUMNS) * (block + PANELS_GAP)
        if index % LATENCY_COLUMNS == 0:
            parts += server_names(servers, y0 + PANEL_HEAD)
        left = PAD + LATENCY_NAMES_WIDTH + (index % LATENCY_COLUMNS) * (panel_w + LOADS_GAP)
        parts += distribution_panel(drawn[key], servers, label + change.mark(f"{key} busy"), (left, y0, panel_w), scale, RESPONSES)
    change.draw_note(parts, LATENCY_MARKED, False, PAD, height)
    parts.append('</svg>')
    return "\n".join(parts) + "\n"


def own_mark(x, base):
    """The triangle of the load's own lateness, under a row's foot at `x`."""
    return (f'<path d="M{x:.1f},{base + 1}L{x - OWN_HALF_WIDTH:.1f},{base + 1 + OWN_HEIGHT}H{x + OWN_HALF_WIDTH:.1f}Z" '
            'fill="var(--ink2)"/>')


def distribution_legend(y, bound):
    """The line that names the marks of a row: its p50, its p99, the band of its rounds' p99, the
    load's own lateness and the bound on p99."""
    ink, ink2 = 'stroke="var(--ink)" stroke-width="1.5"', 'stroke="var(--ink2)"'
    samples = [("p50", 10, lambda x: f'<line x1="{x + 1}" y1="{y}" x2="{x + 1}" y2="{y + 14}" {ink}/>'),
               ("p99", 10, lambda x: f'<line x1="{x + 1}" y1="{y}" x2="{x + 1}" y2="{y + 14}" {ink} stroke-dasharray="2 2"/>'),
               ("p99 range", 22, lambda x: f'<rect x="{x}" y="{y}" width="14" height="14" fill="var(--ink)" opacity="{BAND_OPACITY}"/>'),
               ("load generator's own delay", 16, lambda x: own_mark(x + 5, y + 3)),
               (f"{bound:g} ms bound on p99", 10,
                lambda x: f'<line x1="{x + 1}" y1="{y}" x2="{x + 1}" y2="{y + 14}" {ink2} stroke-width="1.5" stroke-dasharray="4 3"/>')]
    parts, x = [], PAD
    for words, space, mark in samples:
        parts.append(mark(x))
        parts.append(f'<text class="legend" x="{x + space}" y="{y + 11}">{words}</text>')
        x += space + round(LEGEND_CHARACTER_WIDTH * len(words)) + 24
    return parts


def time_scale(drawn, width, bound):
    """The bins of a decade, the two ends of the axis of an echo's time in decades of microseconds,
    and the bound's place on it. The axis runs from the first drawn bin to the last, and holds the
    bound and the decade under it."""
    bound_decade = math.log10(bound * MICROSECONDS_PER_MILLISECOND)
    held = [row for _, _, servers, _ in drawn.values() for row in servers.values() if row.echoes]
    low = min([row.first / width for row in held] + [bound_decade - 1])
    high = max([(row.first + len(row.echoes)) / width for row in held] + [bound_decade])
    return width, low, high, bound_decade


def distribution_panel(panel, servers, label, box, scale, answers):
    """One load's rows, or one protocol's. `panel` is its rate, whether every server sustained it,
    each server's row, and what the place of a server with no row says. `box` is its left, its top
    and its width, `scale` is what time_scale gives, and `answers` holds the chart's words."""
    rate, held, rows, absent = panel
    left, y0, panel_w = box
    width, low, high, bound_decade = scale
    rows_top = y0 + PANEL_HEAD

    def sx(decade):
        return left + (min(max(decade, low), high) - low) / (high - low) * panel_w

    parts = [f'<text class="panel" x="{left:.1f}" y="{y0 + 10}">{label}</text>']
    if rate is None:
        return parts + [f'<text class="tick" x="{left:.1f}" y="{y0 + 26}">no rate that each server was offered</text>']
    at = f"at {answers.rate(rate)}" + ("" if held else ", not sustained by all")
    parts.append(f'<text class="tick" x="{left:.1f}" y="{y0 + 26}">{at}</text>')
    foot = rows_top + len(servers) * ROW_HEIGHT
    bases = [rows_top + (index + 1) * ROW_HEIGHT - 10 for index in range(len(servers))]
    label_each = 1 if panel_w / (high - low) >= DECADE_LABEL_WIDTH else 2
    for decade in range(math.ceil(low), math.floor(high) + 1):
        parts.append(f'<path d="{row_segments(sx(decade), bases)}" fill="none" stroke="var(--grid)" stroke-width="1"/>')
        if (decade - math.ceil(low)) % label_each == 0:
            parts.append(f'<text class="tick" x="{sx(decade):.1f}" y="{foot + 16}" text-anchor="middle">{decade_label(decade)}</text>')
    parts.append(f'<path d="{row_segments(sx(bound_decade), bases)}" fill="none" stroke="var(--ink2)" stroke-width="1" stroke-dasharray="4 3"/>')
    parts.append(f'<text class="tick" x="{left + panel_w:.1f}" y="{foot + 32}" text-anchor="end">{answers.axis}</text>')
    # The share of a row's echoes in one bin that fills a row's height: the highest of the panel.
    most = max((max(row.echoes) / sum(row.echoes) for row in rows.values() if row.echoes), default=1.0)
    for base, server in zip(bases, servers):
        if server not in rows:
            parts.append(f'<text class="tick" x="{left:.1f}" y="{base - HISTOGRAM_HEIGHT / 2 + 4:.1f}">{absent}</text>')
            continue
        parts += distribution_row(rows[server], "--s1" if server == "colibri" else "--other", (sx, left, left + panel_w, base, most),
                                  (width, answers.none))
    return parts


def row_segments(x, bases):
    """The path of a line at `x` down each row's histogram. It leaves the words over a row clear."""
    return "".join(f"M{x:.1f},{base - HISTOGRAM_HEIGHT}V{base}" for base in bases)


def histogram_steps(row, sx, base, most, width):
    """The path of a row's histogram from its foot: a step for each bin, as high as its share of
    the row's echoes over `most`, and BIN_HEIGHT_LEAST at least where the bin holds an echo."""
    total = sum(row.echoes)
    steps = [f"M{sx(row.first / width):.1f},{base}"]
    for index, count in enumerate(row.echoes):
        height = max(count / total / most * HISTOGRAM_HEIGHT, BIN_HEIGHT_LEAST if count else 0.0)
        steps.append(f"V{base - height:.1f}H{sx((row.first + index + 1) / width):.1f}")
    return "".join(steps)


def distribution_row(row, fill, place, counted):
    """One server's row: its p50, its p99 and its core's share in words, the band of its rounds'
    p99, its histogram, a line at its p50 and at its p99, and the triangle of the load's own
    lateness. `place` is the scale of the axis, the row's left, right and foot, and the share of
    its echoes that fills its height. `counted` is the bins of a decade and what a row with no
    answer says. A time under the axis's start draws at the start."""
    sx, left, right, base, most = place
    width, none = counted
    top = base - HISTOGRAM_HEIGHT
    at = lambda milliseconds: sx(math.log10(milliseconds * MICROSECONDS_PER_MILLISECOND) if milliseconds > 0 else -math.inf)
    parts = [f'<line x1="{left:.1f}" y1="{base}" x2="{right:.1f}" y2="{base}" stroke="var(--grid)" stroke-width="1"/>']
    if not row.echoes:
        return parts + [f'<text class="tick" x="{left:.1f}" y="{top - 6}">{none}</text>']
    parts.append(f'<text class="val" x="{left:.1f}" y="{top - 6}"><tspan class="tick">p50 </tspan>{echo_time(row.p50)}'
                 f'<tspan class="tick"> · p99 </tspan>{echo_time(row.p99)}</text>')
    if row.busy is not None:
        parts.append(f'<text class="tick" x="{right:.1f}" y="{top - 6}" text-anchor="end">core {row.busy:.0%}</text>')
    # The p99 of each round of each job lies in the band: two rows whose bands meet do not differ.
    low, high = at(row.low), at(row.high)
    if high > low:
        parts.append(f'<rect x="{low:.1f}" y="{top}" width="{high - low:.1f}" height="{HISTOGRAM_HEIGHT}" fill="var(--ink)" opacity="{BAND_OPACITY}"/>')
    parts.append(f'<path d="{histogram_steps(row, sx, base, most, width)}V{base}Z" fill="var({fill})"/>')
    for milliseconds, dash in ((row.p50, ""), (row.p99, ' stroke-dasharray="2 2"')):
        parts.append(f'<line x1="{at(milliseconds):.1f}" y1="{top - 2}" x2="{at(milliseconds):.1f}" y2="{base + 3}" stroke="var(--ink)" stroke-width="1.5"{dash}/>')
    if row.own is not None:
        parts.append(own_mark(at(row.own), base))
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

## Latency distributions

The answered requests of the counted rounds by their time. A bin is 1/20 of a decade wide.

### h2 by time

| Server | Rate | p50 | p99 | First bin | Requests in each bin |
|---|---|---|---|---|---|
| chi | 1000 | 0.200 | 0.500 | 44 | 100 500 250 100 50 |
| chi | 2000 | 0.200 | 0.500 | 44 | 100 500 250 100 50 |
| chi | 4000 | 0.200 | 0.600 | 44 | 100 500 250 100 50 |
| colibri | 1000 | 0.100 | 0.300 | 38 | 100 500 250 100 50 |
| colibri | 2000 | 0.100 | 0.400 | 38 | 100 500 250 100 50 |
| colibri | 4000 | 0.100 | 20.000 | 38 | 100 500 250 100 50 |

### h3 by time

| Server | Rate | p50 | p99 | First bin | Requests in each bin |
|---|---|---|---|---|---|
| chi | 1000 | 0.200 | 0.500 | 44 | 100 500 250 100 50 |
| colibri | 1000 | 0.100 | 0.300 | 38 | 100 500 250 100 50 |

## paila's own figures

### h2 under paila

| Server | Rate | Own lateness p99.9 µs | Late share | Waited share | Verdict | CPU µs a request |
|---|---|---|---|---|---|---|
| chi | 1000 | 40 (40–40) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | none 2 | 5.0 (5.0–5.0) |
| chi | 2000 | 40 (40–40) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | none 2 | 5.0 (5.0–5.0) |
| chi | 4000 | 40 (40–40) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | none 2 | 5.0 (5.0–5.0) |
| colibri | 1000 | 160 (150–170) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | none 2 | 5.0 (5.0–5.0) |
| colibri | 2000 | 40 (40–40) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | none 2 | 5.0 (5.0–5.0) |
| colibri | 4000 | 40 (40–40) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | none 2 | 5.0 (5.0–5.0) |
"""
# The heading that ends the tables by rate of a report of bench/run.sh --latency.
BY_RATE_END = f"## {report_latency_bins.DISTRIBUTIONS}"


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


# The report of bench/run.sh --websocket --throughput, as bench/report_throughput.py writes it:
# Made-up rates, which no run measured. uWebSockets echoes more short messages than colibri, the
# load held colibri back over the 16 KiB ones, and the two tie over the compressed ones, which
# tungstenite does not serve.
WEBSOCKET_RATES = {
    ("websocket-small-many", "change"): (900000.0, 0.99), ("websocket-small-many", "uwebsockets"): (1200000.0, 0.99),
    ("websocket-small-many", "tungstenite"): (300000.0, 0.99),
    ("websocket-large-many", "change"): (80000.0, 0.70), ("websocket-large-many", "uwebsockets"): (60000.0, 0.99),
    ("websocket-large-many", "tungstenite"): (40000.0, 0.99),
    ("websocket-deflate-many", "change"): (60000.0, 0.99), ("websocket-deflate-many", "uwebsockets"): (59500.0, 0.99)}
WEBSOCKET_THROUGHPUT_REPORT = report_throughput.run_test(WEBSOCKET_RATES)


def websocket_ladders(colibri_busy=0.5, colibri_limit="none"):
    """The ladders of a run of bench/run.sh --websocket --latency, made up: round 0, the warm-up,
    and two counted rounds. colibri holds 2,000 short messages a second with `colibri_busy` of its
    core, and passes the bound at 4,000, where the load names `colibri_limit` the limit.
    uWebSockets holds each rate, and tungstenite reaches 1,500 of 2,000. Each load has the rates of
    its own, and tungstenite serves no compressed message."""
    step = report_websocket_latency.test_step
    small, large, deflate = (key for key, _ in WEBSOCKET_INPUTS)
    ladders = {}
    for round_ in (0, 1, 2):
        ladders[("change", small, round_)] = [step(1000, 300, busy=0.3), step(2000, 400, busy=colibri_busy),
                                              step(4000, 20000, busy=0.99, limit=colibri_limit)]
        ladders[("uwebsockets", small, round_)] = [step(1000, 200), step(2000, 300), step(4000, 500)]
        ladders[("tungstenite", small, round_)] = [step(1000, 500), step(2000, 700, reached=1500, limit="server"), step(4000, 900, reached=1500)]
        ladders[("change", large, round_)] = [step(500, 300, busy=0.3), step(1000, 400, busy=0.6)]
        ladders[("uwebsockets", large, round_)] = [step(500, 250), step(1000, 350)]
        ladders[("tungstenite", large, round_)] = [step(500, 500), step(1000, 900, reached=900)]
        ladders[("change", deflate, round_)] = [step(500, 600, busy=0.4)]
        ladders[("uwebsockets", deflate, round_)] = [step(500, 700)]
    return ladders


# The report of that run, as bench/report_websocket_latency.py writes it.
WEBSOCKET_LATENCY_REPORT = report_websocket_latency.run_test(websocket_ladders())


def test_websocket_rates():
    throughput = websocket_throughput_chart(WEBSOCKET_THROUGHPUT_REPORT, "81")
    assert (">colibri echoes the most messages a second on one core in 16 KiB messages,<" in throughput
            and ">and ties for it in compressed 1 KiB messages; another server is better in 64-byte messages<" in throughput), throughput
    assert ">900,000 msg/s</text>" in throughput and ">1,200,000 msg/s, colibri 0.75×<" in throughput, throughput
    # The load held colibri back over the 16 KiB messages, so its bar there is a floor.
    assert ">≥ 80,000 msg/s<" in throughput and ">40,000 msg/s, colibri 2.00×<" in throughput, throughput
    assert ">60,000 msg/s, colibri 1.33×<" in throughput, throughput
    # Under the title: the version, what a bar is in two lines, the server with no bar, and the run.
    assert throughput.count('<text class="sub"') == 5 and ">messages/s<" in throughput, throughput
    assert ">Each server echoes binary messages on one core, at full load from two other cores. Longer is better.<" in throughput, throughput
    assert ">A bar marked ≥ is a floor: the server's core was not full, so the load was the limit.<" in throughput, throughput
    assert ">tungstenite has no permessage-deflate.<" in throughput and "run 81, Neoverse-N2, Linux 7.0." in throughput, throughput
    assert ">uWebSockets<" in throughput and "req/s" not in throughput, throughput
    # The throughput chart of the other servers draws no WebSocket load, and this chart no other.
    assert ">h2<" not in websocket_throughput_chart(WEBSOCKET_THROUGHPUT_REPORT + THROUGHPUT_REPORT.split("```\n")[1], "81")
    assert "messages" not in throughput_chart(THROUGHPUT_REPORT + WEBSOCKET_THROUGHPUT_REPORT.split("```\n")[1], "79")
    # A rate that rises is better, and a floor that rises is not marked.
    raised = WEBSOCKET_THROUGHPUT_REPORT.replace("| change | 3 | 900,000.0", "| change | 3 | 990,000.0").replace("| change | 3 | 80,000.0", "| change | 3 | 88,000.0")
    svg, held = drawn_with("websocket-throughput", raised, WEBSOCKET_THROUGHPUT_REPORT)
    assert '>990,000 msg/s <tspan class="better">▲10%</tspan>' in svg and svg.count("<tspan class=") == 1 and ">≥ 88,000 msg/s<" in svg, svg
    assert held["chart"] == "websocket-throughput" and held["values"]["websocket-large-many"]["floor"] is True, held
    assert held["values"]["websocket-small-many"] == {"label": "64-byte messages", "value": 990000.0, "higher_is_better": True,
                                                      "jobs": [990000.0]}, held
    test_bar_words()
    test_websocket_latency()


def test_bar_words():
    # A bar's words end inside its panel. A panel is 384 wide, its names take 104, and a character
    # of the words 6.2. uWebSockets' 30 characters of the short messages take 186, and the gap 6:
    # its bar, the longest, draws 88 wide where the axis alone gives it 128, and its words start at
    # 222 and end at the panel's right, 408.
    throughput = websocket_throughput_chart(WEBSOCKET_THROUGHPUT_REPORT, "81")
    assert '<path d="M128,239 h84.0 a4,4 ' in throughput, throughput
    assert '<text class="val" x="222.0" y="252.0">1,200,000 msg/s, colibri 0.75×</text>' in throughput, throughput
    # Words that fit leave the axis as it is, its last tick 120 from the panel's right: colibri's
    # 2.0 µs of h2 draws 160 wide, to the tick of 2 at 696.
    cpu = cpu_chart(CPU_REPORT, "77")
    assert '<path d="M536,172 h156.0 a4,4 ' in cpu and '<text class="tick" x="696.0" y="236" text-anchor="middle">2</text>' in cpu, cpu
    # colibri's mark is among its words. Its 2,000,000 short messages a second are the axis's last
    # tick, and "2,000,000 msg/s ▲10%" takes 124: its bar draws 150 wide, and 160 with no mark.
    rates = lambda colibri: report_throughput.run_test({("websocket-small-many", "change"): (colibri, 0.99),
                                                        ("websocket-small-many", "tungstenite"): (300000.0, 0.99)})
    assert '<path d="M128,172 h156.0 a4,4 ' in websocket_throughput_chart(rates(2000000.0), "81")
    marked, _ = drawn_with("websocket-throughput", rates(2000000.0), rates(1818000.0))
    assert '<path d="M128,172 h146.0 a4,4 ' in marked and '>2,000,000 msg/s <tspan class="better">▲10%</tspan><' in marked, marked
    # The words of a value that fell start past the line of the previous value, 2,000,000, so
    # the line and the words fit: the line draws at 150, and colibri's bar of 1,000,000 75 wide.
    fell, _ = drawn_with("websocket-throughput", rates(1000000.0), rates(2000000.0))
    assert '<path d="M128,172 h71.0 a4,4 ' in fell and '<text class="val" x="284.0" y="185.0">1,000,000 msg/s <tspan class="worse">▼50%' in fell, fell


# A histogram's path in the WebSocket latency chart: where it starts, its steps, and its color.
# The triangle of the load's own lateness: its tip, at a row's foot.
OWN_MARK = re.compile(r'<path d="M([0-9.]+),([0-9.]+)L[0-9.]+,[0-9.]+H[0-9.]+Z" fill="var\(--ink2\)"/>')
HISTOGRAM_PATH = re.compile(r'<path d="M([0-9.]+),([0-9.]+)((?:V[0-9.]+H[0-9.]+)+)V[0-9.]+Z" fill="var\((--\w+)\)"/>')


def test_websocket_latency():
    latency = websocket_latency_chart(WEBSOCKET_LATENCY_REPORT, "82")
    assert ">Latency of a WebSocket echo at the highest rate that every server sustained<" in latency, latency
    # Each load draws the highest rate that each of its servers held: tungstenite holds 1,000 short
    # messages a second and 500 of the 16 KiB ones. Each row names the medians of its rounds.
    assert ("64-byte messages at 1,000 msg/s: colibri p50 150 µs and p99 300 µs, uWebSockets p50 100 µs and p99 200 µs, "
            "tungstenite p50 250 µs and p99 500 µs; 16 KiB messages at 500 msg/s: colibri p50 150 µs and p99 300 µs, "
            "uWebSockets p50 125 µs and p99 250 µs, tungstenite p50 250 µs and p99 500 µs; compressed 1 KiB messages at 500 msg/s: "
            "colibri p50 300 µs and p99 600 µs, uWebSockets p50 350 µs and p99 700 µs.") in latency, latency
    assert latency.count(">at 1,000 msg/s<") == 1 and latency.count(">at 500 msg/s<") == 2 and "not sustained" not in latency, latency
    # Under the title: the version, what a row is in two lines, and the run. The legend names the
    # marks, and docs/performance.md the method.
    assert latency.count('<text class="sub"') == 4, latency
    assert ">Each row counts a server's echoes by their time, from a message's planned instant to the end of its echo. Each load<" in latency
    assert ">runs at the highest rate that every server sustained with p99 under 10 ms. core is the share of its core a server ran.<" in latency
    assert ">One run of bench.yml measured all: run 82, Neoverse-N2, Linux 7.0.<" in latency and "machines" not in latency, latency
    assert '<tspan class="tick">p50 </tspan>150 µs<tspan class="tick"> · p99 </tspan>300 µs</text>' in latency, latency
    # Eight rows: colibri's three in blue, and tungstenite's place among the compressed messages
    # says why it is empty.
    paths = HISTOGRAM_PATH.findall(latency)
    assert [path[3] for path in paths] == ["--s1", "--other", "--other"] * 2 + ["--s1", "--other"], paths
    assert latency.count(">no permessage-deflate<") == 1 and ">—<" not in latency, latency
    assert ">uWebSockets<" in latency and "req/s" not in latency, latency
    # The axis runs from the first bin drawn, bin 39 of 20 a decade, 89 µs, to the bound of 10 ms:
    # 2.05 decades over the panel's 208, and the first panel starts at 112. colibri's row starts at
    # bin 42, 126 µs, and its five bins, each 5.1 wide, hold 10%, 50%, 25%, 10% and 5% of its
    # echoes. The highest fills the row's height of 34.
    x0, base, steps, _ = paths[0]
    edges = [float(edge) for edge in re.findall(r"H([0-9.]+)", steps)]
    heights = [round(float(base) - float(level), 1) for level in re.findall(r"V([0-9.]+)", steps)]
    assert x0 == "127.2" and edges == [132.3, 137.4, 142.4, 147.5, 152.6] and heights == [6.8, 34.0, 17.0, 6.8, 3.4], (x0, edges, heights)
    ticks = re.findall(r'text-anchor="middle">(1 µs|10 µs|100 µs|1 ms|10 ms|100 ms)<', latency)
    assert ticks == ["100 µs", "1 ms", "10 ms"] * 3, ticks
    # A line at its p50 of 150 µs, a dashed one at its p99 of 300 µs, and the bound's at the
    # panel's right, once for each load and once in the legend. The bound's line and each decade's
    # run down each row's histogram, from 218 to 252 in the first row, and not over its words.
    assert re.search(r'<line x1="134.9" y1="[0-9.]+" x2="134.9" y2="[0-9.]+" stroke="var\(--ink\)" stroke-width="1.5"/>', latency), latency
    assert re.search(r'<line x1="165.5" y1="[0-9.]+" x2="165.5" y2="[0-9.]+" stroke="var\(--ink\)" stroke-width="1.5" stroke-dasharray="2 2"/>', latency)
    assert latency.count('stroke-dasharray="4 3"') == 4, latency
    assert ('<path d="M320.0,218V252M320.0,280V314M320.0,342V376" fill="none" stroke="var(--ink2)" stroke-width="1" '
            'stroke-dasharray="4 3"/>') in latency, latency
    assert '<path d="M218.5,218V252M218.5,280V314M218.5,342V376" fill="none" stroke="var(--grid)" stroke-width="1"/>' in latency, latency
    assert ">10 ms bound on p99<" in latency and ">time of an echo<" in latency, latency
    # Each row names the share of its core that the server ran: colibri's 0.3 of the two
    # uncompressed loads, its 0.4 of the compressed one, and each other server's 0.5.
    assert [latency.count(f'text-anchor="end">core {share}%<') for share in (30, 40, 50)] == [2, 1, 5], latency
    # Each round of a row has the p99 of the other, so no row draws a band: the legend alone
    # holds the band's mark.
    assert latency.count(f'opacity="{BAND_OPACITY}"') == 1 and ">p99 range<" in latency, latency
    # Each row marks the p99.9 of the load's own lateness under its foot, and the legend names
    # the mark. The made-up load was 40 µs late, under the axis's start, so each triangle draws
    # at its panel's left: 112 in the first panel, under colibri's foot of 252.
    marks = OWN_MARK.findall(latency)
    assert len(marks) == 9 and marks[1] == ("112.0", "253") and ">load generator's own delay<" in latency, marks
    # A report that holds no figure of the load's own for a load draws no triangle in its rows.
    bare = websocket_latency_chart(WEBSOCKET_LATENCY_REPORT.replace("### websocket-small-many under", "### websocket-small-many with"), "82")
    assert len(OWN_MARK.findall(bare)) == 6, bare
    # A table under a later heading is none of the load's own figures: its 5 ms move no triangle.
    later = websocket_latency_chart(WEBSOCKET_LATENCY_REPORT + "\n## Later\n\n| change | 500 | 5000 | 0 | 0 | none | 1 |\n", "82")
    assert OWN_MARK.findall(later) == marks, OWN_MARK.findall(later)
    test_websocket_latency_rounds()
    test_websocket_latency_rate()
    test_websocket_latency_jobs()
    test_websocket_latency_scale()
    test_websocket_run()


def test_websocket_latency_rounds():
    step = report_websocket_latency.test_step
    small = "websocket-small-many"
    # colibri's p99 of 1,000 short messages a second is 300 µs in one round and 600 µs in the
    # other. The line draws at their median, 450 µs, and the band runs from 300 µs to 600 µs: on
    # the axis of test_websocket_latency, from 165.5 to 196.0. In the second round the load was
    # 400 µs late at p99.9, and 40 µs in the first: the triangle draws at their median, 220 µs.
    ladders = websocket_ladders()
    slow = json.loads(step(1000, 600, busy=0.3))
    slow["own_lateness_p99.9_us"] = 400.0
    ladders[("change", small, 2)][0] = json.dumps(slow)
    rounds = websocket_latency_chart(report_websocket_latency.run_test(ladders), "82")
    assert f'<rect x="165.5" y="218" width="30.5" height="34" fill="var(--ink)" opacity="{BAND_OPACITY}"/>' in rounds, rounds
    assert OWN_MARK.findall(rounds)[1] == ("151.8", "253"), OWN_MARK.findall(rounds)
    assert rounds.count(f'opacity="{BAND_OPACITY}"') == 2, rounds
    assert re.search(r'<line x1="183.4" y1="[0-9.]+" x2="183.4" y2="[0-9.]+" stroke="var\(--ink\)" stroke-width="1.5" stroke-dasharray="2 2"/>', rounds)
    assert '<tspan class="tick">p50 </tspan>225 µs<tspan class="tick"> · p99 </tspan>450 µs</text>' in rounds, rounds
    # A bin that holds one echo of 5,000 would draw under a hundredth of a pixel. It draws
    # BIN_HEIGHT_LEAST, and a bin with no echo draws nothing.
    thin = json.loads(step(1000, 300, busy=None))
    thin["latency_bins"] = {"per_decade": 20, "first": 42, "counts": [4998, 0, 1, 1]}
    ladders = websocket_ladders()
    ladders[("change", small, 1)][0] = ladders[("change", small, 2)][0] = json.dumps(thin)
    reach = websocket_latency_chart(report_websocket_latency.run_test(ladders), "82")
    _, base, steps, _ = HISTOGRAM_PATH.findall(reach)[0]
    heights = [round(float(base) - float(level), 1) for level in re.findall(r"V([0-9.]+)", steps)]
    assert heights == [34.0, 0.0, BIN_HEIGHT_LEAST, BIN_HEIGHT_LEAST], heights
    # Its ladder held no busy share, so the row names none.
    assert [reach.count(f'text-anchor="end">core {share}%<') for share in (30, 40, 50)] == [1, 1, 5], reach


def test_websocket_latency_rate():
    step = report_websocket_latency.test_step
    small = "websocket-small-many"
    drawn = lambda ladders: websocket_latency_chart(report_websocket_latency.run_test(ladders), "82")
    # tungstenite holds 2,000 too: each server held it, and it is the rate drawn.
    ladders = websocket_ladders()
    for round_ in (0, 1, 2):
        ladders[("tungstenite", small, round_)][1] = step(2000, 700)
    assert "64-byte messages at 2,000 msg/s: colibri p50 200 µs and p99 400 µs," in drawn(ladders), drawn(ladders)
    # The load named itself the limit of colibri's 2,000: the rate measures the load, so the chart
    # draws 1,000, and says why.
    for round_ in (0, 1, 2):
        ladders[("change", small, round_)][1] = step(2000, 400, limit="tool")
    limited = drawn(ladders)
    assert "64-byte messages at 1,000 msg/s: colibri p50 150 µs and p99 300 µs," in limited, limited
    assert (">A rate where websocket-load named itself the limit, since its own sends left late, measures the load, and the chart "
            "leaves it out.</text>") in limited and "measures the load" not in drawn(websocket_ladders()), limited
    # tungstenite holds no rate: the chart draws the lowest that each server was offered, and says so.
    ladders = websocket_ladders()
    for round_ in (0, 1, 2):
        ladders[("tungstenite", small, round_)][0] = step(1000, 500, reached=900)
    none = drawn(ladders)
    assert none.count(">at 1,000 msg/s, not sustained by all<") == 1 and none.count(">at 500 msg/s<") == 2, none
    # A server that was offered no rate of the others': the load draws no row.
    for round_ in (0, 1, 2):
        ladders[("tungstenite", small, round_)] = [step(3000, 500)]
    assert ">no rate that each server was offered<" in drawn(ladders) and len(HISTOGRAM_PATH.findall(drawn(ladders))) == 5, drawn(ladders)
    # A server with no run of a load has an empty place there. Among the compressed messages the
    # place says that it has no permessage-deflate, and in another load it holds a dash.
    ladders = websocket_ladders()
    for round_ in (0, 1, 2):
        del ladders[("tungstenite", "websocket-large-many", round_)]
    absent = drawn(ladders)
    assert absent.count(">—<") == 1 and absent.count(">no permessage-deflate<") == 1 and len(HISTOGRAM_PATH.findall(absent)) == 7, absent
    # The latency chart of the other servers reads no WebSocket table, and this chart no other.
    try:
        latency_chart(WEBSOCKET_LATENCY_REPORT, "82")
    except SystemExit as error:
        assert "colibri and another server" in str(error), error
    else:
        raise AssertionError("the latency chart drew a WebSocket report")
    # A report with no distribution draws no chart, and neither does one whose header names no
    # load, of either run by rate.
    for chart, report, said in (
            (websocket_latency_chart, WEBSOCKET_LATENCY_REPORT.replace("A bin is 1/20", "A bin is a part"), "holds no latency distribution"),
            (websocket_latency_chart, WEBSOCKET_LATENCY_REPORT.replace("load=websocket-load, each", "load=websocket-load: each"),
             "names no load of --websocket --latency"),
            (websocket_throughput_chart, WEBSOCKET_THROUGHPUT_REPORT.replace("throughput=10 s a load", "throughput=10 s"),
             "names no load of --websocket --throughput")):
        try:
            chart(report, "82")
        except SystemExit as error:
            assert said in str(error), error
        else:
            raise AssertionError(f"a report that {said} drew a chart")


def test_websocket_latency_jobs():
    # colibri's busy share at 2,000 short messages a second, the highest rate it held, rises 10%.
    costlier = report_websocket_latency.run_test(websocket_ladders(colibri_busy=0.55))
    svg, held = drawn_with("websocket-latency", costlier, WEBSOCKET_LATENCY_REPORT)
    assert '>64-byte messages <tspan class="worse">▼10%</tspan><' in svg and svg.count("<tspan class=") == 17, svg
    assert held["values"]["websocket-small-many"]["value"] == 2000 and held["values"]["websocket-small-many"]["unmarked"] is True, held
    assert held["values"]["websocket-small-many busy"]["busy"] == {"1000": [0.3], "2000": [0.55]}, held
    assert held["values"]["websocket-large-many busy"]["busy"] == {"500": [0.3], "1000": [0.6]}, held
    assert held["values"]["websocket-small-many"]["method"]["rates"] == [500, 1000, 2000, 4000], held
    assert held["values"]["websocket-small-many"]["method"]["load"].startswith("websocket-load, each input's rates as one ladder"), held
    # Two jobs: a row is of the job whose p99 is the higher. In the second job colibri's p99 of
    # 1,000 short messages a second is 600 µs, with a p50 of 100 µs, under the first job's, and
    # the load was 400 µs late at p99.9. Its uWebSockets has a p99 of 100 µs.
    ladders = websocket_ladders()
    slow = json.loads(report_websocket_latency.test_step(1000, 600, busy=0.3))
    slow["latency_us"]["p50"] = 100.0
    slow["own_lateness_p99.9_us"] = 400.0
    for round_ in (0, 1, 2):
        ladders[("change", "websocket-small-many", round_)][0] = json.dumps(slow)
        ladders[("uwebsockets", "websocket-small-many", round_)][0] = report_websocket_latency.test_step(1000, 100)
    second = report_websocket_latency.run_test(ladders)
    for both in ([WEBSOCKET_LATENCY_REPORT, second], [second, WEBSOCKET_LATENCY_REPORT]):
        svg = websocket_latency_chart(both, "82")
        assert "64-byte messages at 1,000 msg/s: colibri p50 100 µs and p99 600 µs, uWebSockets p50 100 µs and p99 200 µs," in svg, svg
        # The last line under the title calls each job's measurement a run.
        assert ">Each row is the higher p99 of 2 runs. bench.yml run 82 measured all: Neoverse-N2, Linux 7.0.<" in svg, svg
        assert svg.count('<text class="sub"') == 4 and "One run of bench.yml" not in svg, svg
        # A row draws the histogram of one job: eight rows, eight histograms. colibri's is the
        # second job's, with the load's lateness there, 400 µs, on the axis of
        # test_websocket_latency.
        assert len(HISTOGRAM_PATH.findall(svg)) == 8 and OWN_MARK.findall(svg)[1] == ("178.2", "253"), svg
        # A row's band holds the p99 of each job's rounds: colibri's 300 µs and 600 µs, from
        # 165.5 to 196.0, and uWebSockets' 100 µs and 200 µs, from 117.1 to 147.6.
        assert f'<rect x="165.5" y="218" width="30.5" height="34" fill="var(--ink)" opacity="{BAND_OPACITY}"/>' in svg, svg
        assert f'<rect x="117.1" y="280" width="30.5" height="34" fill="var(--ink)" opacity="{BAND_OPACITY}"/>' in svg, svg
    single = websocket_latency_chart(second, "82")
    assert "Each row is the higher" not in single and ">One run of bench.yml measured all: run 82, Neoverse-N2, Linux 7.0.<" in single, single
    # Two machines pass the chart's width beside the runs, so they take a line of their own.
    machines = "Neoverse-V3, Linux 7.0.0-1020-azure; Neoverse-N2, Linux 7.0.0-1020-azure"
    lines = websocket_latency_lines([second, second], 10, "50587920717", machines)
    assert lines[-2:] == ["Each row is the higher p99 of 2 runs. bench.yml run 50587920717 measured all:", machines + "."], lines
    assert max(len(line) for line in lines) <= SUB_LEN_MAX, lines
    # A rate that one job did not hold is not the rate drawn.
    for round_ in (0, 1, 2):
        ladders[("uwebsockets", "websocket-large-many", round_)][0] = report_websocket_latency.test_step(500, 250, reached=400)
    fell = websocket_latency_chart([WEBSOCKET_LATENCY_REPORT, report_websocket_latency.run_test(ladders)], "82")
    assert ">at 500 msg/s, not sustained by all<" in fell and fell.count(">at 500 msg/s<") == 1, fell
    # Two jobs whose reports count in bins of different widths draw no chart.
    try:
        websocket_latency_chart([WEBSOCKET_LATENCY_REPORT, WEBSOCKET_LATENCY_REPORT.replace("A bin is 1/20", "A bin is 1/10")], "82")
    except SystemExit as error:
        assert "bins of different widths: [10, 20]" in str(error), error
    else:
        raise AssertionError("two widths of bin drew a chart")


def test_websocket_latency_scale():
    assert [echo_time(time) for time in (0.0004, 0.2, 0.9996, 1, 12.5, 250, 1500)] == [
        "0 µs", "200 µs", "1000 µs", "1 ms", "12.5 ms", "250 ms", "1.5 s"]
    assert [decade_label(decade) for decade in (0, 2, 3, 5, 6, 7)] == ["1 µs", "100 µs", "1 ms", "100 ms", "1 s", "10 s"]
    # uWebSockets' echoes of round 1 run from 1 µs to 10 s: seven decades, too narrow to name each,
    # so the axis names every other one. Its p50 of no time at all draws at the axis's start.
    ladders = websocket_ladders()
    step = json.loads(report_websocket_latency.test_step(1000, 200))
    step["latency_us"]["p50"] = 0.0
    step["latency_bins"] = {"per_decade": 20, "first": 0, "counts": [1] * 140}
    ladders[("uwebsockets", "websocket-small-many", 1)][0] = ladders[("uwebsockets", "websocket-small-many", 2)][0] = json.dumps(step)
    wide = websocket_latency_chart(report_websocket_latency.run_test(ladders), "82")
    ticks = re.findall(r'text-anchor="middle">(1 µs|10 µs|100 µs|1 ms|10 ms|100 ms|1 s|10 s)<', wide)
    assert ticks == ["1 µs", "100 µs", "10 ms", "1 s"] * 3, ticks
    # The row's 140 bins run from the panel's left, 112, to its right, 320, and its p50 draws at
    # the left.
    x0, base, steps, _ = HISTOGRAM_PATH.findall(wide)[1]
    assert x0 == "112.0" and steps.endswith("H320.0") and steps.count("H") == 140, (x0, steps)
    assert re.search(r'<line x1="112.0" y1="[0-9.]+" x2="112.0" y2="[0-9.]+" stroke="var\(--ink\)" stroke-width="1.5"/>', wide), wide
    assert '<tspan class="tick">p50 </tspan>0 µs<tspan class="tick"> · p99 </tspan>200 µs</text>' in wide, wide
    # A run that echoed nothing draws no histogram, and still an axis: the decade under the bound.
    silent = {(server, "websocket-small-many", round_): [report_websocket_latency.test_step(1000, 300, sent=0)]
              for server in ("change", "ws") for round_ in (0, 1, 2)}
    none = websocket_latency_chart(report_websocket_latency.run_test(silent), "82")
    assert not HISTOGRAM_PATH.findall(none) and none.count(">no echo<") == 2, none
    assert re.findall(r'text-anchor="middle">([^<]*)</text>', none) == ["1 ms", "10 ms"], none


# What bench/run.sh and bench/run_websocket.sh assign before bench/run_websocket_rates.sh reads it.
WEBSOCKET_RUN_NAMES = ("websocket_connections=8 websocket_small_len=64 websocket_small_in_flight=16 websocket_large_len=16384 "
                       "websocket_large_in_flight=4 websocket_deflate_len=1024 websocket_deflate_in_flight=16 load_cores=2,3")


def websocket_run(scratch, flags, command):
    """Runs `command` in a shell that sourced bench/run_websocket_rates.sh with `flags` set, as
    bench/run.sh sets its options, and gives the process."""
    script = pathlib.Path(__file__).parent / "run_websocket_rates.sh"
    options = {"h11": "", "h3": "", "profile": "", "throughput": "", "latency": "", **flags}
    assigned = " ".join(f"{name}={value}" for name, value in options.items())
    return subprocess.run(["bash", "-euc", f'{WEBSOCKET_RUN_NAMES} scratch="$0" {assigned}; source "{script}"; {command}', str(scratch)],
                          capture_output=True, text=True)


def test_websocket_run():
    with tempfile.TemporaryDirectory() as scratch:
        # The WebSocket inputs run with one of the two runs by rate or with a profile, or with none
        # of the three, and with no input of another protocol (design §8 step 135).
        for flags, refused in (({}, False), ({"throughput": "yes"}, False), ({"latency": "yes"}, False),
                               ({"throughput": "yes", "latency": "yes"}, True), ({"h11": "yes"}, True), ({"h3": "yes"}, True),
                               ({"profile": "yes"}, False), ({"profile": "yes", "throughput": "yes"}, True),
                               ({"profile": "yes", "latency": "yes"}, True)):
            done = websocket_run(scratch, flags, "check_websocket_options")
            assert done.returncode == (2 if refused else 0) and ("--throughput or --latency alone" in done.stderr) == refused, (flags, done)
        # Each load gives the tool its input's options. A stand-in for the tool prints what it got.
        tool = pathlib.Path(scratch, "websocket-load")
        tool.write_text('#!/usr/bin/env bash\necho "$*"\n')
        tool.chmod(0o755)

        def load(command):
            return websocket_run(scratch, {}, f'write_websocket_rate_loads; bash "$scratch"/{command}')

        full = "-url ws://127.0.0.1:18480/echo -connections 8 -seconds 10s"
        assert load("websocket_throughput_load.sh websocket-small-many 18480").stdout == f"{full} -bytes 64 -in-flight 16\n"
        assert load("websocket_throughput_load.sh websocket-large-many 18480").stdout == f"{full} -bytes 16384 -in-flight 4\n"
        assert load("websocket_throughput_load.sh websocket-deflate-many 18480").stdout == f"{full} -bytes 1024 -in-flight 16 -deflate\n"
        paced = "-url ws://127.0.0.1:18480/echo -connections 8 -in-flight 64 -workers 2 -seconds 5s -pid 4242"
        assert (load("websocket_ladder.sh websocket-small-many 18480 4242").stdout
                == f"{paced} -bytes 64 -rates 10000,20000,40000,80000,160000,320000,640000,1280000\n")
        assert (load("websocket_ladder.sh websocket-large-many 18480 4242").stdout
                == f"{paced} -bytes 16384 -rates 2000,5000,10000,20000,40000,60000,80000\n")
        assert (load("websocket_ladder.sh websocket-deflate-many 18480 4242").stdout
                == f"{paced} -bytes 1024 -rates 2000,5000,10000,20000,40000,60000 -deflate\n")
        # An input of another protocol has no load here.
        assert load("websocket_ladder.sh h2-many 18480 4242").returncode == 2
        assert load("websocket_throughput_load.sh h2-many 18480").returncode == 2
        # Under --throughput, bench/run_throughput.sh gives a WebSocket input to that load, and
        # writes no line of h2load's into the header.
        script = pathlib.Path(__file__).parent / "run_throughput.sh"
        sourced = f'tls_suite=none h3_file=none h3_shell=(bash -c) websocket=yes; source "{script}"; write_websocket_rate_loads'
        done = websocket_run(scratch, {}, f'{sourced}; bash "$scratch"/load_throughput.sh websocket-small-many 18480; throughput_machine')
        assert done.stdout == f"{full} -bytes 64 -in-flight 16\n", done
        other = websocket_run(scratch, {}, f'{sourced.replace("websocket=yes", "websocket=")}; throughput_machine')
        assert other.stdout.startswith("throughput=10 s a load, 32 connections, 100 streams on each h2 or h3 connection"), other
        # The header's lines of each run are the ones that the charts read, and the ones that the
        # reports' test reports hold.
        throughput = websocket_run(scratch, {"throughput": "yes"}, "websocket_rates_machine").stdout
        assert WEBSOCKET_THROUGHPUT_LOAD.search(throughput).groups() == ("10", "8"), throughput
        assert throughput.splitlines()[0] + "\n" in report_throughput.TEST_WEBSOCKET_MACHINE, throughput
        latency = websocket_run(scratch, {"latency": "yes"}, "websocket_rates_machine").stdout
        assert WEBSOCKET_LATENCY_LOAD.search(latency).groups() == ("8", "64") and load_tool(latency) == "websocket-load", latency
        assert "ladder=5 seconds a rate, p99_bound_ms=10\n" in latency, latency
        for line in latency.splitlines()[:2]:
            assert line + "\n" in report_websocket_latency.TEST_MACHINE, line
        # Each run names each input's messages.
        for text in (throughput, latency):
            assert len(re.findall(r"^websocket-(?:small|large|deflate)-many=messages of \d+ bytes", text, re.M)) == len(WEBSOCKET_INPUTS), text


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
    assert ">Latency of a request at the highest rate that every server sustained<" in latency, latency
    # Each protocol draws the highest rate that each of its servers held: chi holds 1,000 req/s
    # over h2 alone. Over h3 it reached 900 in a round, so no rate is held by all, and the panel
    # draws the lowest rate and says so. Each row names the medians of its rounds.
    assert ("h2 at 1,000 req/s: colibri p50 100 µs and p99 300 µs, net/http + chi p50 200 µs and p99 500 µs; "
            "h3 at 1,000 req/s: colibri p50 100 µs and p99 300 µs, net/http + chi p50 200 µs and p99 500 µs.") in latency, latency
    assert latency.count(">at 1,000 req/s<") == 1 and latency.count(">at 1,000 req/s, not sustained by all<") == 1, latency
    # Under the title: the version, what a row is, what chi and axum run on, and the run.
    assert latency.count('<text class="sub"') == 6, latency
    assert ">paila sends GET requests over the GitHub API's routes at fixed rates. Each row counts a server's responses by their time,<" in latency
    assert ">sustained with p99 under 10 ms. core is the share of its core a server ran. chi is a router on Go's net/http, and over<" in latency
    assert ">One run of bench.yml measured all: run 78, Neoverse-N2, Linux 7.0.<" in latency and "jobs" not in latency, latency
    assert all(len(line) <= SUB_LEN_MAX for line in headings(latency)), headings(latency)
    assert '<tspan class="tick">p50 </tspan>100 µs<tspan class="tick"> · p99 </tspan>300 µs</text>' in latency, latency
    # Four rows, colibri's two in blue, on the axis of a request's time with the bound on p99.
    paths = HISTOGRAM_PATH.findall(latency)
    assert [path[3] for path in paths] == ["--s1", "--other"] * 2, paths
    assert ">10 ms bound on p99<" in latency and latency.count(">time of a request<") == 2 and "echo" not in latency, latency
    assert ">net/http + chi<" in latency and "msg/s" not in latency and "<circle" not in latency, latency
    # The two panels are side by side: h2 starts right of the names, at 128, and h3 one panel's
    # width of 324 and the gap of 40 on. colibri's row starts at bin 38 of 20 a decade, 79 µs,
    # the axis's start, and its five bins hold 10%, 50%, 25%, 10% and 5% of its responses.
    x0, base, steps, _ = paths[0]
    heights = [round(float(base) - float(level), 1) for level in re.findall(r"V([0-9.]+)", steps)]
    assert x0 == "128.0" and paths[2][0] == "492.0" and heights == [6.8, 34.0, 17.0, 6.8, 3.4], (x0, paths[2][0], heights)
    # Each round of a row has the p99 of the other, so no row draws a band: the legend alone holds
    # the band's mark.
    assert latency.count(f'opacity="{BAND_OPACITY}"') == 1 and ">p99 range<" in latency, latency
    # Each h2 row marks the p99.9 of paila's own send lateness under its foot: colibri's 160 µs,
    # and chi's 40 µs at the axis's start. The report holds no figure of paila's for h3.
    marks = OWN_MARK.findall(latency)
    assert len(marks) == 3 and marks[2][0] == "128.0" and float(marks[1][0]) > 128.0, marks
    # A report with the busy shares of design §8 step 13s names each row's share of its core.
    wider = with_busy(LATENCY_REPORT, {("colibri", 1000): 0.30, ("chi", 1000): 0.60})
    busy = latency_chart(wider, "78")
    assert [busy.count(f'text-anchor="end">core {share}%<') for share in (30, 60)] == [2, 2] and "core" not in latency.split("</style>")[1].replace(
        "core is the share of its core a server ran", ""), busy
    test_latency_jobs()
    test_latency_grid()
    test_latency_report()
    test_limit(latency)
    test_oha_report()
    chart_jobs.test()


def test_latency_jobs():
    # Two runs: the second's colibri answers 1,000 req/s over h2 with a higher p99, so the row is
    # the second run's, with the band of both runs' rounds, and the chart says it read two runs.
    second = LATENCY_REPORT.replace("| colibri | 1000 | 0.100 | 0.300 | 38 |", "| colibri | 1000 | 0.150 | 0.450 | 40 |", 1)
    second = second.replace("| colibri | 1000 | 1000.00 (999.00–1000.00) | 0.10 (0.10–0.10) | 0.30 (0.30–0.30)",
                            "| colibri | 1000 | 1000.00 (999.00–1000.00) | 0.15 (0.15–0.15) | 0.45 (0.40–0.50)")
    assert second.count("0.450") == 1 and second.count("0.45 (0.40–0.50)") == 1, second
    both = latency_chart([LATENCY_REPORT, second], "78")
    assert "h2 at 1,000 req/s: colibri p50 150 µs and p99 450 µs," in both, both
    assert ">Each row is the higher p99 of 2 runs. bench.yml run 78 measured all: Neoverse-N2, Linux 7.0.<" in both, both
    assert both.count(f'opacity="{BAND_OPACITY}"') == 2, both
    # A run whose chi did not hold 1,000 req/s over h2 leaves no rate that every server held in
    # every run.
    failed = LATENCY_REPORT.replace("| chi | 1000 | 1000.00 (999.00–1000.00)", "| chi | 1000 | 1000.00 (900.00–1000.00)")
    assert failed != LATENCY_REPORT and latency_chart([LATENCY_REPORT, failed], "78").count(", not sustained by all<") == 2
    # Reports whose bins differ in width draw no chart.
    try:
        latency_chart([LATENCY_REPORT, LATENCY_REPORT.replace("1/20 of a decade", "1/10 of a decade")], "78")
    except SystemExit as error:
        assert "bins of different widths" in str(error), error
    else:
        raise AssertionError("a chart took reports whose bins differ in width")


def test_latency_grid():
    # Four protocols draw two rows of two panels, each row of panels with the servers' names at
    # its left. http.zig serves no h2, no TLS and no h3, and its places say so.
    tables = {key: LATENCY_REPORT[LATENCY_REPORT.index("## h2\n"):LATENCY_REPORT.index("## h3\n")].replace("## h2", f"## {key}")
              for key in ("h11", "h2-tls")}
    httpz = "| httpz | 1000 | 1000.00 (999.00–1000.00) | 0.10 (0.10–0.10) | 0.30 (0.30–0.30) | 0.40 (0.40–0.40) | yes |\n"
    by_time = LATENCY_REPORT[LATENCY_REPORT.index("### h2 by time"):LATENCY_REPORT.index("### h3 by time")]
    report = LATENCY_REPORT.replace("## h2\n", tables["h11"].rstrip("\n") + "\n" + httpz + "\n## h2\n", 1)
    report = report.replace("## h3\n", tables["h2-tls"] + "## h3\n", 1)
    report = report.replace("### h2 by time", by_time.replace("h2 by time", "h11 by time").rstrip("\n")
                            + "\n| httpz | 1000 | 0.100 | 0.300 | 38 | 100 500 250 100 50 |\n\n"
                            + by_time.replace("h2 by time", "h2-tls by time") + "### h2 by time", 1)
    grid = latency_chart(report, "78")
    panels = re.findall(r'<text class="panel" x="([0-9.]+)" y="([0-9.]+)">([^<]+)</text>', grid)
    assert [panel[2] for panel in panels] == ["h11", "h2", "h2 over TLS", "h3"], panels
    assert panels[0][0] == panels[2][0] == "128.0" and panels[1][0] == panels[3][0] == "492.0", panels
    assert panels[0][1] == panels[1][1] and panels[2][1] == panels[3][1] and float(panels[2][1]) > float(panels[0][1]), panels
    assert grid.count('<text class="row"') == 6 and grid.count(">http.zig<") == 2, grid
    assert [grid.count(f">{words}<") for words in ("no h2", "no TLS", "no h3", "—")] == [1, 1, 1, 0], grid
    assert len(HISTOGRAM_PATH.findall(grid)) == 9, grid


def test_latency_report():
    """The chart of a report that bench/report_latency.py writes from two ladders of paila, each
    step with its latency histogram: the report's words are the ones that the chart reads."""
    step = report_latency_ladder.step
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("kernel=Linux 7.0\ncpu=0xd49\ncolibri=0123abcd, zig 0.16.0\nversion=v0.2.0\n"
                                                        "paila=paila 0.4.0, v0.4.0 bba12504\n")
        samples = [(1000 + second, 100_000_000 * second, (0, 0, 0)) for second in range(12)]
        for round_ in (0, 1, 2):
            for server, microseconds in (("colibri", 101), ("chi", 201)):
                # 4,900 responses in one counter of 1 µs, and 100 at 2.1 ms.
                counters = [[(microseconds * 1000 + 999) / 1e9, 4900], [0.002105999, 100]]
                steps = [step(1000, 1000.0, 0.0021, {"200": 5000}, counters=counters),
                         step(2000, 1005.0, 0.0021, {"200": 5000}, counters=counters)]
                report_latency_ladder.write_ladder(scratch, round_, "h2", server, steps, samples)
        text = report_latency.report(scratch, 10)
    drawn = latency_chart(text, "78")
    # Both servers hold 2,000 req/s. colibri's 101 µs is in bin 40 of 20 a decade and its 2.1 ms in
    # bin 66: 27 bins, the first 98% of its responses and the last 2%.
    assert "h2 at 2,000 req/s: colibri p50 525 µs and p99 2.1 ms, net/http + chi p50 525 µs and p99 2.1 ms." in drawn, drawn
    paths = HISTOGRAM_PATH.findall(drawn)
    heights = [round(float(paths[0][1]) - float(level), 1) for level in re.findall(r"V([0-9.]+)", paths[0][2])]
    assert len(paths) == 2 and len(heights) == 27 and heights[0] == 34.0 and heights[-1] == BIN_HEIGHT_LEAST, heights
    assert set(heights[1:-1]) == {0.0} and drawn.count('text-anchor="end">core 10%<') == 2, heights
    # paila's own lateness, 50 µs in each made-up step, marks each row.
    assert len(OWN_MARK.findall(drawn)) == 3, drawn


def with_limit(report, limited, column=report_latency.LIMIT_COLUMN):
    """The report with the column of design §8 step 13f.8, which says yes for each row of
    `limited`, each a (server, rate) of the h2 table."""
    return with_column(report, column, lambda server, rate: "yes" if (server, rate) in limited else "no")


def with_column(report, column, cell):
    """The report with one more column in each table by rate, whose rows hold `cell(server,
    rate)`. The tables by time and of paila's own figures stay as they are."""
    by_rate, mark, rest = report.partition(BY_RATE_END)
    lines = []
    for line in by_rate.splitlines():
        cells = cells_of(line) if line.startswith("|") else []
        if cells[:1] == ["Server"] and "Rate" in cells:
            line += f" {column} |"
        elif line.startswith("|---|---|---|"):
            line += "---|"
        elif len(cells) > 1 and cells[1].isdigit():
            line += f" {cell(cells[0], int(cells[1]))} |"
        lines.append(line)
    return "\n".join(lines) + "\n" + (f"\n{mark}{rest}" if mark else "")


def with_busy(report, shares):
    """The report with the column of colibri's busy share of design §8 step 13s, from `shares`,
    {(server, rate): busy share} of each table, and a dash for each other row."""
    return with_column(report, BUSY_COLUMN, lambda server, rate: "—" if (server, rate) not in shares else f"{shares[(server, rate)]:.2f}")


# colibri's busy share at each rate of the latency fixture: it holds 1,000 and 2,000 req/s over h2.
BUSY = {("colibri", 1000): 0.30, ("colibri", 2000): 0.50, ("colibri", 4000): 0.99, ("chi", 1000): 0.60}


def test_busy():
    # colibri's busy share at 2,000 req/s over h2, the highest rate it held in both releases, rises
    # 10%, which is worse (decision 190, ruling 1).
    previous = with_busy(LATENCY_REPORT, BUSY)
    costlier = with_busy(LATENCY_REPORT, {**BUSY, ("colibri", 2000): 0.55, ("chi", 1000): 0.90})
    latency, values = drawn_with("latency", costlier, previous)
    assert '>h2 <tspan class="worse">▼10%</tspan><' in latency and change_marks(latency) == 1, latency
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
    assert not change_marks(drawn_with("latency", [costlier, same], previous)[0])
    # No job of the previous release's model marks nothing.
    latency = drawn_with("latency", [other, other], previous)[0]
    assert not change_marks(latency) and "v0.1.0 ran on another CPU model" in latency, latency


def test_limit(latency):
    # paila set the latency of colibri's 1,000 over h2, so the rate measures paila: no rate is left
    # that every server held with the load not the limit, and a line says why.
    limited = latency_chart(with_limit(LATENCY_REPORT, {("colibri", 1000)}), "78")
    assert limited.count(", not sustained by all<") == 2, limited
    assert (">A rate where paila named itself the limit, since its own sends left late, measures paila, and the chart "
            "leaves it out.</text>") in limited, limited
    # With no rate of paila's, the column changes nothing, and no line speaks of its limit.
    assert latency_chart(with_limit(LATENCY_REPORT, set()), "78") == latency and "measures paila" not in latency
    # paila set colibri's 4,000, which no panel draws: the rows are the same, and the line is there.
    above = latency_chart(with_limit(LATENCY_REPORT, {("colibri", 4000)}), "78")
    described = re.compile(r"<desc.*?</desc>", re.S)
    assert described.search(above).group(0) == described.search(latency).group(0) and "measures paila" in above, above
    assert above.count(">at 1,000 req/s<") == 1, above
    # A run where paila set a rate leaves the rate out of the chart that combines both runs.
    both = latency_chart([with_limit(LATENCY_REPORT, set()), with_limit(LATENCY_REPORT, {("colibri", 1000)})], "78")
    assert both.count(", not sustained by all<") == 2, both


def test_oha_report():
    # A report from before design §8 step 13f.10 names oha above its tables, and its column says
    # where oha set the latency. read_latency reads that column still, for the values of a
    # release before paila.
    before = LATENCY_REPORT.replace("paila=paila 0.1.0, v0.1.0 97189c2c", "oha=v1.16.0 c156bf3d, with h3")
    assert before != LATENCY_REPORT and load_tool(before) == "oha" and load_tool(LATENCY_REPORT) == "paila", before
    points = read_latency(with_limit(before, {("colibri", 4000)}, "oha the limit"))[3]["h2"]["colibri"]
    assert [point[6] for point in points] == [False, False, True], points
    # paila's column means nothing in oha's report, and oha's nothing in paila's.
    assert not any(point[6] for point in read_latency(with_limit(before, {("colibri", 4000)}))[3]["h2"]["colibri"])
    assert not any(point[6] for point in read_latency(with_limit(LATENCY_REPORT, {("colibri", 4000)}, "oha the limit"))[3]["h2"]["colibri"])
    # A report with no section of distributions, as each before design §8 step 134, draws no chart.
    try:
        latency_chart(before[:before.index(BY_RATE_END)], "78")
    except SystemExit as error:
        assert "no latency distribution" in str(error), error
    else:
        raise AssertionError("a report with no distribution drew a latency chart")


def change_marks(svg):
    """The ▲ and ▼ marks of a chart. A latency chart's rows hold other tspans, of their words."""
    return len(re.findall(r'<tspan class="(?:better|worse)">', svg))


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
    assert ">h2<" in latency and not change_marks(latency) and 'class="was"' not in latency, latency
    assert "▲ marks colibri's busy share at the highest rate each job held 5% or more better than v0.1.0's, ▼ one that much worse." in latency
    assert values["values"]["h2"]["value"] == 1000 and values["values"]["h3"]["value"] == 1000, values
    assert values["values"]["h2"]["unmarked"] is True and chart_change.Change().share("h2") is None, values
    assert values["values"]["h2"]["method"] == {"rates": [1000, 2000, 4000], "jobs": 1, "load": None}, values
    # A previous release with no busy share, as each before decision 190, marks no latency change.
    assert not change_marks(drawn_with("latency", with_busy(slower, {**BUSY, ("colibri", 1000): 0.9}), LATENCY_REPORT)[0])
    # A release that offered other rates or another load, or read another count of jobs, does not
    # compare.
    fewer = "\n".join(line for line in slower.splitlines() if "| 4000 |" not in line)
    loaded = slower.replace("kernel=Linux 7.0", "kernel=Linux 7.0\nload=h11 128 connections")
    for report in ([slower, slower], fewer, loaded):
        other = drawn_with("latency", report, LATENCY_REPORT)[0]
        assert not change_marks(other) and "▲ marks" not in other, other
        assert ("v0.1.0's chart offered other rates or another load, or read another count of jobs, so this chart "
                "marks no change since it.") in other, other
    loaded_busy = with_busy(loaded, {**BUSY, ("colibri", 1000): 0.33})
    assert "▼10%" in drawn_with("latency", loaded_busy, with_busy(LATENCY_REPORT.replace("kernel=Linux 7.0", "kernel=Linux 7.0\nload=h11 128 connections"), BUSY))[0]
    assert "Each row is the higher p99 of 2 runs." in drawn_with("latency", [LATENCY_REPORT, slower], LATENCY_REPORT)[0]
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
    assert ">h2<" in latency and not change_marks(latency), latency
    # paila set the latency of the previous release alone: still not marked.
    assert not change_marks(drawn_with("latency", with_limit(LATENCY_REPORT, set()), previous)[0])
    # Where paila set no rate in either release, the same fall is still not marked: no mark
    # compares the highest sustained rate (decision 190, ruling 2).
    unlimited = drawn_with("latency", with_limit(LATENCY_REPORT, set()), with_limit(held, set()))[0]
    assert ">h2<" in unlimited and not change_marks(unlimited), unlimited


def headings(svg):
    """The texts of a chart's title and of the lines under it, in order."""
    return re.findall(r'<text class="(?:title|sub)" [^>]*>([^<]*)</text>', svg)


def test_version():
    # Each chart's first line under its title names the version and the commit it measured, and
    # the commit shows once (design §8 step 102).
    label = "colibri v0.2.0, commit 0123abcd"
    for kind, report in TEST_REPORTS:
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
    test_websocket_rates()
    test_latency()
    test_change()
    chart_change.test()
    with tempfile.TemporaryDirectory() as scratch:
        for kind, report in TEST_REPORTS:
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


CHARTS = {"cpu": cpu_chart, "throughput": throughput_chart, "latency": latency_chart, "websocket": websocket_chart,
          "websocket-throughput": websocket_throughput_chart, "websocket-latency": websocket_latency_chart}
# Each chart's test report.
TEST_REPORTS = (("cpu", CPU_REPORT), ("throughput", THROUGHPUT_REPORT), ("latency", LATENCY_REPORT), ("websocket", WEBSOCKET_REPORT),
                ("websocket-throughput", WEBSOCKET_THROUGHPUT_REPORT), ("websocket-latency", WEBSOCKET_LATENCY_REPORT))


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
