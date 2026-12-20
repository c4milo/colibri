"""The report of bench/run.sh --websocket --latency (design §8 step 131).

bench/websocket/load sends each WebSocket input to each server at fixed rates, as one ladder on
the same connections, and writes one line of JSON for each rate. The report reads those lines for
each input, server and round, discards round 0, the warm-up, and writes for each rate the median
and the spread of the counted rounds: the echoes a second that arrived within the rate's time,
and the p50, p99 and p99.9 latency, each message timed from its planned instant to the end of its
echo. A rate is sustained when the median p99 stays under the bound, every message that the load
sent was echoed, and the load reached 95% of the rate in every round. The summary gives each
server's highest sustained rate.

The load names the side that was the limit of each rate itself, by paila's rule (paila's design
§9): itself when its own sends left late, and the server when messages waited for a place among
the ones on their way. A rate where it named itself in most counted rounds measures the load and
not the server, and each input's table says so in its column `websocket-load the limit`. Its limit
adds latency and takes rate away, so a rate the server held all the same still counts as held. A
highest rate whose next rate the load limited is a floor, which the summary marks with ≥.

The tables have the form of bench/report_latency.py's, so that bench/chart.py reads both. After
them comes each rate's latency distribution, which bench/chart.py draws: the echoes of the counted
rounds by their time, in the bins that the load counts them in, each a share of a decade wide. Last
comes a section of the load's own figures: the p99.9 of its own lateness, the two shares that its
verdict reads, the verdict, and the share of the planned messages that it sent.

    python3 bench/report_websocket_latency.py <scratch> <report.md> --p99-bound-ms <ms>
    python3 bench/report_websocket_latency.py --test
"""

import json
import math
import pathlib
import statistics
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import report_latency

FIRST_COUNTED_ROUND = 1
# Microseconds in a millisecond: the load reports microseconds, and the tables give milliseconds.
US_PER_MS = 1000.0
PERCENTILES = ("p50", "p99", "p99.9")
# The column of each input's table that says the load and not the server set a rate's latency,
# which bench/chart.py reads.
LIMIT_COLUMN = "websocket-load the limit"
# The column that gives the share of its core that the server's threads ran, as
# bench/report_latency.py names it.
BUSY_COLUMN = report_latency.BUSY_FIGURES[0][0]
# The decimals of a rate, of a latency in milliseconds, and of a share.
RATE_DIGITS = 2
LATENCY_DIGITS = 3
SHARE_DIGITS = 3
# The title of the section of distributions, and the sentence that names the width of a bin, which
# bench/chart.py reads.
DISTRIBUTIONS = "Latency distributions"
BIN_WIDTH = "A bin is 1/{} of a decade wide"


def read_ladder(path):
    """The steps of one ladder: each line of JSON that the load wrote after its settings."""
    steps = [json.loads(line) for line in pathlib.Path(path).read_text().splitlines() if line.startswith("{")]
    if not steps:
        sys.exit(f"report_websocket_latency.py: {path} holds no rate")
    return steps


def measurement_of(step, round_):
    """What the report reads of one rate of one round."""
    measurement = {
        "rps": step["reached"],
        "ok": step["sent"] > 0 and step["echoed"] == step["sent"],
        "round": round_,
        report_latency.TOOL_LIMIT: step["limit"] == "tool",
        "own p99.9": step["own_lateness_p99.9_us"],
        "late": step["late_share"],
        "waited": step["waited_share"],
        "limit": step["limit"],
        "sent": step["sent"] / step["planned"] if step["planned"] else 0.0,
        "bins": step["latency_bins"],
    }
    for name in PERCENTILES:
        measurement[name] = step["latency_us"][name] / US_PER_MS
    if "server_busy" in step:
        measurement[BUSY_COLUMN] = step["server_busy"]
    return measurement


def read_runs(scratch):
    """{(input, server, rate): [measurement of each counted round]}, in the order they first ran."""
    runs = {}
    for line in pathlib.Path(scratch, "ladders.csv").read_text().splitlines():
        server, input_name, round_text, path = line.split(",")
        if int(round_text) < FIRST_COUNTED_ROUND:
            continue
        for step in read_ladder(path):
            runs.setdefault((input_name, server, step["rate"]), []).append(measurement_of(step, int(round_text)))
    return runs


def spread(values, digits):
    return f"{statistics.median(values):.{digits}f} ({min(values):.{digits}f}–{max(values):.{digits}f})"


def rates_of(runs, input_name, server):
    return sorted(rate for (each, name, rate) in runs if each == input_name and name == server)


def highest_cell(runs, input_name, server, bound_ms):
    """A server's highest sustained rate of an input, marked ≥ when the load limited the next rate
    that the server was offered: bench/report_latency.py's rule."""
    rates = rates_of(runs, input_name, server)
    if not rates:
        return "—"
    held = [rate for rate in rates if report_latency.sustained(runs[(input_name, server, rate)], rate, bound_ms)]
    if not held:
        return "none"
    above = [rate for rate in rates if rate > max(held)]
    floor = bool(above) and report_latency.tool_limited(runs[(input_name, server, above[0])])
    return f"{'≥ ' if floor else ''}{max(held)} messages/s"


def details(runs, inputs, servers):
    """The table of each input: the medians and the spread of every server at every rate."""
    columns = ["Server", "Rate", "Reached messages/s", "p50", "p99", "p99.9", "All echoed", BUSY_COLUMN, LIMIT_COLUMN]
    lines = []
    for input_name in inputs:
        lines += ["", f"## {input_name}", "",
                  "Medians, with the lowest and the highest round in parentheses. Latency in milliseconds, each "
                  "message timed from its planned instant to the end of its echo.", "",
                  "| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
        for server in servers:
            for rate in rates_of(runs, input_name, server):
                measurements = runs[(input_name, server, rate)]
                cells = [spread([m["rps"] for m in measurements], RATE_DIGITS)]
                cells += [spread([m[name] for m in measurements], LATENCY_DIGITS) for name in PERCENTILES]
                cells.append("yes" if all(m["ok"] for m in measurements) else "no")
                cells.append(report_latency.busy_cell(measurements, BUSY_COLUMN, "{:.2f}"))
                cells.append(report_latency.limit_cell(measurements))
                lines.append(f"| {server} | {rate} | " + " | ".join(cells) + " |")
    return lines


def merged_bins(measurements):
    """The first bin that holds an echo of the rounds, and the echoes of each bin from there, summed
    over the rounds: (0, []) with no echo."""
    counts = {}
    for measurement in measurements:
        bins = measurement["bins"]
        for index, count in enumerate(bins["counts"]):
            counts[bins["first"] + index] = counts.get(bins["first"] + index, 0) + count
    held = [bin_ for bin_, count in counts.items() if count]
    if not held:
        return 0, []
    return min(held), [counts.get(bin_, 0) for bin_ in range(min(held), max(held) + 1)]


def distributions(runs, inputs, servers):
    """The section of each rate's latency distribution, which bench/chart.py draws."""
    widths = {measurement["bins"]["per_decade"] for measurements in runs.values() for measurement in measurements}
    if len(widths) != 1:
        sys.exit(f"report_websocket_latency.py: the ladders count in bins of different widths: {sorted(widths)}")
    width = widths.pop()
    lines = ["", f"## {DISTRIBUTIONS}", "",
             "The echoes of the counted rounds by their time, from each message's planned instant to the end of "
             f"its echo. {BIN_WIDTH.format(width)}: bin b holds the times from 10^(b/{width}) µs up to "
             f"10^((b+1)/{width}) µs. The first bin holds each shorter time too. websocket-load counts a time as the "
             "longest of its bucket, 1/32 of the time past it at most. Each row gives the median p50 and p99 of "
             "the rounds in milliseconds, names the first bin that holds an echo, and gives the echoes of each bin "
             "from there.", ""]
    for input_name in inputs:
        lines += [f"### {input_name} by time", "", "| Server | Rate | p50 | p99 | First bin | Echoes in each bin |", "|---|---|---|---|---|---|"]
        for server in servers:
            for rate in rates_of(runs, input_name, server):
                measurements = runs[(input_name, server, rate)]
                first, counts = merged_bins(measurements)
                medians = " | ".join(f"{statistics.median(m[name] for m in measurements):.{LATENCY_DIGITS}f}" for name in ("p50", "p99"))
                lines.append(f"| {server} | {rate} | {medians} | {first} | {' '.join(map(str, counts)) or '—'} |")
        lines.append("")
    return lines[:-1]


def limits(measurements):
    """Each verdict of the rounds, with its count: `none 2, tool 1`."""
    named = [m["limit"] for m in measurements]
    return ", ".join(f"{name} {named.count(name)}" for name in sorted(set(named)))


def own_section(runs, inputs, servers):
    """The load's own figures for every rate, so that a reader sees why it named a side the limit."""
    lines = ["", "## websocket-load's own figures", "",
             "The p99.9 of each message's lateness at the turn of the load that first found it due, the share of "
             "those messages that the turn found 100 µs late or more, the share of the planned messages that had "
             "no place then among the ones on their way, the load's verdict in each round, and the share of the "
             "planned messages that it sent. Medians, with the lowest and the highest round in parentheses.", ""]
    for input_name in inputs:
        lines += [f"### {input_name} under websocket-load", "",
                  "| Server | Rate | Own lateness p99.9 µs | Late share | Waited share | Verdict | Sent share |",
                  "|---|---|---|---|---|---|---|"]
        for server in servers:
            for rate in rates_of(runs, input_name, server):
                measurements = runs[(input_name, server, rate)]
                cells = [spread([m["own p99.9"] for m in measurements], 0)]
                cells += [spread([m[name] for m in measurements], SHARE_DIGITS) for name in ("late", "waited")]
                cells += [limits(measurements), spread([m["sent"] for m in measurements], SHARE_DIGITS)]
                lines.append(f"| {server} | {rate} | " + " | ".join(cells) + " |")
        lines.append("")
    return lines


def report(scratch, bound_ms):
    runs = read_runs(scratch)
    inputs = list(dict.fromkeys(key[0] for key in runs))
    servers = list(dict.fromkeys(key[1] for key in runs))
    lines = report_latency.header(scratch, "WebSocket latency at fixed rates (design §8 step 131)")
    lines += ["## Highest sustained rate", "",
              f"The highest rate whose median p99 stays under {bound_ms} ms, with every message echoed and "
              f"{report_latency.REACHED_SHARE:.0%} of the rate reached in every round. A rate where websocket-load "
              "named itself the limit in most rounds, since its own sends left late, measures the load; ≥ marks a "
              "highest rate whose next rate websocket-load limited.", ""]
    lines += ["| Server | " + " | ".join(inputs) + " |", "|---|" + "---|" * len(inputs)]
    for server in servers:
        cells = [highest_cell(runs, input_name, server, bound_ms) for input_name in inputs]
        lines.append(f"| {server} | " + " | ".join(cells) + " |")
    sections = details(runs, inputs, servers) + distributions(runs, inputs, servers) + own_section(runs, inputs, servers)
    return "\n".join(lines + sections).rstrip("\n") + "\n"


TEST_MACHINE = ("mode=judge\ncpu=Neoverse-N2\nkernel=Linux 7.0\nchange=0123abcd\nversion=v0.2.0\n"
                "websocket load=bench/websocket/load, go1.26.0, 8 connections, binary messages\n"
                "load=websocket-load, each input's rates as one ladder on 8 connections, 64 messages on their way on each "
                "at most, 2 threads on cores 2,3\nladder=5 seconds a rate, p99_bound_ms=10\n")
TEST_SETTINGS = "websocket-load: ws://127.0.0.1:18480/echo, 8 connections, 64 in flight on each, 64-byte messages, permessage-deflate off"


# The bins of a decade in the test's ladders, and the shares of a test step's echoes in five bins
# in a row, the second of which holds its p50.
TEST_BINS_PER_DECADE = 20
TEST_SHAPE = (0.1, 0.5, 0.25, 0.1)


def test_bins(p50_us, echoed):
    """The bins of a test step: TEST_SHAPE of its echoes from the bin under its p50's, and the rest
    in the bin after them."""
    counts = [int(echoed * share) for share in TEST_SHAPE]
    counts.append(echoed - sum(counts))
    return {"per_decade": TEST_BINS_PER_DECADE, "first": math.floor(TEST_BINS_PER_DECADE * math.log10(p50_us)) - 1,
            "counts": counts if echoed else []}


def test_step(rate, p99_us, reached=None, limit="none", busy=0.5, sent=None, echoed=None, late=0.01):
    """One line of the load for a rate of 5 seconds."""
    planned = rate * 5
    sent = planned if sent is None else sent
    echoed = sent if echoed is None else echoed
    step = {"rate": rate, "seconds": 5.0, "planned": planned, "sent": sent, "echoed": echoed,
            "reached": float(rate if reached is None else reached),
            "latency_us": {"p50": p99_us / 2, "p99": p99_us, "p99.9": p99_us * 2, "max": p99_us * 4},
            "latency_bins": test_bins(p99_us / 2, echoed),
            "own_lateness_p99.9_us": 40.0, "late_share": late, "waited_share": 0.0, "limit": limit}
    if busy is not None:
        step["server_busy"] = busy
    return json.dumps(step)


def write_test_run(directory, ladders):
    """Writes the files that a --websocket --latency run leaves: `ladders` is
    {(server, input, round): [line of each rate]}."""
    pathlib.Path(directory, "machine.txt").write_text(TEST_MACHINE)
    records = []
    for (server, input_name, round_), steps in ladders.items():
        path = pathlib.Path(directory, f"{server}-{input_name}-{round_}.ladder")
        path.write_text("\n".join([TEST_SETTINGS] + steps) + "\n")
        records.append(f"{server},{input_name},{round_},{path}\n")
    pathlib.Path(directory, "ladders.csv").write_text("".join(records))


def run_test(ladders, bound_ms=10):
    with tempfile.TemporaryDirectory() as directory:
        write_test_run(directory, ladders)
        try:
            return report(directory, bound_ms)
        except SystemExit as exit_:
            return f"exit: {exit_}"


def test_ladders():
    """Three rounds of colibri and of ws over the small messages, and of colibri over the large
    ones. Round 0, the warm-up, is wrong on purpose."""
    small, large = "websocket-small-many", "websocket-large-many"
    ladders = {}
    for round_ in (0, 1, 2):
        warm = round_ == 0
        slow = 9000 if warm else 300 + 100 * round_
        ladders[("change", small, round_)] = [
            test_step(1000, slow, busy=0.9 if warm else 0.1 * round_),
            test_step(2000, 600, reached=1999 - round_),
            # The load named itself the limit in rounds 0 and 2: one counted round of two is no majority.
            test_step(4000, 30000, reached=3000, limit="none" if round_ == 1 else "tool", late=0.2 * round_)]
        ladders[("ws", small, round_)] = [
            test_step(1000, 900),
            # ws reached under 95% of 2,000 in round 2.
            test_step(2000, 5000, reached=2000 if round_ < 2 else 1899, limit="server")]
        ladders[("change", large, round_)] = [test_step(1000, 12000, busy=None), test_step(2000, 14000, busy=None)]
    return ladders


def test():
    small = "websocket-small-many"
    ladders = test_ladders()
    text = run_test(ladders)
    assert text.startswith("# WebSocket latency at fixed rates (design §8 step 131)\n\n```text\nmode=judge\n"), text
    assert "| Server | websocket-small-many | websocket-large-many |" in text, text
    # colibri holds 2,000: 4,000 reached 3,000 and passed the bound. ws holds 1,000: a round of its
    # 2,000 reached 1,899. Over the large messages colibri's p99 is past the bound at each rate.
    assert "| change | 2000 messages/s | none |" in text and "| ws | 1000 messages/s | — |" in text, text
    # The medians of rounds 1 and 2, in milliseconds, and round 0 left out.
    assert ("| change | 1000 | 1000.00 (1000.00–1000.00) | 0.225 (0.200–0.250) | 0.450 (0.400–0.500) "
            "| 0.900 (0.800–1.000) | yes | 0.15 | no |") in text, text
    assert "| change | 2000 | 1997.50 (1997.00–1998.00) | 0.300 (0.300–0.300) | 0.600 (0.600–0.600) |" in text, text
    assert "| change | 4000 | 3000.00 (3000.00–3000.00) | 15.000 (15.000–15.000) | 30.000 (30.000–30.000) | 60.000 (60.000–60.000) | yes | 0.50 | no |" in text, text
    # A ladder with no busy share gives a dash.
    assert "| change | 1000 | 1000.00 (1000.00–1000.00) | 6.000 (6.000–6.000) | 12.000 (12.000–12.000) | 24.000 (24.000–24.000) | yes | — | no |" in text, text
    assert "| change | 4000 | 40 (40–40) | 0.300 (0.200–0.400) | 0.000 (0.000–0.000) | none 1, tool 1 | 1.000 (1.000–1.000) |" in text, text
    assert "| ws | 2000 | 40 (40–40) | 0.010 (0.010–0.010) | 0.000 (0.000–0.000) | server 2 | 1.000 (1.000–1.000) |" in text, text
    order = ("## websocket-small-many", "## websocket-large-many", "## Latency distributions", "### websocket-small-many by time",
             "### websocket-large-many by time", "## websocket-load's own")
    assert [text.index(title) for title in order] == sorted(text.index(title) for title in order), text
    test_distributions(ladders, small, text)
    test_limits(ladders, small)
    print("report_websocket_latency.py: ok")


def test_distributions(ladders, small, text):
    assert "A bin is 1/20 of a decade wide: bin b holds the times from 10^(b/20) µs up to 10^((b+1)/20) µs." in text, text
    # colibri's 1,000 a second: a p50 of 200 µs in round 1, in bin 46, and of 250 µs in round 2, in
    # bin 47, with 5,000 echoes each. So round 1 counts from bin 45 and round 2 from bin 46, and the
    # warm-up's 4,500 µs, in bin 73, is left out.
    assert "| change | 1000 | 0.225 | 0.450 | 45 | 500 3000 3750 1750 750 250 |" in text, text
    # Both counted rounds of ws's 1,000 a second have a p50 of 450 µs, in bin 53.
    assert "| ws | 1000 | 0.450 | 0.900 | 52 | 1000 5000 2500 1000 500 |" in text, text
    # A round whose first bins hold no echo: the row starts at the first bin that holds one.
    sparse = dict(ladders)
    for round_ in (1, 2):
        step = json.loads(test_step(1000, 900))
        step["latency_bins"] = {"per_decade": 20, "first": 10, "counts": [0, 0, 7, 0, 3, 0]}
        sparse[("ws", small, round_)] = [json.dumps(step), ladders[("ws", small, round_)][1]]
    assert "| ws | 1000 | 0.450 | 0.900 | 12 | 14 0 6 |" in run_test(sparse), run_test(sparse)
    # A rate with no echo gives a dash.
    silent = dict(ladders)
    for round_ in (1, 2):
        silent[("ws", small, round_)] = [test_step(1000, 900, sent=0), ladders[("ws", small, round_)][1]]
    assert "| ws | 1000 | 0.450 | 0.900 | 0 | — |" in run_test(silent), run_test(silent)
    # Two ladders that count in bins of different widths stop the report.
    other = dict(ladders)
    step = json.loads(test_step(1000, 900))
    step["latency_bins"]["per_decade"] = 10
    other[("ws", small, 1)] = [json.dumps(step)]
    assert "bins of different widths: [10, 20]" in run_test(other), run_test(other)


def test_limits(ladders, small):
    # The load named itself the limit of colibri's 4,000 in both counted rounds: 2,000 is a floor.
    limited = dict(ladders)
    for round_ in (1, 2):
        limited[("change", small, round_)] = ladders[("change", small, round_)][:2] + [test_step(4000, 30000, reached=3000, limit="tool")]
    text = run_test(limited)
    assert "| change | ≥ 2000 messages/s | none |" in text, text
    assert "| change | 4000 | 3000.00 (3000.00–3000.00) | 15.000 (15.000–15.000) | 30.000 (30.000–30.000) | 60.000 (60.000–60.000) | yes | 0.50 | yes |" in text, text
    # A message that the load sent with no echo: the rate is not sustained, and its row says so.
    lost = dict(ladders)
    lost[("change", small, 2)] = [test_step(1000, 500), test_step(2000, 600, sent=10000, echoed=9999), test_step(4000, 30000, reached=3000)]
    text = run_test(lost)
    assert "| change | 1000 messages/s | none |" in text and "| 0.600 (0.600–0.600) | 1.200 (1.200–1.200) | no |" in text, text
    # A p99 at the bound holds, and one past it does not.
    assert "| change | 2000 messages/s | none |" in run_test(ladders, bound_ms=0.6)
    assert "| change | 1000 messages/s | none |" in run_test(ladders, bound_ms=0.599)
    # The load sent part of a rate's plan: the own figures give the share.
    part = dict(ladders)
    part[("ws", small, 1)] = [test_step(1000, 900), test_step(2000, 5000, sent=7500, limit="server")]
    assert "| server 2 | 0.875 (0.750–1.000) |" in run_test(part), run_test(part)
    # A ladder with no rate stops the report.
    empty = dict(ladders)
    empty[("ws", small, 1)] = []
    assert "exit" in run_test(empty) and "holds no rate" in run_test(empty), run_test(empty)


def main(argv):
    if argv[1:] == ["--test"]:
        test()
        return
    if len(argv) != 5 or argv[3] != "--p99-bound-ms":
        sys.exit(__doc__)
    bound = float(argv[4])
    pathlib.Path(argv[2]).write_text(report(argv[1], int(bound) if bound.is_integer() else bound))


if __name__ == "__main__":
    main(sys.argv)
