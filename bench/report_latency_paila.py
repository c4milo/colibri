"""The section of bench/report_latency.py on paila's own loads (paila's design §13 step 10, and
its §14 checks 4 and 5, github.com/c4milo/paila). bench/run_latency_paila.sh writes them:

- `<server>@paila/<rate>.json`: paila's load of the server at that rate.
- `<server>@paila-progress/<rate>.json`: the same load with `--progress lines`, against the servers
  of BENCH_PAILA_PROGRESS_SERVERS.

paila's JSON holds what oha's does not: its own send lateness, the two shares of its verdict, the
verdict, and each worker's CPU time. Check 4 is paila's ceiling: the highest rate at which the
median p99.9 of its own send lateness stays under `LATENESS_BOUND_US`, while it reaches the rate
and names itself no limit. Check 5 holds the loads with `--progress` to those without it: each
median must fall within the rounds of the other.
"""

import json
import pathlib
import statistics

# Check 4: the p99.9 of paila's own send lateness, in microseconds, under which a rate counts as
# held by paila (paila's design §14).
LATENESS_BOUND_US = 100.0
# The suffixes of a row of paila, and of a row of paila with --progress.
PAILA = "@paila"
PROGRESS = "@paila-progress"
US = 1_000_000.0


def read(scratch):
    """{(protocol, row, rate): [the figures of each counted round]} for each load of paila."""
    loads = {}
    for path in sorted(pathlib.Path(scratch, "runs").glob("*/*/*@paila*/*.json")):
        round_, protocol, row = path.parts[-4], path.parts[-3], path.parts[-2]
        if round_ == "0":
            continue
        data = json.loads(path.read_text())
        own = data["paila"]
        answered = own["requests"]["answered"]
        cpu = sum(worker["seconds"] for worker in own["workerCpu"])
        figures = {
            "rps": data["summary"]["requestsPerSec"],
            "own p99.9": own["sendLatenessNotQueuedPercentiles"]["p99.9"] * US,
            "late": own["limitSignals"]["lateShare"],
            "waited": own["limitSignals"]["waitedShare"],
            "limit": own["limit"],
            "cpu": cpu / answered * US if answered else float("inf"),
        }
        loads.setdefault((protocol, row, int(path.stem)), []).append(figures)
    return loads


def spread(values, form):
    return f"{form.format(statistics.median(values))} ({form.format(min(values))}–{form.format(max(values))})"


def limits(rounds):
    """Each verdict of the rounds, with its count: `none 2, tool 1`."""
    named = [figures["limit"] for figures in rounds]
    return ", ".join(f"{name} {named.count(name)}" for name in sorted(set(named)))


def held(rounds, rate, reached_share):
    """Check 4: paila reached the rate in each round, its own p99.9 lateness stayed under the
    bound at the median, and it named itself the limit in no more than half the rounds."""
    if any(figures["rps"] < reached_share * rate for figures in rounds):
        return False
    if statistics.median(figures["own p99.9"] for figures in rounds) >= LATENESS_BOUND_US:
        return False
    return 2 * sum(figures["limit"] == "tool" for figures in rounds) <= len(rounds)


def ceiling(loads, protocol, row, reached_share):
    rates = sorted(rate for (p, r, rate) in loads if p == protocol and r == row)
    kept = [rate for rate in rates if held(loads[(protocol, row, rate)], rate, reached_share)]
    return f"{max(kept)} req/s" if kept else "none"


def within(values, others):
    """Whether the median of `values` falls within the lowest and the highest of `others`."""
    return min(others) <= statistics.median(values) <= max(others)


def section(scratch, reached_share):
    """The lines of the section, or none when no load of paila ran."""
    loads = read(scratch)
    if not loads:
        return []
    protocols = sorted({key[0] for key in loads})
    rows = sorted({key[1] for key in loads})
    lines = ["", "## paila's own figures", "",
             "From paila's JSON: its own send lateness, the requests that found a free stream and "
             "left 100 µs late or more, the requests that waited for a stream or a connection, its "
             "verdict, and its workers' CPU time a request, over the plan and the drain. Medians, "
             "with the lowest and the highest round in parentheses.", ""]
    for protocol in protocols:
        lines += [f"### {protocol} under paila", "",
                  "| Row | Rate | Reached req/s | Own lateness p99.9 µs | Late share | Waited share | Verdict | CPU µs a request |",
                  "|---|---|---|---|---|---|---|---|"]
        for row in rows:
            for rate in sorted(rate for (p, r, rate) in loads if p == protocol and r == row):
                rounds = loads[(protocol, row, rate)]
                cells = [spread([f["rps"] for f in rounds], "{:.0f}"), spread([f["own p99.9"] for f in rounds], "{:.0f}"),
                         spread([f["late"] for f in rounds], "{:.3f}"), spread([f["waited"] for f in rounds], "{:.3f}"),
                         limits(rounds), spread([f["cpu"] for f in rounds], "{:.1f}")]
                lines.append(f"| {row} | {rate} | " + " | ".join(cells) + " |")
        lines.append("")
    lines += check_four(loads, protocols, rows, reached_share) + check_five(loads, protocols)
    return lines


def check_four(loads, protocols, rows, reached_share):
    lines = ["### Check 4: paila's ceiling", "",
             f"The highest rate at which paila reached {reached_share:.0%} of the rate in each round, the median "
             f"p99.9 of its own send lateness stayed under {LATENESS_BOUND_US:.0f} µs, and paila named itself "
             "the limit in no more than half the rounds.", "",
             "| Row | " + " | ".join(protocols) + " |", "|---|" + "---|" * len(protocols)]
    for row in rows:
        lines.append(f"| {row} | " + " | ".join(ceiling(loads, protocol, row, reached_share) for protocol in protocols) + " |")
    return lines + [""]


def check_five(loads, protocols):
    pairs = sorted(key for key in loads if key[1].endswith(PROGRESS))
    if not pairs:
        return []
    lines = ["### Check 5: `--progress`", "",
             "Each rate ran paila with `--progress lines` beside the same load without it. `Within` "
             "says whether each median falls within the rounds of the other load.", "",
             "| Server | Protocol | Rate | Own lateness p99.9 µs | With --progress | CPU µs a request | With --progress | Within |",
             "|---|---|---|---|---|---|---|---|"]
    for protocol, row, rate in pairs:
        plain = loads.get((protocol, row[: -len(PROGRESS)] + PAILA, rate))
        if plain is None:
            continue
        shown = loads[(protocol, row, rate)]
        lateness = [f["own p99.9"] for f in plain], [f["own p99.9"] for f in shown]
        cpu = [f["cpu"] for f in plain], [f["cpu"] for f in shown]
        same = all(within(a, b) or within(b, a) for a, b in (lateness, cpu))
        lines.append(f"| {row[: -len(PROGRESS)]} | {protocol} | {rate} | {spread(lateness[0], '{:.0f}')} | "
                     f"{spread(lateness[1], '{:.0f}')} | {spread(cpu[0], '{:.1f}')} | {spread(cpu[1], '{:.1f}')} | "
                     f"{'yes' if same else 'no'} |")
    return lines + [""]


def write(scratch, round_, protocol, row, rate, rps, own_us, limit="none", cpu_s=0.5, answered=1000):
    """paila's JSON of one load, with the figures this section reads."""
    path = pathlib.Path(scratch, "runs", str(round_), protocol, row, f"{rate}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"summary": {"requestsPerSec": rps, "successRate": 1.0}, "statusCodeDistribution": {"200": answered},
            "errorDistribution": {}, "latencyPercentiles": {"p50": 0.0001, "p99": 0.001, "p99.9": 0.002},
            "paila": {"requests": {"answered": answered},
                      "sendLatenessNotQueuedPercentiles": {"p99.9": own_us / US},
                      "limitSignals": {"lateShare": 0.01, "waitedShare": 0.02}, "limit": limit,
                      "workerCpu": [{"seconds": cpu_s / 2, "share": 0.5}, {"seconds": cpu_s / 2, "share": 0.5}]}}
    path.write_text(json.dumps(data))


def test(scratch):
    """The section of a run of three rounds, the first a warm-up that it discards."""
    for round_ in (0, 1, 2):
        # a@paila holds 1000 and 2000; at 4000 its lateness passes the bound, and it names no
        # limit. b@paila reached too little at 2000. c@paila names itself the limit at 2000, where
        # its lateness stays under the bound. a@paila-progress costs what a@paila costs at 1000,
        # and more at 2000.
        write(scratch, round_, "h2", "a@paila", 1000, 1000, 40 + round_)
        write(scratch, round_, "h2", "a@paila", 2000, 2000, 90, cpu_s=0.4 + 0.1 * round_)
        write(scratch, round_, "h2", "a@paila", 4000, 4000, 300 if round_ else 10)
        write(scratch, round_, "h2", "b@paila", 1000, 1000, 20)
        write(scratch, round_, "h2", "b@paila", 2000, 1800, 20)
        write(scratch, round_, "h2", "c@paila", 1000, 1000, 20)
        write(scratch, round_, "h2", "c@paila", 2000, 2000, 20, limit="tool")
        write(scratch, round_, "h2", "a@paila-progress", 1000, 1000, 41)
        write(scratch, round_, "h2", "a@paila-progress", 2000, 2000, 90, cpu_s=2.0)
    text = "\n".join(section(scratch, 0.95))
    assert "| a@paila | 2000 req/s |" in text and "| b@paila | 1000 req/s |" in text, text
    assert "| c@paila | 1000 req/s |" in text, text
    # 0.5 s of CPU over 1,000 answers is 500 µs a request; the warm-up's 0.4 s is not counted.
    assert "| a@paila | 2000 | 2000 (2000–2000) | 90 (90–90) | 0.010 (0.010–0.010) | 0.020 (0.020–0.020) | none 2 | 550.0 (500.0–600.0) |" in text, text
    assert "| c@paila | 2000 |" in text and "| tool 2 |" in text, text
    assert "| a | h2 | 1000 | 42 (41–42) | 41 (41–41) | 500.0 (500.0–500.0) | 500.0 (500.0–500.0) | yes |" in text, text
    assert "| a | h2 | 2000 |" in text and "| 2000.0 (2000.0–2000.0) | no |" in text, text
    assert section(pathlib.Path(scratch, "none"), 0.95) == []
