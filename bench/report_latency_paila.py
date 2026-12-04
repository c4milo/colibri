"""The section of bench/report_latency.py on paila's own figures (design §8 step 13f.10,
github.com/c4milo/paila).

paila's JSON holds what the tables of the report do not read: the p99.9 of its own send lateness,
the two shares its verdict reads, the verdict, and each worker's CPU time (paila's design §9 and
§11.1). The section gives each for every load, so that a reader sees why paila named a side the
limit. `late` is the share of the requests that found a free stream and left 100 µs late or more,
and `waited` the share that waited for a stream or a connection.
"""

import json
import pathlib
import statistics

import report_latency_ladder

US = 1_000_000.0


def read(scratch):
    """{(protocol, server, rate): [the figures of each counted round]}."""
    loads = {}
    for path in report_latency_ladder.rate_files(scratch, ".json"):
        round_, protocol, server = path.parts[-4], path.parts[-3], path.parts[-2]
        if round_ == "0":
            continue
        own = json.loads(path.read_text())["paila"]
        answered = own["requests"]["answered"]
        cpu = sum(worker["seconds"] for worker in own["workerCpu"])
        figures = {
            "own p99.9": own["sendLatenessNotQueuedPercentiles"]["p99.9"] * US,
            "late": own["limitSignals"]["lateShare"],
            "waited": own["limitSignals"]["waitedShare"],
            "limit": own["limit"],
            "cpu": cpu / answered * US if answered else float("inf"),
        }
        loads.setdefault((protocol, server, int(path.stem)), []).append(figures)
    return loads


def spread(values, form):
    return f"{form.format(statistics.median(values))} ({form.format(min(values))}–{form.format(max(values))})"


def limits(rounds):
    """Each verdict of the rounds, with its count: `none 2, tool 1`."""
    named = [figures["limit"] for figures in rounds]
    return ", ".join(f"{name} {named.count(name)}" for name in sorted(set(named)))


def section(scratch):
    """The lines of the section, or none when no load ran."""
    loads = read(scratch)
    if not loads:
        return []
    lines = ["", "## paila's own figures", "",
             "From paila's JSON: the p99.9 of its own send lateness, the share of the requests that "
             "found a free stream and left 100 µs late or more, the share that waited for a stream "
             "or a connection, its verdict in each round, and its workers' CPU time a request, over "
             "the plan and the drain. Medians, with the lowest and the highest round in parentheses.", ""]
    for protocol in sorted({key[0] for key in loads}):
        lines += [f"### {protocol} under paila", "",
                  "| Server | Rate | Own lateness p99.9 µs | Late share | Waited share | Verdict | CPU µs a request |",
                  "|---|---|---|---|---|---|---|"]
        for (each, server, rate), rounds in sorted(loads.items()):
            if each != protocol:
                continue
            cells = [spread([f["own p99.9"] for f in rounds], "{:.0f}"), spread([f["late"] for f in rounds], "{:.3f}"),
                     spread([f["waited"] for f in rounds], "{:.3f}"), limits(rounds),
                     spread([f["cpu"] for f in rounds], "{:.1f}")]
            lines.append(f"| {server} | {rate} | " + " | ".join(cells) + " |")
        lines.append("")
    return lines


def write(scratch, round_, protocol, server, rate, own_us, limit="none", cpu_s=0.5, answered=1000):
    """paila's JSON of one load, with the figures this section reads."""
    path = pathlib.Path(scratch, "runs", str(round_), protocol, server, f"{rate}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"paila": {"requests": {"answered": answered},
                      "sendLatenessNotQueuedPercentiles": {"p99.9": own_us / US},
                      "limitSignals": {"lateShare": 0.01 * round_, "waitedShare": 0.02}, "limit": limit,
                      "workerCpu": [{"seconds": cpu_s / 2, "share": 0.5}, {"seconds": cpu_s / 2, "share": 0.5}]}}
    path.write_text(json.dumps(data))


def test(scratch):
    """The section of a run of three rounds, the first a warm-up that it discards."""
    for round_ in (0, 1, 2):
        # The warm-up's lateness, verdict and CPU time are wrong on purpose.
        warm = round_ == 0
        write(scratch, round_, "h2", "a", 1000, 900 if warm else 40 + round_, cpu_s=9.0 if warm else 0.4 + 0.1 * round_)
        write(scratch, round_, "h2", "a", 2000, 300, limit="none" if warm or round_ == 1 else "tool")
        write(scratch, round_, "h3", "b", 1000, 20, limit="server", answered=0)
    text = "\n".join(section(scratch))
    # 0.5 s and 0.6 s of CPU over 1,000 answers are 500 and 600 µs a request.
    assert ("| a | 1000 | 42 (41–42) | 0.015 (0.010–0.020) | 0.020 (0.020–0.020) | none 2 | 550.0 (500.0–600.0) |"
            in text), text
    assert "| a | 2000 | 300 (300–300) |" in text and "| none 1, tool 1 |" in text, text
    # A load with no answer has no CPU time a request.
    assert "### h3 under paila" in text and "| b | 1000 | 20 (20–20) |" in text and "| server 2 | inf (inf–inf) |" in text, text
    # Each protocol's table holds the loads of that protocol alone.
    h2 = text[text.index("### h2 under paila"):text.index("### h3 under paila")]
    assert "| a | 1000 |" in h2 and "| b |" not in h2 and "| a |" not in text[text.index("### h3 under paila"):], text
    assert section(pathlib.Path(scratch, "none")) == []
