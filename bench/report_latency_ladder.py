"""The ladders of bench/run_latency.sh (design §8 step 13f.11, paila's decision 34 as amended).

The script runs one ladder of paila for each round, protocol and server. Each rate is a step on the
connections that paila opened once, and runs/<round>/<protocol>/<server>/ladder.json holds paila's
JSON. Each step names its first measured instant on the system's clock, `started`, and the members
of a load of one rate that the report reads. ladder.samples holds what the script read each
`sample_seconds` while the ladder ran: the instant on the system's clock, each thread of the server
with the nanoseconds it had run, and the UDP datagrams of every socket.

`split` writes, beside each ladder, a <rate>.json and a <rate>.busy for each step, in the form of a
load of one rate. So the rest of the report reads a step as it reads a load. The middle of a step,
in which the server's threads are counted, runs from `busy_delay_seconds` after its start to as
many before its plan's end, as the middle of a load does (design §8 step 13s). The UDP datagrams
count from the last sample before the step starts to the first sample after its drain.
"""

import json
import pathlib

NS = 1_000_000_000
# The seconds after a step's start and before its plan's end that its middle leaves out:
# busy_delay_seconds of bench/run_latency.sh.
BUSY_DELAY_SECONDS = 1
# A load of one rate is a file named for its rate: the files `split` writes, and the files of --waits.
LADDER_NAME = "ladder"


def rate_files(scratch, suffix):
    """Each file of a load of one rate under runs/, whose name is its rate."""
    return [path for path in sorted(pathlib.Path(scratch, "runs").glob(f"*/*/*/*{suffix}")) if path.stem.isdigit()]


def read_samples(text):
    """[(instant ns, {thread: ns}, (in, out, drops))] of a ladder.samples, in order. A sample cut
    by the end of the ladder holds no `udp` line, and is left out."""
    samples, current = [], None
    for line in text.splitlines():
        words = line.split()
        if words[0] == "at":
            current = [int(words[1]), {}, None]
        elif words[0] == "server" and current is not None:
            current[1][words[1]] = int(words[2])
        elif words[0] == "udp" and current is not None:
            current[2] = tuple(int(word) for word in words[1:4])
            samples.append(tuple(current))
            current = None
    return samples


def busy_lines(samples, started_ns, seconds):
    """The lines of a <rate>.busy for a step: the server's threads at the first sample of its
    middle and at the last, and the length between them. None when no two samples fall inside."""
    start_ns, end_ns = started_ns + BUSY_DELAY_SECONDS * NS, started_ns + (seconds - BUSY_DELAY_SECONDS) * NS
    inside = [sample for sample in samples if start_ns <= sample[0] <= end_ns]
    if len(inside) < 2:
        return None
    first, last = inside[0], inside[-1]
    lines = [f"server_before {thread} {ns}" for thread, ns in first[1].items()]
    lines += [f"server_after {thread} {ns}" for thread, ns in last[1].items()]
    return lines + [f"window {last[0] - first[0]}"]


def udp_lines(samples, started_ns, ended_ns):
    """The UDP datagrams of a step: from the last sample at or before its start to the first at or
    after its end, or the samples nearest them."""
    before = [sample for sample in samples if sample[0] <= started_ns]
    after = [sample for sample in samples if sample[0] >= ended_ns]
    first = before[-1] if before else samples[0]
    last = after[0] if after else samples[-1]
    names = ("udp_in", "udp_out", "udp_drops")
    return [f"{name} {last[2][index] - first[2][index]}" for index, name in enumerate(names)]


def load_of(step):
    """A step as a load of one rate: the members that bench/report_latency.py and
    bench/report_latency_paila.py read."""
    requests = step["requests"]
    success = 1.0 if requests["answered"] == requests["planned"] else requests["answered"] / max(requests["planned"], 1)
    own = {name: step[name] for name in ("limit", "requests", "sendLatenessNotQueuedPercentiles", "limitSignals",
                                         "workerCpu", "started")}
    # The step's latency histogram, under the name of a run's (paila's decision 34 as amended on
    # 2026-12-20). A paila before v0.4.0 writes none, and the report then gives no distribution.
    if "histograms" in step:
        own["histograms"] = {"latency": step["histograms"]["latency"]}
    return {"summary": {"requestsPerSec": step["requestsPerSec"], "successRate": success},
            "statusCodeDistribution": step["statusCodeDistribution"], "errorDistribution": step["errorDistribution"],
            "latencyPercentiles": step["latencyPercentiles"], "paila": own}


def split_one(ladder_path):
    """Writes a <rate>.json for each step of one ladder, and a <rate>.busy when samples hold it."""
    steps = json.loads(ladder_path.read_text())["paila"]["ladder"]["steps"]
    samples_path = ladder_path.with_suffix(".samples")
    samples = read_samples(samples_path.read_text()) if samples_path.exists() else []
    for step in steps:
        out = ladder_path.with_name(str(step["rate"]))
        out.with_suffix(".json").write_text(json.dumps(load_of(step)))
        if not samples:
            continue
        started_ns = round(step["started"] * NS)
        ended_ns = started_ns + round((step["seconds"] + step["drainSeconds"]) * NS)
        busy = busy_lines(samples, started_ns, step["seconds"])
        if busy is not None:
            out.with_suffix(".busy").write_text("\n".join(busy + udp_lines(samples, started_ns, ended_ns)) + "\n")


def split(scratch):
    """Splits each ladder under runs/ into the loads of its rates."""
    for path in sorted(pathlib.Path(scratch, "runs").glob(f"*/*/*/{LADDER_NAME}.json")):
        split_one(path)


def step(rate, started, p99, codes, limit="none", cpu=(0.2, 0.3), errors=None, counters=None):
    """A step of paila's ladder with the members that `load_of` reads: 5 s, each request that no
    cause ended answered. `counters` is its latency histogram, or None for a paila that writes
    none."""
    answered, failed = sum(codes.values()), sum((errors or {}).values())
    histograms = {} if counters is None else {"histograms": {"latency": counters, "fromSend": []}}
    return histograms | {"rate": rate, "seconds": 5, "started": started, "requestsPerSec": float(rate), "drainSeconds": 0.002,
            "requests": {"planned": answered + failed, "answered": answered, "failed": failed, "refused": 0,
                         "unanswered": 0, "queued": 0},
            "latencyPercentiles": {"p50": p99 / 4, "p99": p99, "p99.9": p99 * 2}, "limit": limit,
            "statusCodeDistribution": codes, "errorDistribution": errors or {},
            "sendLatenessNotQueuedPercentiles": {"p50": 0.00001, "p99": 0.00003, "p99.9": 0.00005, "max": 0.0001},
            "limitSignals": {"lateShare": 0.0, "waitedShare": 0.0},
            "workerCpu": [{"seconds": cpu[0], "share": cpu[0] / 5}, {"seconds": cpu[1], "share": cpu[1] / 5}]}


def write_ladder(scratch, round_, protocol, server, steps, samples=None):
    """runs/<round>/<protocol>/<server>/ladder.json of `steps`, and its samples: (instant s,
    server's thread ns, (in, out, drops)) each."""
    folder = pathlib.Path(scratch, "runs", str(round_), protocol, server)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ladder.json").write_text(json.dumps({"paila": {"ladder": {"steps": steps}}}))
    if samples is None:
        return
    lines = []
    for at, ran, udp in samples:
        lines += [f"at {round(at * NS)}", f"server 7 {ran}", f"udp {udp[0]} {udp[1]} {udp[2]}"]
    # A sample that the ladder's end cut, with no `udp` line.
    lines += [f"at {round((samples[-1][0] + 0.1) * NS)}", "server 7 1"]
    (folder / "ladder.samples").write_text("\n".join(lines) + "\n")


def test(scratch):
    """Two steps of 5 s, at 1000 s and 1005 s, with a sample each second."""
    samples = [(1000 + second, 100_000_000 * second, (10 * second, 20 * second, second // 6))
               for second in range(0, 12)]
    counters = [[0.000101999, 4990], [0.002105999, 10]]
    write_ladder(scratch, 1, "h3", "a", [step(1000, 1000.0, 0.001, {"200": 5000}, counters=counters),
                                         step(2000, 1005.0, 0.002, {"200": 9998, "503": 1}, limit="tool",
                                              errors={"closed": 1})], samples)
    # A ladder with no samples, and one whose samples hold one second inside a step's middle.
    write_ladder(scratch, 1, "h2", "b", [step(1000, 1000.0, 0.001, {"200": 5000})])
    write_ladder(scratch, 1, "h2", "c", [step(1000, 1000.0, 0.001, {"200": 5000})],
                 [(990, 0, (0, 0, 0)), (1002, 0, (0, 0, 0))])
    split(scratch)
    folder = pathlib.Path(scratch, "runs", "1", "h3", "a")
    # The sample that the ladder's end cut is left out.
    assert [sample[2] for sample in read_samples((folder / "ladder.samples").read_text())] == [
        sample[2] for sample in samples]
    first = json.loads((folder / "1000.json").read_text())
    assert first["summary"] == {"requestsPerSec": 1000.0, "successRate": 1.0}, first
    assert first["latencyPercentiles"]["p99"] == 0.001 and first["paila"]["limit"] == "none", first
    # A step's latency histogram goes on alone, and a step with none writes none.
    assert first["paila"]["histograms"] == {"latency": counters}, first["paila"]
    second = json.loads((folder / "2000.json").read_text())
    assert second["statusCodeDistribution"] == {"200": 9998, "503": 1} and second["paila"]["limit"] == "tool", second
    assert second["errorDistribution"] == {"closed": 1} and second["summary"]["successRate"] == 0.9999, second
    assert second["paila"]["workerCpu"][1]["seconds"] == 0.3 and second["paila"]["started"] == 1005.0, second
    assert "histograms" not in second["paila"], second["paila"]
    # The middle of the first step runs from 1001 s to 1004 s, and the server's thread ran 0.1 s
    # a second. Its datagrams count from 1000 s to the first sample after 1005.002 s, 1006 s.
    assert (folder / "1000.busy").read_text().splitlines() == [
        "server_before 7 100000000", "server_after 7 400000000", "window 3000000000",
        "udp_in 60", "udp_out 120", "udp_drops 1"], (folder / "1000.busy").read_text()
    # The second step's datagrams count from 1005 s to the first sample after 1010.002 s, 1011 s.
    assert (folder / "2000.busy").read_text().splitlines() == [
        "server_before 7 600000000", "server_after 7 900000000", "window 3000000000",
        "udp_in 60", "udp_out 120", "udp_drops 1"], (folder / "2000.busy").read_text()
    assert sorted(path.name for path in rate_files(scratch, ".json")) == ["1000.json", "1000.json", "1000.json",
                                                                         "2000.json"]
    assert not pathlib.Path(scratch, "runs", "1", "h2", "b", "1000.busy").exists()
    assert not pathlib.Path(scratch, "runs", "1", "h2", "c", "1000.busy").exists()
