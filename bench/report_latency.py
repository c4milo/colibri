"""The report of bench/run_latency.sh (design §8 steps 13f and 13i).

It reads paila's JSON for each round, protocol, server and rate, discards round 0, the warm-up,
and writes for each protocol, server and rate the median and the spread of the counted rounds: the
requests per second paila reached, and the p50, p99 and p99.9 latency, each request timed from its
planned instant. A rate is sustained when the median p99 stays under the bound, every request was
answered 200, and paila reached 95% of the rate in every round. The summary gives each server's
highest sustained rate.

The script runs each server's rates of a protocol as one ladder of paila on the same connections
(design §8 step 13f.11). bench/report_latency_ladder.py first writes a <rate>.json and a
<rate>.busy beside each ladder, one for each step, and the report reads each as a load of its rate.
A run of --waits writes the loads of its rates itself.

Each step of a ladder also holds its latency histogram (paila's decision 34 as amended on
2026-12-20). The section `Latency distributions` gives, for each protocol, server and rate, the
answered requests of the counted rounds by their time, in bins of 1/20 of a decade
(bench/report_latency_bins.py, design §8 step 134). bench/chart.py draws them.

paila names the side that was the limit of its load itself (paila's design §9): itself when its
own sends left late, and the server when requests waited for a stream or a connection. A rate
where paila named itself in most counted rounds measures paila and not the server (design §8 step
13f.10). The table of each protocol says so in its column `paila the limit`. paila's limit adds
latency and takes rate away, so a rate the server held all the same still counts as held. A
highest rate whose next rate paila limited is a floor, which the summary marks with ≥.

Each run may have a <rate>.busy beside its JSON (design §8 step 13s): the threads of the server,
each with the nanoseconds it had run at the start and at the end of the middle of the load, the
length of that middle, and the UDP datagrams of every socket that the kernel took in, sent and
dropped during the load. The report then gives the median share of the middle that the server's
threads ran, the datagrams taken in and sent for each answered request, both sides together, and
the drops.

When a round of a load held a status other than 200, or a request paila did not count as
answered, the report ends with a table of each such status and each of paila's errors, with its
count, for each counted round (https://github.com/c4milo/colibri/issues/172). Last comes a section
of paila's own figures (bench/report_latency_paila.py).

With --network the runs are named <protocol>@<profile>, one for each network profile of step 13i.
The report then gives no sustained rate, since a round trip of 100 ms passes any bound a clean
path sets. In its place it gives, for each profile, server and rate, the median p99 over h3
divided by the median p99 over h2-tls.

With --waits each run also has a <rate>.waits beside its JSON: the lines of `perf sched timehist`
for the server's process (design §8 step 13j). The report gives, for each protocol, server and
rate, the median over the counted rounds of: the times the server ran in a second, how long a run
took at p50, p99 and its longest, how long the server waited for its core once woken, at p99 and
its longest, and how long it slept before a run, at p50 and p99. A <rate>.pcap holds the heads of
the packets of both directions for part of the load, and a <rate>.port the server's port. From
them the report gives the server's TCP segments with data for each response, at the rate paila
reached, and the bytes of data in each. It also gives the turns of each connection: the time the
server took to answer a segment of requests, and the time the client took to send the next one.
A <rate>.counts holds what `perf stat` counted of the server for a part of the load, with the
time it counted for. From it the report gives the server's instructions, cycles and system calls
for each request, at the rate paila reached, and the share of its core the server used.

    python3 bench/report_latency.py <scratch> <report.md> --p99-bound-ms <ms>
    python3 bench/report_latency.py <scratch> <report.md> --network
    python3 bench/report_latency.py <scratch> <report.md> --waits
    python3 bench/report_latency.py --test
"""

import json
import pathlib
import statistics
import struct
import sys
import tempfile

import report_latency_bins
import report_latency_ladder
import report_latency_paila

# The share of a rate that paila must reach for the rate to count as sustained.
REACHED_SHARE = 0.95
# Milliseconds in a second: paila reports seconds.
MS = 1000.0
PERCENTILES = ("p50", "p99", "p99.9")


def read_runs(scratch):
    """{(protocol, server, rate): [measurement of each counted round]}."""
    runs = {}
    for path in report_latency_ladder.rate_files(scratch, ".json"):
        round_, protocol, server = path.parts[-4], path.parts[-3], path.parts[-2]
        if round_ == "0":
            continue
        rate = int(path.stem)
        data = json.loads(path.read_text())
        # A load of another tool names no limit, and the report would read it as no limit.
        if "paila" not in data:
            raise ValueError(f"{path} holds no member paila: bench/run_latency.sh loads with paila")
        codes = data.get("statusCodeDistribution") or {}
        answered = sum(codes.values())
        measurement = {
            "rps": data["summary"]["requestsPerSec"],
            "ok": answered > 0 and codes.get("200", 0) == answered and data["summary"]["successRate"] == 1.0,
            "round": int(round_),
            "refusals": refusals(data),
            "success rate": data["summary"]["successRate"],
        }
        for name in PERCENTILES:
            measurement[name] = data["latencyPercentiles"][name] * MS
        busy = path.with_suffix(".busy")
        if busy.exists():
            measurement.update(read_busy(busy.read_text(), answered))
        # paila names the side that was its load's limit itself (paila's decision 21). Its
        # workers poll before each planned send, so their cores read busy at rates they hold
        # (paila's decision 28), and no CPU share judges paila.
        measurement[TOOL_LIMIT] = data["paila"]["limit"] == "tool"
        # The counters of the load's latency histogram, which a paila before v0.4.0 writes for
        # no step of a ladder.
        if "histograms" in data["paila"]:
            measurement[COUNTERS] = data["paila"]["histograms"]["latency"]
        runs.setdefault((protocol, server, rate), []).append(measurement)
    return runs


# The heading of the table of the requests that did not get 200
# (https://github.com/c4milo/colibri/issues/172).
REFUSALS_HEADING = "## Requests that did not get 200"


def refusals(data):
    """Each status other than 200 that paila counted in a load, and each error it gave a request,
    with its count, as (what, count) pairs: the statuses first, then the errors."""
    codes = data.get("statusCodeDistribution") or {}
    errors = data.get("errorDistribution") or {}
    named = [(f"status {code}", count) for code, count in sorted(codes.items()) if code != "200"]
    return named + sorted(errors.items())


# The figures of a <rate>.busy that the report gives, each by its column's name, and how each is
# written.
BUSY_FIGURES = (("Server busy", "{:.2f}"), ("UDP in a request", "{:.2f}"), ("UDP out a request", "{:.2f}"),
                ("UDP drops", "{:.0f}"))


def read_busy(text, answered):
    """The figures of BUSY_FIGURES from a <rate>.busy of bench/run_latency.sh, whose load got
    `answered` answers."""
    before, after, window, udp = {}, {}, None, {"udp_in": 0, "udp_out": 0, "udp_drops": 0}
    for line in text.splitlines():
        words = line.split()
        if words[0] == "window":
            window = int(words[1])
        elif words[0] in udp:
            udp[words[0]] = int(words[1])
        else:
            side, moment = words[0].rsplit("_", 1)
            (before if moment == "before" else after).setdefault(side, {})[words[1]] = int(words[2])
    # A thread that started inside the middle ran only inside it.
    ran = {side: [ns - before.get(side, {}).get(thread, 0) for thread, ns in threads.items()]
           for side, threads in after.items()}
    server = ran.get("server", [0])
    return {"Server busy": sum(server) / window, "UDP in a request": udp["udp_in"] / max(answered, 1),
            "UDP out a request": udp["udp_out"] / max(answered, 1), "UDP drops": udp["udp_drops"]}


def spread(values):
    return f"{statistics.median(values):.2f} ({min(values):.2f}–{max(values):.2f})"


def sustained(measurements, rate, bound_ms):
    if not all(m["ok"] for m in measurements):
        return False
    if any(m["rps"] < REACHED_SHARE * rate for m in measurements):
        return False
    return statistics.median(m["p99"] for m in measurements) <= bound_ms


# The key of a measurement whose load tool named itself the limit: paila's verdict.
TOOL_LIMIT = "tool limit"
# The key of a measurement's latency histogram, as paila's JSON holds its counters.
COUNTERS = "counters"
# The digits after the point of a time in milliseconds in a table by time: a p50 of 0.1 ms would
# read as 0.10 in the tables by rate.
BY_TIME_DIGITS = 3
# The column of each protocol's table that says paila and not the server set a rate's latency,
# which bench/chart.py reads.
LIMIT_COLUMN = "paila the limit"


def tool_limited(measurements):
    """Whether paila named itself the limit in most of the counted rounds. Half the rounds is no
    majority."""
    return 2 * sum(m[TOOL_LIMIT] for m in measurements) > len(measurements)


def highest_cell(runs, protocol, server, bound_ms):
    """A server's highest sustained rate over a protocol, marked ≥ when paila limited the next rate
    the server was offered. A rate paila limited that the server held counts: paila's limit only
    adds latency and takes rate away."""
    rates = sorted(rate for (p, s, rate) in runs if p == protocol and s == server)
    if not rates:
        return "—"
    held = [rate for rate in rates if sustained(runs[(protocol, server, rate)], rate, bound_ms)]
    if not held:
        return "none"
    above = [rate for rate in rates if rate > max(held)]
    floor = bool(above) and tool_limited(runs[(protocol, server, above[0])])
    return f"{'≥ ' if floor else ''}{max(held)} req/s"


def header(scratch, title):
    machine = pathlib.Path(scratch, "machine.txt").read_text()
    return [f"# {title}", "", "```text", machine.rstrip(), "```", ""]


def report(scratch, bound_ms):
    report_latency_ladder.split(scratch)
    runs = read_runs(scratch)
    protocols = sorted({key[0] for key in runs})
    lines = header(scratch, "Latency at fixed rates (design §8 step 13f)")
    lines += ["## Highest sustained rate", "",
              f"The highest rate whose median p99 stays under {bound_ms} ms, with every request answered "
              f"200 and {REACHED_SHARE:.0%} of the rate reached in every round. A rate where paila named itself "
              "the limit in most rounds, since its own sends left late, measures paila; ≥ marks a highest rate whose "
              "next rate paila limited.", ""]
    lines += ["| Server | " + " | ".join(protocols) + " |", "|---|" + "---|" * len(protocols)]
    servers = sorted({key[1] for key in runs})
    for server in servers:
        cells = [highest_cell(runs, protocol, server, bound_ms) for protocol in protocols]
        lines.append(f"| {server} | " + " | ".join(cells) + " |")
    paila = report_latency_paila.section(scratch)
    tables = details(runs, protocols, servers) + distributions(runs, protocols, servers)
    return "\n".join(lines + tables + refusals_section(runs) + paila) + "\n"


def details(runs, protocols, servers):
    """The table of each protocol: the medians and the spread of every server at every rate."""
    lines = []
    for protocol in protocols:
        columns = ["Server", "Rate", "Reached req/s", "p50", "p99", "p99.9", "All 200"] + [
            name for name, _ in BUSY_FIGURES] + [LIMIT_COLUMN]
        lines += ["", f"## {protocol}", "",
                  "Medians, with the lowest and the highest round in parentheses. Latency in milliseconds.", "",
                  "| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
        for server in servers:
            for rate in sorted(rate for (p, s, rate) in runs if p == protocol and s == server):
                measurements = runs[(protocol, server, rate)]
                cells = [spread([m["rps"] for m in measurements])]
                cells += [spread([m[name] for m in measurements]) for name in PERCENTILES]
                cells.append("yes" if all(m["ok"] for m in measurements) else "no")
                cells += [busy_cell(measurements, name, form) for name, form in BUSY_FIGURES]
                cells.append(limit_cell(measurements))
                lines.append(f"| {server} | {rate} | " + " | ".join(cells) + " |")
    return lines


def distributions(runs, protocols, servers):
    """The section of each load's latency distribution, which bench/chart.py draws (design §8 step
    134): nothing when no load holds a latency histogram, as under a paila before v0.4.0."""
    if not any(COUNTERS in m for measurements in runs.values() for m in measurements):
        return []
    width = report_latency_bins.BINS_PER_DECADE
    lines = ["", f"## {report_latency_bins.DISTRIBUTIONS}", "",
             "The answered requests of the counted rounds by their time, from each request's planned instant to "
             f"the end of its response. {report_latency_bins.BIN_WIDTH.format(width)}: bin b holds the times from "
             f"10^(b/{width}) µs up to 10^((b+1)/{width}) µs. The first bin holds each shorter time too. paila "
             "counts each time in a counter of its histogram: 1 µs wide up to 2,047 µs, and 0.1% of its time wide at "
             "most above. The report adds the counters of the rounds, and counts each counter in the bin that holds "
             "it. A counter that lies across two bins counts in each by the part of its width there. Each row gives "
             "the median p50 and p99 of the rounds in milliseconds, names the first bin that holds a request, and "
             "gives the requests of each bin from there.", ""]
    for protocol in protocols:
        lines += [f"### {protocol} by time", "", "| Server | Rate | p50 | p99 | First bin | Requests in each bin |",
                  "|---|---|---|---|---|---|"]
        for server in servers:
            for rate in sorted(rate for (p, s, rate) in runs if p == protocol and s == server):
                measurements = runs[(protocol, server, rate)]
                counters = report_latency_bins.merged_counters(m[COUNTERS] for m in measurements if COUNTERS in m)
                first, counts = report_latency_bins.bins_of(counters)
                medians = " | ".join(f"{statistics.median(m[name] for m in measurements):.{BY_TIME_DIGITS}f}"
                                     for name in ("p50", "p99"))
                lines.append(report_latency_bins.row(server, rate, medians, first, counts))
        lines.append("")
    return lines[:-1]


def refusals_section(runs):
    """The table of each status other than 200 and each of paila's errors, in each counted round of
    each load, or nothing when every request got 200. A round that is not all 200 with nothing
    named gives paila's success rate."""
    rows = []
    for (protocol, server, rate), measurements in sorted(runs.items()):
        for measurement in sorted(measurements, key=lambda m: m["round"]):
            named = measurement["refusals"]
            if not measurement["ok"] and not named:
                named = [(f"none named, with a success rate of {measurement['success rate']}", "—")]
            rows += [refusal_row(protocol, server, rate, measurement["round"], what, count) for what, count in named]
    if not rows:
        return []
    return ["", REFUSALS_HEADING, "",
            "Each status other than 200 that paila counted, and each error it gave a request, in each counted "
            "round (https://github.com/c4milo/colibri/issues/172).", "",
            "| Protocol | Server | Rate | Round | Status or error | Requests |", "|---|---|---|---|---|---|"] + rows


def refusal_row(protocol, server, rate, round_, what, count):
    """One row of the table of refusals. A pipe would end a cell of GitHub's table and a line end
    would end its row, so the text escapes the one and joins the lines."""
    cell = " ".join(str(what).split()).replace("|", "\\|")
    return f"| {protocol} | {server} | {rate} | {round_} | {cell} | {count} |"


def busy_cell(measurements, name, form):
    """The median of a figure of BUSY_FIGURES over the rounds that counted it, or a dash."""
    values = [m[name] for m in measurements if name in m]
    return form.format(statistics.median(values)) if values else "—"


def limit_cell(measurements):
    """yes when paila named itself the limit of the load in most rounds, and no when it did not."""
    return "yes" if tool_limited(measurements) else "no"


def median_p99(runs, key):
    return statistics.median(m["p99"] for m in runs[key])


def network_report(scratch):
    """The report of --network: h3's p99 over h2-tls's for each profile, server and rate."""
    report_latency_ladder.split(scratch)
    runs = read_runs(scratch)
    labels = sorted({key[0] for key in runs})
    profiles = sorted({label.split("@")[1] for label in labels})
    servers = sorted({key[1] for key in runs})
    lines = header(scratch, "Latency on a path with delay and loss (design §8 step 13i)")
    lines += ["## h3 against h2-tls", "",
              "The median p99 over h3 divided by the median p99 over h2-tls, for one server at one "
              "rate. Below 1, h3 answers the slowest requests sooner. A dash marks a rate one of "
              "the two did not answer 200 to every request in every round.", ""]
    rates = sorted({key[2] for key in runs})
    lines += ["| Profile | Server | " + " | ".join(f"{rate} req/s" for rate in rates) + " |",
              "|---|---|" + "---|" * len(rates)]
    for profile in profiles:
        for server in servers:
            cells = []
            for rate in rates:
                h3, tcp = (f"h3@{profile}", server, rate), (f"h2-tls@{profile}", server, rate)
                held = h3 in runs and tcp in runs and all(m["ok"] for m in runs[h3] + runs[tcp])
                cells.append(f"{median_p99(runs, h3) / median_p99(runs, tcp):.2f}" if held else "—")
            lines.append(f"| {profile} | {server} | " + " | ".join(cells) + " |")
    return "\n".join(lines + details(runs, labels, servers)) + "\n"


# The columns of a `perf sched timehist` line after the task: the time the task slept before it
# ran, the time it waited for the core once woken, and the time it ran, in milliseconds.
TIMEHIST_COLUMNS = 3
# The figures of each run's record that --waits reports, by name.
WAIT_FIGURES = ("runs a second", "run p50", "run p99", "run longest", "delay p99", "delay longest",
                "sleep p50", "sleep p99")


def percentile(values, share):
    """The value that `share` of `values` do not pass: the nearest rank."""
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(share * len(ordered)))]


def read_timehist(text):
    """The figures of one record, from the lines of `perf sched timehist`, or None for no line."""
    times, sleeps, delays, runs = [], [], [], []
    for line in text.splitlines():
        words = line.split()
        # A line of an event holds the time, the core, the task and the three columns. The head's
        # lines fail the parse of a number.
        if len(words) < 2 + TIMEHIST_COLUMNS:
            continue
        try:
            at = float(words[0])
            sleep, delay, run = (float(word) for word in words[-TIMEHIST_COLUMNS:])
        except ValueError:
            continue
        times.append(at)
        sleeps.append(sleep)
        delays.append(delay)
        runs.append(run)
    if len(runs) < 2:
        return None
    span = times[-1] - times[0]
    return {
        # The span from the first run to the last holds one run fewer than the record.
        "runs a second": (len(runs) - 1) / span if span > 0 else float(len(runs)),
        "run p50": percentile(runs, 0.5), "run p99": percentile(runs, 0.99), "run longest": max(runs),
        "delay p99": percentile(delays, 0.99), "delay longest": max(delays),
        "sleep p50": percentile(sleeps, 0.5), "sleep p99": percentile(sleeps, 0.99),
    }


def read_waits(scratch):
    """{(protocol, server, rate): [figures of each counted round]}."""
    waits = {}
    for path in sorted(pathlib.Path(scratch, "runs").glob("*/*/*/*.waits")):
        round_, protocol, server = path.parts[-4], path.parts[-3], path.parts[-2]
        if round_ == "0":
            continue
        figures = read_timehist(path.read_text())
        if figures is not None:
            figures["round"] = int(round_)
            waits.setdefault((protocol, server, int(path.stem)), []).append(figures)
    return waits


# The pcap file format: its magic number, the length of its file header and of each record's
# header, and the link types a capture on the loopback device can carry: Ethernet, Linux cooked
# capture and its second version.
PCAP_MAGIC = 0xA1B2C3D4
PCAP_FILE_HEADER_LEN = 24
PCAP_RECORD_HEADER_LEN = 16
LINK_HEADER_LEN = {1: 14, 113: 16, 276: 20}
IPV4 = 4
# The IP protocol numbers of TCP, which carries h2 and h2-tls, and of UDP, which carries h3, and
# the length of a UDP header.
IP_TCP = 6
IP_UDP = 17
UDP_HEADER_LEN = 8
# Microseconds in a second, which a pcap record's time counts below its seconds.
US = 1_000_000


def read_packets(data):
    """[(time, source port, destination port, bytes of data)] of the IPv4 TCP and UDP packets of a
    pcap, or None for a file that is not one. Each length comes from the IP header and the TCP or
    UDP header, so a capture of the heads alone serves. Over UDP the bytes of data are the
    datagram's payload."""
    if len(data) < PCAP_FILE_HEADER_LEN or struct.unpack("<I", data[:4])[0] != PCAP_MAGIC:
        return None
    skip = LINK_HEADER_LEN.get(struct.unpack("<I", data[20:24])[0])
    if skip is None:
        return None
    packets, offset = [], PCAP_FILE_HEADER_LEN
    while offset + PCAP_RECORD_HEADER_LEN <= len(data):
        seconds, micros, captured, _ = struct.unpack("<IIII", data[offset:offset + PCAP_RECORD_HEADER_LEN])
        packet = data[offset + PCAP_RECORD_HEADER_LEN:offset + PCAP_RECORD_HEADER_LEN + captured]
        offset += PCAP_RECORD_HEADER_LEN + captured
        ip = packet[skip:]
        if len(ip) < 20 or ip[0] >> 4 != IPV4 or ip[9] not in (IP_TCP, IP_UDP):
            continue
        ip_header_len = (ip[0] & 0x0F) * 4
        source, destination = struct.unpack(">HH", ip[ip_header_len:ip_header_len + 4])
        transport_header_len = UDP_HEADER_LEN if ip[9] == IP_UDP else (ip[ip_header_len + 12] >> 4) * 4
        payload = struct.unpack(">H", ip[2:4])[0] - ip_header_len - transport_header_len
        packets.append((seconds + micros / US, source, destination, payload))
    return packets


def read_turns(packets, port):
    """The turns of each connection to the server on `port`, or None for no turn. An answer runs
    from the first segment of requests after an answer to the first segment that answers it. A
    next request runs from that segment to the client's next segment of requests. A segment with
    no data, such as an acknowledgment, starts and ends nothing."""
    request_at, answer_at, answers, next_requests = {}, {}, [], []
    for at, source, destination, payload in packets:
        if payload <= 0:
            continue
        if source == port:
            if request_at.get(destination) is not None:
                answers.append((at - request_at[destination]) * MS)
                request_at[destination] = None
            if answer_at.get(destination) is None:
                answer_at[destination] = at
        elif destination == port:
            if answer_at.get(source) is not None:
                next_requests.append((at - answer_at[source]) * MS)
                answer_at[source] = None
            if request_at.get(source) is None:
                request_at[source] = at
    if not answers or not next_requests:
        return None
    return {"answer p50": percentile(answers, 0.5), "answer mean": statistics.fmean(answers),
            "next request p50": percentile(next_requests, 0.5),
            "next request mean": statistics.fmean(next_requests)}


def read_capture(data, port=None, turns=True):
    """The server's segments with data a second, their bytes of data each, and the longest time
    between two of them, from a pcap. With `turns`, it gives the turns of each connection when
    `port` names the server's port. None for fewer than two of the server's segments. With no
    port, every segment with data is the server's. Over h3 a segment is a UDP datagram, and QUIC
    encrypts it, so a datagram of requests and one of acknowledgments look the same: an h3 capture
    takes no turns."""
    packets = read_packets(data)
    if packets is None:
        return None
    sent = [(at, payload) for at, source, _, payload in packets
            if payload > 0 and (port is None or source == port)]
    if len(sent) < 2 or sent[-1][0] <= sent[0][0]:
        return None
    times = sorted(at for at, _ in sent)
    figures = {"segments a second": (len(sent) - 1) / (sent[-1][0] - sent[0][0]),
               "octets a segment": sum(payload for _, payload in sent) / len(sent),
               "longest gap": max(later - earlier for earlier, later in zip(times, times[1:])) * MS}
    each_turn = read_turns(packets, port) if port is not None and turns else None
    if each_turn is not None:
        figures.update(each_turn)
    return figures


def read_captures(scratch):
    """{(protocol, server, rate): [figures of each counted round's capture]}."""
    captures = {}
    for path in sorted(pathlib.Path(scratch, "runs").glob("*/*/*/*.pcap")):
        round_, protocol, server = path.parts[-4], path.parts[-3], path.parts[-2]
        if round_ == "0":
            continue
        port_path = path.with_suffix(".port")
        port = int(port_path.read_text()) if port_path.exists() else None
        figures = read_capture(path.read_bytes(), port, turns=protocol != "h3")
        if figures is not None:
            figures["round"] = int(round_)
            captures.setdefault((protocol, server, int(path.stem)), []).append(figures)
    return captures


def capture_cells(captures, runs, key):
    """The segments a response, the bytes a segment and the server's longest gap of `key`, as
    medians, or dashes."""
    rounds = captures.get(key)
    if not rounds:
        return ["—", "—", "—"]
    reached = statistics.median(m["rps"] for m in runs[key])
    per_response = statistics.median(r["segments a second"] for r in rounds) / reached
    return [f"{per_response:.3f}", f"{statistics.median(r['octets a segment'] for r in rounds):.1f}",
            f"{statistics.median(r['longest gap'] for r in rounds):.3f}"]


# The events of a run's counts, by the names perf stat writes. `duration_time` is the time perf
# counted for, in nanoseconds.
COUNT_EVENTS = ("instructions:u", "instructions:k", "cycles:u", "cycles:k", "task-clock",
                "raw_syscalls:sys_enter", "duration_time")
# The nanoseconds in one unit of task-clock, by the unit perf stat writes beside it, as
# bench/report.py reads it.
TASK_CLOCK_NANOSECONDS = {"": 1.0, "ns": 1.0, "nsec": 1.0, "usec": 1e3, "msec": 1e6}
NANOSECONDS_PER_SECOND = 1e9
COUNT_COLUMNS = ("instructions a request", "user instructions a request", "cycles a request",
                 "user cycles a request", "system calls a request", "share of the core")


def read_count(text):
    """What one `perf stat -x,` file holds, each count for a second of the time perf counted, and
    the share of that time the server ran. None when perf did not count an event."""
    counts = {}
    for line in text.splitlines():
        fields = line.strip().split(",")
        if len(fields) < 3 or line.startswith("#") or fields[2] not in COUNT_EVENTS:
            continue
        try:
            counts[fields[2]] = float(fields[0])
        except ValueError:
            # perf writes "<not counted>" or "<not supported>" in place of a number.
            return None
        if fields[2] == "task-clock":
            if fields[1] not in TASK_CLOCK_NANOSECONDS:
                return None
            counts[fields[2]] *= TASK_CLOCK_NANOSECONDS[fields[1]]
    if set(counts) != set(COUNT_EVENTS) or counts["duration_time"] <= 0:
        return None
    seconds = counts["duration_time"] / NANOSECONDS_PER_SECOND
    return {
        "instructions a second": (counts["instructions:u"] + counts["instructions:k"]) / seconds,
        "user instructions a second": counts["instructions:u"] / seconds,
        "cycles a second": (counts["cycles:u"] + counts["cycles:k"]) / seconds,
        "user cycles a second": counts["cycles:u"] / seconds,
        "system calls a second": counts["raw_syscalls:sys_enter"] / seconds,
        "share of the core": counts["task-clock"] / counts["duration_time"],
    }


def read_counts(scratch):
    """{(protocol, server, rate): [figures of each counted round's counts]}."""
    counts = {}
    for path in sorted(pathlib.Path(scratch, "runs").glob("*/*/*/*.counts")):
        round_, protocol, server = path.parts[-4], path.parts[-3], path.parts[-2]
        if round_ == "0":
            continue
        figures = read_count(path.read_text())
        if figures is not None:
            counts.setdefault((protocol, server, int(path.stem)), []).append(figures)
    return counts


def count_cells(counts, runs, key):
    """The counts of `key` for each request, as medians at the rate paila reached, or dashes."""
    rounds = counts.get(key)
    if not rounds:
        return ["—"] * len(COUNT_COLUMNS)
    reached = statistics.median(m["rps"] for m in runs[key])
    cells = []
    for column in COUNT_COLUMNS[:-1]:
        a_second = statistics.median(r[column.replace("a request", "a second")] for r in rounds)
        cells.append(f"{a_second / reached:,.1f}" if "calls" not in column else f"{a_second / reached:.3f}")
    return cells + [f"{statistics.median(r['share of the core'] for r in rounds):.3f}"]


def counts_table(scratch, runs, protocols, servers):
    """The lines of the table of counts: one row for each protocol, server and rate."""
    counts = read_counts(scratch)
    lines = ["", "## Counts of the server", "",
             "Medians over the counted rounds of `perf stat` on the server's process, after the "
             "record, each divided by the rate paila reached. The share of the core is the time the "
             "server ran over the time perf counted for. A dash marks a load with no counts.", "",
             "| Protocol | Server | Rate | " + " | ".join(COUNT_COLUMNS) + " |",
             "|---|---|---|" + "---|" * len(COUNT_COLUMNS)]
    for protocol in protocols:
        for server in servers:
            for rate in sorted(rate for (p, s, rate) in runs if p == protocol and s == server):
                cells = count_cells(counts, runs, (protocol, server, rate))
                lines.append(f"| {protocol} | {server} | {rate} | " + " | ".join(cells) + " |")
    return lines


TURN_COLUMNS = ("answer p50", "answer mean", "next request p50", "next request mean")


def turns_table(captures, runs, protocols, servers):
    """The lines of the table of turns: one row for each protocol, server and rate."""
    lines = ["", "## Turns of each connection", "",
             "Medians over the counted rounds, from the capture of both directions. On each "
             "connection, \"answer\" is the time from the first segment of requests after an answer "
             "to the first segment that answers it, and \"next request\" is the time from that "
             "segment to the client's next segment of requests. Times in milliseconds. A dash marks "
             "a load with no capture of both directions, and each load over h3, whose datagrams "
             "QUIC encrypts.", "",
             "| Protocol | Server | Rate | " + " | ".join(TURN_COLUMNS) + " |",
             "|---|---|---|" + "---|" * len(TURN_COLUMNS)]
    for protocol in protocols:
        for server in servers:
            for rate in sorted(rate for (p, s, rate) in runs if p == protocol and s == server):
                rounds = [r for r in captures.get((protocol, server, rate), []) if TURN_COLUMNS[0] in r]
                cells = [f"{statistics.median(r[name] for r in rounds):.3f}" if rounds else "—"
                         for name in TURN_COLUMNS]
                lines.append(f"| {protocol} | {server} | {rate} | " + " | ".join(cells) + " |")
    return lines


ROUND_COLUMNS = ("Reached req/s", "p99", "run longest", "delay longest", "longest gap", "UDP drops")


def round_of(rounds, round_):
    """The figures of `round_` among the figures of each round of one load, or None."""
    return next((figures for figures in rounds if figures["round"] == round_), None)


def round_cells(measurement, wait, capture):
    """The cells of ROUND_COLUMNS for one round: its load, its record and its capture, or dashes."""
    cells = [f"{measurement['rps']:.2f}", f"{measurement['p99']:.2f}"]
    cells += [f"{wait[name]:.3f}" if wait else "—" for name in ("run longest", "delay longest")]
    cells.append(f"{capture['longest gap']:.3f}" if capture else "—")
    drops = measurement.get("UDP drops")
    return cells + [f"{drops:.0f}" if drops is not None else "—"]


def each_round_table(runs, waits, captures, protocols, servers):
    """The lines of the table of each counted round. A median of five rounds hides a round that
    fell behind: at 60,000 req/s over h3 one or two rounds of five fell behind by 184 ms or more
    (https://github.com/c4milo/colibri/issues/179)."""
    lines = ["", "## Each round", "",
             "Each counted round of each load, from paila, the record and the capture. Latency and "
             "times in milliseconds. \"longest gap\" is the longest time between two of the "
             "server's segments with data in the capture, or over h3 two of its datagrams. A dash "
             "marks a round with no record, no capture or no count of UDP datagrams.", "",
             "| Protocol | Server | Rate | Round | " + " | ".join(ROUND_COLUMNS) + " |",
             "|---|---|---|---|" + "---|" * len(ROUND_COLUMNS)]
    for protocol in protocols:
        for server in servers:
            for rate in sorted(rate for (p, s, rate) in runs if p == protocol and s == server):
                key = (protocol, server, rate)
                for measurement in sorted(runs[key], key=lambda m: m["round"]):
                    round_ = measurement["round"]
                    cells = round_cells(measurement, round_of(waits.get(key, []), round_),
                                        round_of(captures.get(key, []), round_))
                    lines.append(f"| {protocol} | {server} | {rate} | {round_} | " + " | ".join(cells) + " |")
    return lines


def waits_report(scratch):
    """The report of --waits: where each server spent the time between its requests."""
    runs = read_runs(scratch)
    waits = read_waits(scratch)
    protocols = sorted({key[0] for key in runs})
    servers = sorted({key[1] for key in runs})
    lines = header(scratch, "Where the server waits under load (design §8 step 13j)")
    lines += ["## Runs of the server", "",
              "Medians over the counted rounds of `perf sched timehist` on the server's core. A run is "
              "one stretch on the core between two sleeps. Times in milliseconds: \"delay\" is the wait "
              "for the core once woken, and \"sleep\" is the time before a run. Over h3 a segment is "
              "a UDP datagram. \"longest gap\" is the longest time between two of the server's "
              "segments in the capture. A dash marks a load with no record.", ""]
    captures = read_captures(scratch)
    columns = list(WAIT_FIGURES) + ["segments a response", "octets a segment", "longest gap"]
    lines += ["| Protocol | Server | Rate | " + " | ".join(columns) + " |",
              "|---|---|---|" + "---|" * len(columns)]
    for protocol in protocols:
        for server in servers:
            for rate in sorted(rate for (p, s, rate) in runs if p == protocol and s == server):
                rounds = waits.get((protocol, server, rate))
                cells = [f"{statistics.median(r[name] for r in rounds):.3f}" if rounds else "—"
                         for name in WAIT_FIGURES]
                cells += capture_cells(captures, runs, (protocol, server, rate))
                lines.append(f"| {protocol} | {server} | {rate} | " + " | ".join(cells) + " |")
    lines += turns_table(captures, runs, protocols, servers)
    lines += counts_table(scratch, runs, protocols, servers)
    lines += each_round_table(runs, waits, captures, protocols, servers)
    return "\n".join(lines + details(runs, protocols, servers)) + "\n"


def write_run(scratch, round_, protocol, server, rate, rps, p99, codes, errors=None, success_rate=None, limit="none"):
    """paila's JSON of one load, whose verdict `paila.limit` is `limit`. Its success rate counts
    `errors` as requests with no answer, unless `success_rate` names one."""
    path = pathlib.Path(scratch, "runs", str(round_), protocol, server, f"{rate}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    percentiles = {"p50": p99 / 4, "p99": p99, "p99.9": p99 * 2}
    answered, failed = sum(codes.values()), sum((errors or {}).values())
    rate_of_success = success_rate if success_rate is not None else answered / (answered + failed)
    data = {"summary": {"requestsPerSec": rps, "successRate": rate_of_success}, "statusCodeDistribution": codes,
            "errorDistribution": errors or {},
            "latencyPercentiles": {name: value / MS for name, value in percentiles.items()},
            "paila": {"limit": limit, "requests": {"answered": answered},
                      "sendLatenessNotQueuedPercentiles": {"p99.9": 0.00005},
                      "limitSignals": {"lateShare": 0.0, "waitedShare": 0.0},
                      "workerCpu": [{"seconds": 0.1, "share": 0.05}]}}
    path.write_text(json.dumps(data))


def write_busy(scratch, round_, protocol, server, rate, server_ran, drops, sent=(0, 0)):
    """A <rate>.busy whose middle lasts 2 s, in which the server's one thread ran server_ran
    nanoseconds, and a second thread, which starts inside the middle, ran 0."""
    path = pathlib.Path(scratch, "runs", str(round_), protocol, server, f"{rate}.busy")
    start = 300_000_000
    lines = [f"server_before 7 {start}", f"server_after 7 {start + server_ran}", "server_after 8 0"]
    udp = [f"udp_in {sent[0]}", f"udp_out {sent[1]}", f"udp_drops {drops}"]
    path.write_text("\n".join(lines + ["window 2000000000"] + udp) + "\n")


def test_busy():
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        # The warm-up's figures are wrong on purpose: the report must discard them.
        server_ran = {0: 1_990_000_000, 1: 400_000_000, 2: 600_000_000}
        for round_ in (0, 1, 2):
            write_run(scratch, round_, "h3", "a", 1000, 1000, 1, {"200": 10})
            write_run(scratch, round_, "h3", "b", 1000, 1000, 1, {"200": 10})
            write_busy(scratch, round_, "h3", "a", 1000, server_ran[round_], 2 * round_, (25, 30))
        text = report(scratch, 10)
        # The server ran a quarter of the middle; the 10 answers took 25 datagrams in and 30 out;
        # the kernel dropped 3 datagrams, the median of 2 and 4.
        assert "| yes | 0.25 | 2.50 | 3.00 | 3 | no |" in text, text
        assert "| Server busy | UDP in a request | UDP out a request | UDP drops | paila the limit |" in text, text
        assert "| b | 1000 |" in text and "| yes | — | — | — | — | no |" in text, text


def test_ladder():
    """A report of ladders: each step reads as a load of its rate, its middle's samples as its
    busy share, and round 0 is discarded."""
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        step = report_latency_ladder.step
        samples = [(1000 + second, 200_000_000 * second, (0, 0, 0)) for second in range(12)]
        for round_ in (0, 1, 2):
            # The warm-up's p99 passes the bound at 1000 req/s: the report must discard it. Its
            # histogram holds a time that no counted round holds.
            slow = [[0.050015999, 5000]]
            first = step(1000, 1000.0, 0.05 if round_ == 0 else 0.001, {"200": 5000},
                         counters=slow if round_ == 0 else [[0.000101999, 4990 - round_], [0.000112999, 10 + round_]])
            second = step(2000, 1005.0, 0.002 * round_ if round_ else 0.001, {"200": 10000},
                          counters=slow if round_ == 0 else [[0.000101999, 9000], [0.002105999, 1000]])
            report_latency_ladder.write_ladder(scratch, round_, "h2", "a", [first, second], samples)
            # A server whose paila wrote no histogram has a row with no request.
            report_latency_ladder.write_ladder(scratch, round_, "h2", "b", [step(1000, 1000.0, 0.001, {"200": 5000})])
        text = report(scratch, 3)
        test_distributions(text)
        # 2000 holds with a p99 of 2 and 4 ms, whose median is 3 ms; the server ran a fifth of
        # each middle.
        assert "| a | 2000 req/s |" in text, text
        assert "| a | 2000 | 2000.00 (2000.00–2000.00) | 0.75 (0.50–1.00) | 3.00 (2.00–4.00) |" in text, text
        assert "| yes | 0.20 | 0.00 | 0.00 | 0 | no |" in text, text


def test_distributions(text):
    """The section by time of the ladders of test_ladder: the counters of the two counted rounds
    add up, and count in bins of 1/20 of a decade."""
    assert "## Latency distributions" in text and "A bin is 1/20 of a decade wide" in text, text
    assert text.index("## h2\n") < text.index("## Latency distributions") < text.index("## paila's own figures"), text
    # At 1000 req/s the rounds hold 9,977 requests at 101 µs, in bin 40, and 23 at 112 µs, 20% of
    # them under bin 41's edge at 112.2 µs: 5 of 23 count in bin 40. The medians of p50 and p99
    # are those of the tables by rate, with three digits.
    assert "### h2 by time" in text and "| a | 1000 | 0.250 | 1.000 | 40 | 9982 18 |" in text, text
    # At 2000 req/s, 18,000 at 101 µs and 2,000 at 2,104 µs, which bin 66 holds: 26 bins on.
    counts = " ".join(["18000"] + ["0"] * 25 + ["2000"])
    assert f"| a | 2000 | 0.750 | 3.000 | 40 | {counts} |" in text, text
    assert "| b | 1000 | 0.250 | 1.000 | 0 | — |" in text, text
    # The warm-up's 50 ms is in no row.
    by_time = text[text.index("### h2 by time"):text.index("## paila's own figures")]
    assert by_time.count("| a |") == 2 and "5000" not in by_time, by_time


def test_limit():
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        # (server, rate, p99, paila's verdict in rounds 1 and 2; the warm-up names the tool). a
        # holds 1000 and 2000, the second though paila limited it, and fails at 4000, which paila
        # limited: a holds 2000 at least. b fails at 2000 itself, where paila named the server,
        # and paila limited 4000. c's one rate is paila's and fails. d fails at 2000, where paila
        # named itself in one round of two, which is no majority.
        loads = (("a", 1000, 1, "none", "none"), ("a", 2000, 1, "tool", "tool"), ("a", 4000, 50, "tool", "tool"),
                 ("b", 1000, 1, "none", "none"), ("b", 2000, 50, "server", "server"), ("b", 4000, 50, "tool", "tool"),
                 ("c", 1000, 50, "tool", "tool"), ("d", 1000, 1, "none", "none"), ("d", 2000, 50, "tool", "none"))
        for round_ in (0, 1, 2):
            for server, rate, p99, first, second in loads:
                limit = ("tool", first, second)[round_]
                write_run(scratch, round_, "h2", server, rate, rate, p99, {"200": 10}, limit=limit)
        text = report(scratch, 10)
        assert "| a | ≥ 2000 req/s |" in text and "| b | 1000 req/s |" in text and "| c | none |" in text, text
        assert "| d | 1000 req/s |" in text, text
        rows = {tuple(line.split(" | ")[:2]): line for line in text.split("## paila's own figures")[0].splitlines()
                if line.startswith("| ") and line.count(" | ") > 4}
        assert rows[("| a", "2000")].endswith("| yes |") and rows[("| c", "1000")].endswith("| yes |"), text
        assert rows[("| a", "1000")].endswith("| no |") and rows[("| b", "2000")].endswith("| no |"), text
        assert rows[("| d", "2000")].endswith("| no |"), text
        assert "A rate where paila named itself the limit in most rounds, since its own sends left late, measures paila" in text, text
        assert "## paila's own figures" in text and "| a | 2000 | 50 (50–50) |" in text, text
        # A load of another tool, whose JSON holds no member paila, stops the report.
        path = pathlib.Path(scratch, "runs", "1", "h2", "a", "1000.json")
        data = json.loads(path.read_text())
        del data["paila"]
        path.write_text(json.dumps(data))
        try:
            report(scratch, 10)
        except ValueError as error:
            assert "holds no member paila" in str(error), error
        else:
            raise AssertionError("a load with no member paila made a report")


def test_refusals():
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        for round_ in (0, 1, 2):
            write_run(scratch, round_, "h2", "a", 1000, 1000, 1, {"200": 10})
        # Every request got 200: no table.
        assert REFUSALS_HEADING not in report(scratch, 10)
        # Round 2 has a 503 and an error whose text holds a pipe and a line end; round 1 a 503
        # alone. The warm-up's errors are not counted.
        for round_ in (0, 1, 2):
            errors = {"connection closed | before\nthe answer": 2} if round_ != 1 else {}
            write_run(scratch, round_, "h3", "b", 2000, 2000, 1, {"200": 7, "503": 1}, errors)
        # A round whose success rate is under 1 with nothing named.
        write_run(scratch, 1, "h3", "c", 1000, 1000, 1, {"200": 10}, success_rate=0.9)
        write_run(scratch, 2, "h3", "c", 1000, 1000, 1, {"200": 10})
        # Rounds 2 and 10, whose folders sort the other way as text.
        for round_ in (2, 10):
            write_run(scratch, round_, "h3", "d", 1000, 1000, 1, {"200": 9, "500": 1})
        text = report(scratch, 10)
        rows = [line for line in text.split(REFUSALS_HEADING)[1].splitlines() if line.startswith("| h")]
        assert rows == ["| h3 | b | 2000 | 1 | status 503 | 1 |",
                        "| h3 | b | 2000 | 2 | status 503 | 1 |",
                        "| h3 | b | 2000 | 2 | connection closed \\| before the answer | 2 |",
                        "| h3 | c | 1000 | 1 | none named, with a success rate of 0.9 | — |",
                        "| h3 | d | 1000 | 2 | status 500 | 1 |",
                        "| h3 | d | 1000 | 10 | status 500 | 1 |"], rows


def test():
    test_refusals()
    test_busy()
    test_limit()
    with tempfile.TemporaryDirectory() as scratch:
        report_latency_paila.test(scratch)
    with tempfile.TemporaryDirectory() as scratch:
        report_latency_ladder.test(scratch)
    test_ladder()
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        for round_ in (0, 1, 2):
            # The warm-up's numbers are wrong on purpose: the report must discard them.
            warm = round_ == 0
            write_run(scratch, round_, "h11", "a", 1000, 1000, 99 if warm else 1, {"200": 10})
            write_run(scratch, round_, "h11", "a", 2000, 2000, 2 + round_, {"200": 10})
            write_run(scratch, round_, "h11", "b", 1000, 1000, 50, {"200": 10})
            write_run(scratch, round_, "h11", "b", 2000, 1500, 1, {"200": 10})
            write_run(scratch, round_, "h2", "a", 1000, 1000, 1, {"200": 9, "503": 1})
        text = report(scratch, 10)
        # a holds 2000 on h11; on h2 one answer was a 503, so a holds none there.
        assert "| a | 2000 req/s | none |" in text, text
        # b's p99 passes the bound at 1000, and paila reached 75% of 2000 alone.
        assert "| b | none | — |" in text, text
        assert "| a | 1000 | 1000.00 (1000.00–1000.00) | 0.25 (0.25–0.25) | 1.00 (1.00–1.00) |" in text, text
        assert "| a | 2000 | 2000.00 (2000.00–2000.00) | 0.88 (0.75–1.00) | 3.50 (3.00–4.00) |" in text, text
        # Loads that hold no latency histogram give no section of distributions.
        assert report_latency_bins.DISTRIBUTIONS not in text, text
    report_latency_bins.test()
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        test_network(scratch)
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        test_waits(scratch)
    with tempfile.TemporaryDirectory() as scratch:
        pathlib.Path(scratch, "machine.txt").write_text("rounds=2\n")
        test_h3_waits(scratch)
    print("report_latency.py: the report reads the runs as the tests require")


def test_network(scratch):
    step = report_latency_ladder.step
    for round_ in (0, 1, 2):
        warm = round_ == 0
        write_run(scratch, round_, "h3@lossy", "a", 1000, 1000, 99 if warm else 30, {"200": 10})
        write_run(scratch, round_, "h3@lossy", "a", 2000, 2000, 30, {"200": 9, "503": 1})
        # h2-tls ran its rates as one ladder.
        report_latency_ladder.write_ladder(scratch, round_, "h2-tls@lossy", "a", [
            step(1000, 1000.0, 0.06, {"200": 10}), step(2000, 1005.0, 0.06, {"200": 10})])
    text = network_report(scratch)
    # At 1000 req/s, h3's p99 is half of h2-tls's; at 2000 one h3 answer was a 503.
    assert "| lossy | a | 0.50 | — |" in text, text
    assert "## h3@lossy" in text and "Highest sustained rate" not in text, text


# The head of `perf sched timehist`, which the parse skips.
TIMEHIST_HEAD = """           time    cpu  task name                       wait time  sch delay   run time
                        [tid/pid]                          (msec)     (msec)     (msec)
--------------- ------  ------------------------------  ---------  ---------  ---------
"""


def timehist_lines(sleeps, delays, runs, start=100.0, step=0.01):
    """Lines of `perf sched timehist` for one task, `step` seconds apart."""
    rows = [f"{start + index * step:15.6f} [0001]  http-server[42]  {sleep:9.3f}  {delay:9.3f}  {run:9.3f}"
            for index, (sleep, delay, run) in enumerate(zip(sleeps, delays, runs))]
    return TIMEHIST_HEAD + "\n".join(rows) + "\n"


def test_waits(scratch):
    # One counted round, so a warm-up the report does not discard changes each median.
    for round_ in (0, 1):
        warm = round_ == 0
        # paila reached 800 req/s of the 1,000, and each figure for a response divides by the 800.
        write_run(scratch, round_, "h2-tls", "a", 1000, 800, 5, {"200": 10})
        write_run(scratch, round_, "h2-tls", "b", 1000, 1000, 4, {"200": 10})
        # 101 runs 0.01 s apart: 100 runs a second. Run i takes i/100 ms, so p50 is 0.50 and p99
        # 0.99, and the warm-up's runs are ten times longer, which the report must discard.
        scale = 10 if warm else 1
        runs = [scale * index / 100 for index in range(101)]
        delays = [0.0] * 100 + [0.5 * round_]
        path = pathlib.Path(scratch, "runs", str(round_), "h2-tls", "a", "1000.waits")
        path.write_text(timehist_lines([0.2] * 101, delays, runs))
        # 11 segments of 120 bytes of data 0.01 s apart: 100 a second, one for every eight
        # responses at 800 req/s. The warm-up's segments come ten times as often.
        pcap = pathlib.Path(scratch, "runs", str(round_), "h2-tls", "a", "1000.pcap")
        step = 0.001 if warm else 0.01
        # The client sends its next segment of requests 2 ms after each of the server's segments,
        # so the server answers 8 ms later.
        sent = [(100 + index * step, TEST_PORT, TEST_CLIENT, 120) for index in range(11)]
        asked = [(at + 0.002, TEST_CLIENT, TEST_PORT, 40) for at, _, _, _ in sent]
        pcap.write_bytes(pcap_bytes(sorted(sent + asked)))
        pcap.with_suffix(".port").write_text(f"{TEST_PORT}\n")
        # 2 s of 800 req/s: 1,600 requests. Each takes 30,000 instructions, 20,000 of them the
        # server's own, 10,000 cycles, 6,000 of them its own, and 1.5 system calls, and the server
        # runs half of the time. The warm-up's counts are ten times these.
        counts = pathlib.Path(scratch, "runs", str(round_), "h2-tls", "a", "1000.counts")
        counts.write_text(count_lines(scale, 2.0))
    text = waits_report(scratch)
    assert "| h2-tls | a | 1000 | 100.000 | 0.500 | 0.990 | 1.000 | 0.000 | 0.500 | 0.200 | 0.200 | 0.125 | 120.0 | 10.000 |" in text, text
    # Each round gives its own figures: the warm-up's runs, ten times longer, are not round 1's.
    assert "| h2-tls | a | 1000 | 1 | 800.00 | 5.00 | 1.000 | 0.500 | 10.000 | — |" in text, text
    assert "| h2-tls | b | 1000 | 1 | 1000.00 | 4.00 | — | — | — | — |" in text, text
    # b has no record, and its latency still has its table.
    assert "| h2-tls | b | 1000 | — |" in text and "## h2-tls" in text, text
    assert "| h2-tls | a | 1000 | 30,000.0 | 20,000.0 | 10,000.0 | 6,000.0 | 1.500 | 0.500 |" in text, text
    assert "| h2-tls | b | 1000 | — | — | — | — | — | — |" in text, text
    assert "| h2-tls | a | 1000 | 8.000 | 8.000 | 2.000 | 2.000 |" in text, text
    assert "| h2-tls | b | 1000 | — | — | — | — |" in text.splitlines(), text
    # A count perf did not take, a file with no time and an unknown unit of task-clock give no row.
    assert read_count(count_lines(1, 2.0).replace("9600000,,cycles:u", "<not counted>,,cycles:u")) is None
    assert read_count(count_lines(1, 0.0)) is None
    assert read_count(count_lines(1, 2.0).replace(",msec,", ",hours,")) is None
    assert read_timehist(TIMEHIST_HEAD) is None
    # A segment with no data, such as an acknowledgment, counts for nothing.
    assert read_capture(capture_bytes(3, 0.5, 0)) is None
    test_turns()


def test_h3_waits(scratch):
    # Two counted rounds of one load at 60,000 req/s: round 1 holds, and round 2 falls behind,
    # with a run of 30 ms, a delay of 5 ms, a gap of 250 ms in the server's datagrams and 12
    # datagrams dropped.
    rounds = ((60000, 0.12, 0.004, 0, 0.5, 0.0), (51000, 400.0, 0.25, 12, 30.0, 5.0))
    for round_, (rps, p99, gap, drops, longest_run, longest_delay) in enumerate(rounds, 1):
        write_run(scratch, round_, "h3", "colibri", 60000, rps, p99, {"200": 10})
        write_busy(scratch, round_, "h3", "colibri", 60000, 1_900_000_000, drops)
        folder = pathlib.Path(scratch, "runs", str(round_), "h3", "colibri")
        folder.joinpath("60000.waits").write_text(
            timehist_lines([0.1] * 3, [0.0, longest_delay, 0.0], [0.1, longest_run, 0.1]))
        # The server sends datagrams of 1,200 bytes 1 ms apart, and one more `gap` seconds after
        # the third. The client sends one of 40 bytes after each, which looks like a request and
        # might be an acknowledgment.
        times = [100.0, 100.001, 100.002, 100.002 + gap]
        sent = [(at, TEST_PORT, TEST_CLIENT, 1200) for at in times]
        asked = [(at + 0.0001, TEST_CLIENT, TEST_PORT, 40) for at, _, _, _ in sent]
        pcap = folder / "60000.pcap"
        pcap.write_bytes(pcap_bytes(sorted(sent + asked), IP_UDP))
        pcap.with_suffix(".port").write_text(f"{TEST_PORT}\n")
    text = waits_report(scratch)
    lines = text.splitlines()
    assert "| h3 | colibri | 60000 | 1 | 60000.00 | 0.12 | 0.500 | 0.000 | 4.000 | 0 |" in lines, text
    assert "| h3 | colibri | 60000 | 2 | 51000.00 | 400.00 | 30.000 | 5.000 | 250.000 | 12 |" in lines, text
    # The table of runs gives the median of the two rounds' longest gaps, 4 ms and 250 ms.
    assert "| 1200.0 | 127.000 |" in text, text
    # Over h3 the report reads no turn from the datagrams of both directions.
    assert "| h3 | colibri | 60000 | — | — | — | — |" in lines, text
    figures = read_capture(pcap.read_bytes(), TEST_PORT, turns=False)
    assert figures["octets a segment"] == 1200 and TURN_COLUMNS[0] not in figures, figures
    # A packet of another IP protocol counts for nothing.
    assert read_packets(pcap_bytes([(100, TEST_PORT, TEST_CLIENT, 100)], 1)) == []


# The server's port and two clients' ports in the test's capture of both directions.
TEST_PORT, TEST_CLIENT, TEST_OTHER = 443, 5001, 5002


def test_turns():
    request = lambda at, client: (at, client, TEST_PORT, 40)
    answer = lambda at, client: (at, TEST_PORT, client, 60)
    packets = [
        # The first client: two segments of requests, an acknowledgment, and two of answers. The
        # answer took 0.3 ms from the first request, and the next request 0.1 ms from the first
        # answer.
        request(100.0000, TEST_CLIENT), request(100.0001, TEST_CLIENT),
        (100.00015, TEST_PORT, TEST_CLIENT, 0),
        # The other client's turns lie between the first one's: 0.5 ms and 0.3 ms.
        request(100.0002, TEST_OTHER),
        answer(100.0003, TEST_CLIENT), answer(100.00035, TEST_CLIENT),
        request(100.0004, TEST_CLIENT),
        answer(100.0007, TEST_OTHER),
        # The first client's second answer took 0.4 ms, and its next request 0.2 ms.
        answer(100.0008, TEST_CLIENT),
        request(100.0010, TEST_CLIENT), request(100.0010, TEST_OTHER),
    ]
    figures = read_capture(pcap_bytes(packets), TEST_PORT)
    turns = {name: round(figures[name], 6) for name in TURN_COLUMNS}
    assert turns == {"answer p50": 0.4, "answer mean": 0.4, "next request p50": 0.2,
                     "next request mean": 0.2}, turns
    # Only the server's four segments with data count as its segments: 3 spans in 0.5 ms.
    assert round(figures["segments a second"]) == 6000 and figures["octets a segment"] == 60, figures
    # With no port the capture holds no turns, and every segment with data is the server's.
    assert TURN_COLUMNS[0] not in read_capture(pcap_bytes(packets))
    # A capture of one direction holds no turn.
    assert TURN_COLUMNS[0] not in read_capture(pcap_bytes([p for p in packets if p[1] == TEST_PORT]), TEST_PORT)


def count_lines(scale, seconds):
    """A `perf stat -x,` file of `seconds` of the test's server at 800 req/s, `scale` times over."""
    requests = 800 * seconds * scale
    nanoseconds = seconds * NANOSECONDS_PER_SECOND
    return ("# started on a test\n\n"
            f"{20000 * requests:.0f},,instructions:u,1,100.00,,\n{10000 * requests:.0f},,instructions:k,1,100.00,,\n"
            f"{6000 * requests:.0f},,cycles:u,1,100.00,,\n{4000 * requests:.0f},,cycles:k,1,100.00,,\n"
            f"{nanoseconds / 2 / 1e6:.6f},msec,task-clock,1,100.00,,\n"
            f"{1.5 * requests:.0f},,raw_syscalls:sys_enter,1,100.00,,\n"
            f"{nanoseconds:.0f},ns,duration_time,{nanoseconds:.0f},100.00,,\n")


def pcap_bytes(packets, transport=IP_TCP):
    """A pcap on Ethernet of IPv4 packets of `transport`, TCP, UDP or another IP protocol, each
    (time, source port, destination port, bytes of data), holding the heads alone. A packet of
    another protocol carries a TCP header."""
    data = struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 96, 1)
    for at, source, destination, payload in packets:
        ip_header_len = 20
        if transport == IP_UDP:
            header = struct.pack(">HHHH", source, destination, UDP_HEADER_LEN + payload, 0)
        else:
            tcp_header_len = 32
            header = struct.pack(">HH", source, destination) + bytes(8) + bytes([(tcp_header_len // 4) << 4])
            header += bytes(tcp_header_len - len(header))
        ip = bytes([0x45, 0]) + struct.pack(">H", ip_header_len + len(header) + payload) + bytes(5)
        ip += bytes([transport]) + bytes(10)
        head = bytes(14) + ip + header
        data += struct.pack("<IIII", int(at), round((at % 1) * US), len(head), len(head) + payload) + head
    return data


def capture_bytes(count, step, payload):
    """A pcap of `count` segments of the server with `payload` bytes of data each, `step` seconds
    apart."""
    return pcap_bytes([(100 + index * step, TEST_PORT, TEST_CLIENT, payload) for index in range(count)])


def main(argv):
    if argv[1:] == ["--test"]:
        test()
        return
    if len(argv) == 4 and argv[3] == "--network":
        pathlib.Path(argv[2]).write_text(network_report(argv[1]))
        return
    if len(argv) == 4 and argv[3] == "--waits":
        pathlib.Path(argv[2]).write_text(waits_report(argv[1]))
        return
    if len(argv) != 5 or argv[3] != "--p99-bound-ms":
        sys.exit(__doc__)
    pathlib.Path(argv[2]).write_text(report(argv[1], float(argv[4])))


if __name__ == "__main__":
    main(sys.argv)
