"""The latency distributions of bench/report_latency.py and bench/report_websocket_latency.py
(design §8 steps 131 and 134), which bench/chart.py draws.

A distribution counts the answers of one server at one rate by their time, in bins of 1/20 of a
decade from 1 µs: bin b holds the times from 10^(b/20) µs up to 10^((b+1)/20) µs, and the first bin
holds each shorter time too. websocket-load counts each echo in such a bin itself. paila counts
each response in a counter of its histogram (paila's design §8): a counter of 1 µs for each time up
to 2,047 µs, and 1,024 counters for each power of two above. Each step of a ladder holds the
counters of its latency that have a value, each as its upper bound in seconds and its count
(paila's decision 34 as amended on 2026-12-20).

`bins_of` counts paila's counters in the bins. A counter inside one bin counts there whole. A
counter that lies across two bins or more counts in each by the part of its width in that bin, as
whole requests, so that the bins hold as many requests as the counters. A bin is 12.2% of its time
wide, so a counter of 1 µs lies across two bins about once in each bin above 10 µs, and a counter
of the powers of two above 2,047 µs is 0.1% of its time wide at most.
"""

import math

# The bins of a decade of time, as websocket-load counts its echoes (design §8 step 131).
BINS_PER_DECADE = 20
# The title of a report's section of distributions, and its sentence that names the width of a
# bin, which bench/chart.py reads.
DISTRIBUTIONS = "Latency distributions"
BIN_WIDTH = "A bin is 1/{} of a decade wide"
# paila's histogram (paila's design §8): the microseconds that have a counter each, and the
# counters of each power of two above them.
LINEAR_US = 2048
OCTAVE_COUNTERS = 1024
NS_PER_US = 1000
NS_PER_S = 1_000_000_000


def counter_us(upper_seconds):
    """The times that one of paila's counters holds, from `low` up to `high` in microseconds,
    from its upper bound in seconds as paila's JSON writes it: the last nanosecond it holds."""
    high = (round(upper_seconds * NS_PER_S) + 1) // NS_PER_US
    width = 1 if high <= LINEAR_US else (1 << ((high - 1).bit_length() - 1)) // OCTAVE_COUNTERS
    return high - width, high


def edge_us(bin_):
    """The least time of a bin, in microseconds."""
    return 10 ** (bin_ / BINS_PER_DECADE)


def bin_at(microseconds):
    """The bin that holds a time. The first bin holds each time under 1 µs too."""
    if microseconds <= 1:
        return 0
    bin_ = math.floor(BINS_PER_DECADE * math.log10(microseconds))
    # The logarithm of a time at a bin's edge may round to either side of it.
    while edge_us(bin_ + 1) <= microseconds:
        bin_ += 1
    while edge_us(bin_) > microseconds:
        bin_ -= 1
    return bin_


def shares(low, high, count):
    """{bin: requests} of a counter of `count` requests from `low` up to `high` microseconds: each
    bin's part of the counter's width, as whole requests that add up to `count`. The requests that
    the whole parts leave go to the bins with the largest parts left, the lower bin first."""
    first, last = bin_at(low), bin_at(high)
    if first >= last or low == 0:
        return {first: count}
    parts = []
    for bin_ in range(first, last + 1):
        inside = min(high, edge_us(bin_ + 1)) - max(low, edge_us(bin_))
        parts.append((bin_, max(inside, 0.0) / (high - low) * count))
    held = {bin_: math.floor(part) for bin_, part in parts}
    left = count - sum(held.values())
    # A sort keeps the order of two equal parts, so the lower bin of the two comes first. A counter
    # that ends at a bin's edge has no part in that bin, and the bin holds none of its requests.
    for bin_, _ in sorted(parts, key=lambda each: math.floor(each[1]) - each[1])[:left]:
        held[bin_] += 1
    return {bin_: requests for bin_, requests in held.items() if requests}


def bins_of(counters):
    """The first bin that holds a request, and the requests of each bin from there, of paila's
    counters: [[upper bound in seconds, count], ...] or the sum of several as {upper bound:
    count}. (0, []) with no request."""
    counts = {}
    for upper, count in (counters.items() if isinstance(counters, dict) else counters):
        for bin_, requests in shares(*counter_us(upper), count).items():
            counts[bin_] = counts.get(bin_, 0) + requests
    return spread_of(counts)


def spread_of(counts):
    """The first bin of {bin: count} that holds a count, and the count of each bin from there to
    the last that holds one: (0, []) with none."""
    held = [bin_ for bin_, count in counts.items() if count]
    if not held:
        return 0, []
    return min(held), [counts.get(bin_, 0) for bin_ in range(min(held), max(held) + 1)]


def merged_counters(histograms):
    """The sum of several of paila's histograms, counter by counter, as {upper bound: count}:
    paila's counters are fixed, so the histograms of two rounds add up entry by entry."""
    merged = {}
    for counters in histograms:
        for upper, count in counters:
            merged[upper] = merged.get(upper, 0) + count
    return merged


def merged_bins(measurements):
    """The first bin that holds an echo of the rounds, and the echoes of each bin from there, summed
    over the rounds: (0, []) with no echo. Each measurement's `bins` holds its `first` bin and its
    `counts`, as websocket-load writes them."""
    counts = {}
    for measurement in measurements:
        bins = measurement["bins"]
        for index, count in enumerate(bins["counts"]):
            counts[bins["first"] + index] = counts.get(bins["first"] + index, 0) + count
    return spread_of(counts)


def row(server, rate, medians, first, counts):
    """One row of a table by time: a server's rate, its p50 and its p99 as text, the first bin
    that holds an answer, and the answers of each bin from there."""
    return f"| {server} | {rate} | {medians} | {first} | {' '.join(map(str, counts)) or '—'} |"


def test_counters():
    """A counter's times from its upper bound: 1 µs wide up to 2,047 µs, then 1/1,024 of its
    power of two."""
    assert counter_us(0.000000999) == (0, 1), counter_us(0.000000999)
    assert counter_us(0.000101999) == (101, 102), counter_us(0.000101999)
    assert counter_us(0.002047999) == (2047, 2048), counter_us(0.002047999)
    # The first counters of 2 µs, the last of them, and the first of 4 µs.
    assert counter_us(0.002049999) == (2048, 2050), counter_us(0.002049999)
    assert counter_us(0.002105999) == (2104, 2106), counter_us(0.002105999)
    assert counter_us(0.004095999) == (4094, 4096), counter_us(0.004095999)
    assert counter_us(0.004099999) == (4096, 4100), counter_us(0.004099999)
    # 50 ms is in the power of two from 32,768 µs, whose counters are 32 µs wide.
    assert counter_us(0.050015999) == (49984, 50016), counter_us(0.050015999)


def test_bins():
    """A time's bin, at each edge that is a whole microsecond, and the parts of a counter."""
    assert [bin_at(us) for us in (0, 0.5, 1, 1.12, 1.13, 9.99, 10, 99.9, 100, 1000, 10000)] == [
        0, 0, 0, 0, 1, 19, 20, 39, 40, 60, 80], [bin_at(us) for us in (0, 0.5, 1, 1.12, 1.13, 9.99, 10, 99.9, 100)]
    # Each bin's least time is in the bin, and the time just under it in the bin before. The
    # logarithm puts the edge of bins 1, 5 and 6 in the bin before, and the time just under 185
    # edges in the bin above.
    for bin_ in range(1, 200):
        edge = edge_us(bin_)
        assert (bin_at(edge), bin_at(math.nextafter(edge, 0))) == (bin_, bin_ - 1), bin_
    # A counter inside one bin counts there whole: 101 to 102 µs is inside bin 40, which runs from
    # 100 µs to 112.2 µs.
    assert shares(101, 102, 7) == {40: 7}, shares(101, 102, 7)
    # A counter that ends at a bin's edge is inside the bin before it.
    assert shares(99, 100, 5) == {39: 5}, shares(99, 100, 5)
    # Bin 41 starts at 112.2 µs. 20% of the counter from 112 µs is under it, so 2 of 10 requests
    # count in bin 40, and 1 of 3 does: 0.6 of a request under the edge is the larger part left.
    assert shares(112, 113, 10) == {40: 2, 41: 8}, shares(112, 113, 10)
    assert shares(112, 113, 3) == {40: 1, 41: 2}, shares(112, 113, 3)
    assert shares(112, 113, 1) == {41: 1}, shares(112, 113, 1)
    # A counter of 1 µs from 2 µs lies across four bins, from 1.995 µs, 2.239 µs, 2.512 µs and
    # 2.818 µs, and its requests add up.
    low = shares(2, 3, 1000)
    assert sorted(low) == [6, 7, 8, 9] and sum(low.values()) == 1000, low
    assert low == {6: 239, 7: 273, 8: 306, 9: 182}, low
    # The first counter holds each time under 1 µs, which the first bin holds.
    assert shares(0, 1, 4) == {0: 4}, shares(0, 1, 4)


def test():
    test_counters()
    test_bins()
    # Two rounds add up counter by counter, and then count in the bins: 3 requests at 101 µs and
    # 10 at 112 µs give 5 in bin 40 and 8 in bin 41. Bin 79 holds 8,913 µs to 10 ms, and the
    # counter under 10 ms ends at its edge.
    rounds = [[[0.000101999, 1], [0.000112999, 4]], [[0.000101999, 2], [0.000112999, 6], [0.009999999, 1]]]
    merged = merged_counters(rounds)
    assert merged == {0.000101999: 3, 0.000112999: 10, 0.009999999: 1}, merged
    first, counts = bins_of(merged)
    assert first == 40 and counts[:2] == [5, 8] and counts[-1] == 1 and len(counts) == 40, (first, counts)
    assert sum(counts) == 14 and bins_of(rounds[0]) == (40, [2, 3]), (counts, bins_of(rounds[0]))
    assert bins_of([]) == (0, []) and bins_of({}) == (0, [])
    # websocket-load's bins of two rounds add up from the first bin that holds an echo.
    echoes = [{"bins": {"first": 41, "counts": [0, 2, 3]}}, {"bins": {"first": 40, "counts": [0, 0, 1, 0, 4, 0]}}]
    assert merged_bins(echoes) == (42, [3, 3, 4]), merged_bins(echoes)
    assert merged_bins([]) == (0, []) and row("a", 10, "1.000 | 2.000", 0, []) == "| a | 10 | 1.000 | 2.000 | 0 | — |"
    assert row("a", 10, "1.000 | 2.000", 42, [3, 3, 4]) == "| a | 10 | 1.000 | 2.000 | 42 | 3 3 4 |"
