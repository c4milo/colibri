"""The latency chart's points from the reports of each job of one run of bench.yml.

A run of bench.yml measures in two jobs, each on a runner of its own. A rate near a server's bound
may hold in one job and fail in the other: colibri's h2 p99 at 80,000 req/s was 8 to 11 ms from
run to run, with the server unchanged (design §8 step 13f.7). So the chart
counts a rate as sustained only where every job sustained it, and draws the worse job's point.

A reading is what chart.py's `read_latency` returns: the bound, the machine, the commit, and
{protocol: {server: [point]}}, where each point is (rate, reached, reached spread, p99, every
answer 200, sustained, the load tool the limit).
"""


def combine(readings):
    """One reading from the readings of each job: the bound and the commit every job names, the
    machines they name, and at each rate of the first job the worst of the jobs' points."""
    bounds = {reading[0] for reading in readings}
    commits = {reading[2] for reading in readings}
    if len(bounds) != 1 or len(commits) != 1:
        raise ValueError(f"the reports name different bounds or commits: {sorted(bounds)}, {sorted(commits)}")
    machines = "; ".join(dict.fromkeys(reading[1] for reading in readings))
    runs = {}
    for protocol, servers in readings[0][3].items():
        for server, points in servers.items():
            combined = [worst([point] + [point_of(reading[3], protocol, server, point[0]) for reading in readings[1:]])
                        for point in points]
            runs.setdefault(protocol, {})[server] = combined
    return bounds.pop(), machines, commits.pop(), runs


def point_of(runs, protocol, server, rate):
    """The point of `server` at `rate` in one job, or None where the job did not measure it."""
    for point in runs.get(protocol, {}).get(server, []):
        if point[0] == rate:
            return point
    return None


def worst(points):
    """The worse of the jobs' points at one rate: the lowest reach, the widest spread, the highest
    p99, sustained only where each job sustained it, and the load tool the limit where it was in any
    job. A job that did not measure the rate sustained nothing there."""
    rate = points[0][0]
    if any(point is None for point in points):
        first = points[0]
        return (rate, first[1], first[2], first[3], first[4], False, first[6])
    return (
        rate,
        min(point[1] for point in points),
        max(point[2] for point in points),
        max(point[3] for point in points),
        all(point[4] for point in points),
        all(point[5] for point in points),
        any(point[6] for point in points),
    )


def test():
    first = (10, "a", "c", {"h2": {"colibri": [(1000, 1000.0, 0.0, 0.3, True, True, False), (2000, 2000.0, 0.0, 0.4, True, True, False)]}})
    # The second job answered a request at 1,000 with no 200, and passed the bound at 2,000, where
    # the load tool set the latency.
    second = (10, "b", "c", {"h2": {"colibri": [(1000, 990.0, 0.1, 0.5, False, False, False), (2000, 2000.0, 0.0, 12.0, True, False, True)]}})
    bound, machines, commit, runs = combine([first, second])
    assert (bound, machines, commit) == (10, "a; b", "c"), (bound, machines, commit)
    assert runs["h2"]["colibri"] == [(1000, 990.0, 0.1, 0.5, False, False, False), (2000, 2000.0, 0.0, 12.0, True, False, True)], runs
    # A job that measured no point at a rate sustained nothing there.
    third = (10, "a", "c", {"h2": {"colibri": [(1000, 1000.0, 0.0, 0.3, True, True, False)]}})
    assert combine([first, third])[3]["h2"]["colibri"][1][5] is False
    # It keeps the other job's word on whether the load tool set the latency.
    assert combine([second, third])[3]["h2"]["colibri"][1][6] is True
    # One job's reading is its own combination.
    assert combine([first]) == (10, "a", "c", first[3])
    for other in ((11, "a", "c", first[3]), (10, "a", "d", first[3])):
        try:
            combine([first, other])
        except ValueError:
            continue
        raise AssertionError(f"combined reports of different bounds or commits: {other}")
