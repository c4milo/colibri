//! The h3 check of design §8 step 12: a colibri client and a colibri server exchange a seed's
//! requests and responses over the datagram network of step 8, which drops, duplicates and
//! reorders by seed.
//!
//! Each endpoint is `h3_endpoint.zig`'s: step 9e's QUIC endpoint with the null provider and suite,
//! and an h3 connection over it. Each seed draws both endpoints' QPACK settings and grease values
//! and up to `h3_check_requests_max` exchanges (`h3_plan.zig`). The run passes when the client
//! has read every response to its end, each field section and content byte as the plan has it,
//! and the connection then settles within `h3_check_settle_steps_max` steps:
//! - every request stream's slot is free again on both sides;
//! - no field section waits on the QPACK dynamic table (RFC 9204 §2.2.1);
//! - neither decoder has an instruction to send, and each encoder's Known Received Count has
//!   reached its insert count (RFC 9204 §2.1.4), which colibri's decoder reports in full
//!   (decision 74).
//!
//! Each seed runs twice and must send the same datagrams, which is invariant 5.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const h3_plan = @import("h3_plan.zig");
const h3_endpoint = @import("h3_endpoint.zig");
const quic_endpoint = @import("quic_endpoint.zig");
const qlog_records = @import("qlog_records.zig");

const Random = sim.random.Random;
pub const Shape = h3_plan.Shape;
const Side = sim.network.Endpoint;
const constants = sim.constants;

/// The digest of every seed's run, committed after both build modes agree on it.
pub const census_crc32_expected: u32 = 0x1fbbe60e;
pub const long_census_crc32_expected: u32 = 0x14ba7690;
/// The logs of `h3_qlog_check_seeds` seeds with a qlog on each endpoint: their bytes, the digest
/// of every record and the events read back. They change when an event or its fields change.
pub const qlog_census_len_expected: u64 = 8_033_685;
pub const qlog_census_crc32_expected: u32 = 0x786d2711;
pub const qlog_census_events_expected: u64 = 32_608;

pub const Violation = h3_endpoint.Error || qlog_records.Error || error{
    /// The network was asked to carry a datagram and had no slot, which is a harness defect.
    NetworkFull,
    /// An endpoint was still sending at the bound on one step's sends.
    SendsExhausted,
    /// The run hit its step bound before the client read every response.
    StepsExhausted,
    /// The connection did not settle after the client read every response: a slot, a blocked
    /// section or an unsent instruction was left, or an insert was never acknowledged.
    Unsettled,
    /// The seed's second run sent different datagrams from its first (invariant 5).
    ReplayDiverged,
    /// An event did not fit in an endpoint's qlog between two steps, so the records the run took
    /// are missing it.
    QlogEventDropped,
};

/// The storage one seed runs in, placed outside any stack frame (decision 35).
pub const Storage = struct {
    /// Whether the seeds are the normal check's or the long check's.
    shape: h3_plan.Shape,
    plan: h3_plan.Plan,
    network: sim.Network,
    endpoints: [Side.count]h3_endpoint.Endpoint,
    /// Whether each endpoint writes a qlog of its QUIC and h3 events (decision 102), which must
    /// change nothing it sends.
    logged: bool,
    /// Bytes of each endpoint's log when the run logs, which a test shrinks to show that an
    /// event that does not fit is reported.
    log_len: usize,
    logs: [Side.count]quic.qlog.Log,
    log_buffers: [Side.count][constants.quic_qlog_len]u8,
    /// Where the check of each record writes its names, strings and numbers
    /// (`qlog_records.zig`): as long as a log, so the longest of them fits.
    record_storage: [constants.quic_qlog_len]u8,
};

/// One seed's counts.
pub const Result = struct {
    datagrams: u64 = 0,
    octets_crc32: u32 = 0,
    requests: u64 = 0,
    content_len: u64 = 0,
    /// Entries each endpoint's QPACK encoder inserted (RFC 9204 §3.2).
    inserts: u64 = 0,
    /// Bytes of h3's own streams dropped once the peer acknowledged them (decision 78).
    acknowledged_dropped: u64 = 0,
    /// Bytes of qlog both endpoints wrote, their digest, and the events the check of each record
    /// read back, which are zero unless the run logs.
    qlog_len: u64 = 0,
    qlog_crc32: u32 = 0,
    qlog_events: u64 = 0,
};

pub const Census = struct {
    seeds: u64 = 0,
    datagrams: u64 = 0,
    requests: u64 = 0,
    content_len: u64 = 0,
    inserts: u64 = 0,
    acknowledged_dropped: u64 = 0,
    dropped: u64 = 0,
    crc32: std.hash.Crc32 = .init(),
    /// Bytes of qlog the endpoints wrote, the digest of every record, and the events read back,
    /// which stay out of `crc32`, so a run with logs and one without must agree on it.
    qlog_len: u64 = 0,
    qlog_crc32: std.hash.Crc32 = .init(),
    qlog_events: u64 = 0,

    fn count(census: *Census, storage: *const Storage, result: Result) void {
        census.seeds += 1;
        census.datagrams += result.datagrams;
        census.requests += result.requests;
        census.content_len += result.content_len;
        census.inserts += result.inserts;
        census.acknowledged_dropped += result.acknowledged_dropped;
        census.dropped += storage.network.census.dropped;
        var octets: [@sizeOf(u32)]u8 = undefined;
        std.mem.writeInt(u32, &octets, result.octets_crc32, .big);
        census.crc32.update(&octets);
        census.qlog_len += result.qlog_len;
        census.qlog_events += result.qlog_events;
        std.mem.writeInt(u32, &octets, result.qlog_crc32, .big);
        census.qlog_crc32.update(&octets);
    }
};

/// The instant a run starts, and the longest step it takes when nothing is due sooner.
const start_ns: u64 = 1_000_000;
const idle_step_ns: u64 = 10_000_000;

/// Runs one seed twice and returns the first run's counts.
pub fn run_seed(storage: *Storage, seed: u64) Violation!Result {
    const first = try run_once(storage, seed);
    const second = try run_once(storage, seed);
    if (first.octets_crc32 != second.octets_crc32 or first.datagrams != second.datagrams) return error.ReplayDiverged;
    return first;
}

fn run_once(storage: *Storage, seed: u64) Violation!Result {
    var random = Random.init(seed);
    storage.plan.draw(&random, storage.shape);
    storage.network.init(seed, .{
        .drop = @intCast(random.below(constants.h3_check_drop_max + 1)),
        .duplicate = @intCast(random.below(constants.h3_check_duplicate_max + 1)),
    });
    for (std.enums.values(Side)) |side| {
        const role: quic.connection.Role = if (side == .client) .client else .server;
        storage.endpoints[@intFromEnum(side)].init(role, &storage.plan, start_ns, log_of(storage, side, role));
    }
    var run: Run = .{ .storage = storage, .now_ns = start_ns, .digest = .init(), .qlog_digest = .init() };
    // Bounded by a named limit.
    for (0..constants.h3_check_steps_max) |_| {
        try run.step();
        if (run.endpoint(.client).finished()) break;
    } else return error.StepsExhausted;
    // Bounded by a named limit.
    for (0..constants.h3_check_settle_steps_max) |_| {
        if (settled(storage)) return run.finish();
        try run.step();
    }
    return error.Unsettled;
}

/// `side`'s qlog, started afresh, when the run logs (decision 102), and null when it does not.
fn log_of(storage: *Storage, side: Side, role: quic.connection.Role) ?*quic.qlog.Log {
    if (!storage.logged) return null;
    const at = @intFromEnum(side);
    quic_endpoint.start_log(&storage.logs[at], storage.log_buffers[at][0..storage.log_len], role, &quic_endpoint.h3_schemas, start_ns);
    return &storage.logs[at];
}

const Run = struct {
    storage: *Storage,
    now_ns: u64,
    digest: std.hash.Crc32,
    datagrams: u64 = 0,
    /// The digest of every qlog record the run took, and their bytes.
    qlog_digest: std.hash.Crc32,
    qlog_len: u64 = 0,
    /// Each endpoint's records read back so far.
    records: [Side.count]qlog_records.Records = @splat(.{}),

    fn endpoint(run: *Run, side: Side) *h3_endpoint.Endpoint {
        return &run.storage.endpoints[@intFromEnum(side)];
    }

    /// One step: deliver, fire deadlines, let each caller act, send, and move time on.
    fn step(run: *Run) Violation!void {
        for (std.enums.values(Side)) |side| try run.deliver(side);
        for (std.enums.values(Side)) |side| try run.endpoint(side).transport.on_instant(run.now_ns);
        for (std.enums.values(Side)) |side| try run.endpoint(side).step(run.now_ns);
        for (std.enums.values(Side)) |side| try run.send_datagrams(side);
        for (std.enums.values(Side)) |side| try run.take_log(side);
        run.now_ns = run.next_instant();
    }

    /// Takes the records `side` logged this step, as a caller that writes them to a file does
    /// (decision 102). Every event of the step must have fit.
    fn take_log(run: *Run, side: Side) Violation!void {
        if (!run.storage.logged) return;
        const log = &run.storage.logs[@intFromEnum(side)];
        if (log.dropped > 0) return error.QlogEventDropped;
        try run.records[@intFromEnum(side)].check(log.bytes(), &run.storage.record_storage);
        run.qlog_len += log.bytes().len;
        run.qlog_digest.update(log.bytes());
        log.clear();
    }

    fn deliver(run: *Run, side: Side) Violation!void {
        const held = run.endpoint(side);
        // Bounded by the network's own slot count, which is a named limit.
        for (0..constants.network_in_flight_max) |_| {
            const delivery = run.storage.network.receive(run.now_ns, side) orelse return;
            try held.transport.receive(delivery.octets, delivery.ecn, delivery.from_address, run.now_ns);
        }
    }

    fn send_datagrams(run: *Run, side: Side) Violation!void {
        const held = run.endpoint(side);
        // Bounded by a named limit: the congestion window stops a sender long before it.
        for (0..constants.h3_check_sends_per_step_max) |_| {
            const sent = try held.transport.send(run.now_ns) orelse return;
            const octets = held.transport.output[0..sent.len];
            run.digest.update(octets);
            run.datagrams += 1;
            const to = quic_endpoint.network_address(sent.to);
            if (run.storage.network.send_to(run.now_ns, side, octets, quic_endpoint.network_ecn(sent.ecn), to) == .no_slot) return error.NetworkFull;
        }
        return error.SendsExhausted;
    }

    fn next_instant(run: *Run) u64 {
        var at_ns: u64 = run.now_ns +| idle_step_ns;
        if (run.storage.network.next_arrival_ns()) |arrival_ns| at_ns = @min(at_ns, arrival_ns);
        for (&run.storage.endpoints) |*held| {
            if (held.transport.next_deadline_ns()) |deadline_ns| at_ns = @min(at_ns, deadline_ns);
        }
        return @max(at_ns, run.now_ns +| 1);
    }

    fn finish(run: *Run) Violation!Result {
        var result: Result = .{
            .datagrams = run.datagrams,
            .octets_crc32 = run.digest.final(),
            .requests = run.storage.plan.len,
            .qlog_len = run.qlog_len,
            .qlog_crc32 = run.qlog_digest.final(),
        };
        // Bounded by the two sides.
        for (run.records) |held| result.qlog_events += held.events;
        for (&run.storage.endpoints) |*held| {
            const local = &held.h3.local;
            result.inserts += held.h3.encoder.table.insert_count();
            result.acknowledged_dropped += local.control.start_offset + local.encoder.start_offset + local.decoder.start_offset;
        }
        for (run.storage.plan.exchanges[0..run.storage.plan.len]) |exchange| {
            result.content_len += exchange.request.content_len + exchange.response.content_len;
        }
        return result;
    }
};

/// Whether both endpoints have settled: no request stream holds a slot, no field section waits on
/// the dynamic table, no decoder has an instruction to send, and every insert is acknowledged.
fn settled(storage: *const Storage) bool {
    for (&storage.endpoints) |*held| {
        const connection = &held.h3;
        for (connection.requests.slots) |slot| {
            if (slot != null) return false;
        }
        if (connection.decoder.blocked_len != 0 or connection.decoder.instructions_due()) return false;
        if (connection.encoder.state.known_received != connection.encoder.table.insert_count()) return false;
    }
    return true;
}

/// Runs seeds `[0, seeds)` in order. On a violation, `failed_seed` names the seed.
pub fn run_check(storage: *Storage, seeds: u64, census: *Census, failed_seed: *?u64) Violation!void {
    for (0..seeds) |seed| {
        failed_seed.* = seed;
        census.count(storage, try run_seed(storage, seed));
    }
    failed_seed.* = null;
    assert(census.seeds == seeds);
}

const testing = std.testing;

/// The storage the check test runs in, placed outside any stack frame.
var test_storage: Storage align(@alignOf(Storage)) = undefined;

test "h3 check: every seed's exchanges arrive as planned over a lossy network, and replay" {
    test_storage.shape = .normal;
    test_storage.logged = false;
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_check(&test_storage, constants.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("h3 check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // The seeds used the dynamic table and lost datagrams, so the check proved both.
    try testing.expect(census.inserts > 0);
    try testing.expect(census.dropped > 0);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}

test "h3 long check: long connections outgrow h3's own buffers, which drop what was acknowledged" {
    test_storage.shape = .long;
    test_storage.logged = false;
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_check(&test_storage, constants.h3_long_check_seeds, &census, &failed_seed) catch |failure| {
        std.debug.print("h3 long check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // Decision 78 ran: h3 dropped bytes of its own streams once the peer acknowledged them.
    try testing.expect(census.acknowledged_dropped > 0);
    try testing.expect(census.dropped > 0);
    try testing.expectEqual(long_census_crc32_expected, census.crc32.final());
}

test "decision 102: the h3 check gives the same census when both endpoints write a qlog" {
    test_storage.shape = .normal;
    var census: [2]Census = .{ .{}, .{} };
    test_storage.log_len = constants.quic_qlog_len;
    // Without logs, then with them.
    for ([_]bool{ false, true }, &census) |logged, *held| {
        test_storage.logged = logged;
        var failed_seed: ?u64 = null;
        run_check(&test_storage, constants.h3_qlog_check_seeds, held, &failed_seed) catch |failure| {
            std.debug.print("h3 check with qlog {}: seed 0x{x} failed: {t}\n", .{ logged, failed_seed.?, failure });
            return failure;
        };
    }
    // The digest folds in every datagram's bytes, so the same digest is the same datagrams.
    try testing.expectEqual(census[0].crc32.final(), census[1].crc32.final());
    // A seed replays its logs byte for byte (invariant 5).
    try testing.expectEqual(qlog_census_len_expected, census[1].qlog_len);
    try testing.expectEqual(qlog_census_crc32_expected, census[1].qlog_crc32.final());
    // Every record read back, which the check of each proves it read (`qlog_records.zig`).
    try testing.expectEqual(qlog_census_events_expected, census[1].qlog_events);
}

test "decision 102: an event that does not fit in a step's log is reported" {
    test_storage.shape = .normal;
    test_storage.logged = true;
    test_storage.log_len = quic.qlog.constants.limits.log_len_min;
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    try testing.expectError(error.QlogEventDropped, run_check(&test_storage, 1, &census, &failed_seed));
}
