//! The pool secure hostile check (decision 187): one `client.ConnectionPool` over TLS, with TCP
//! and QUIC, and a driver that is both its servers and its program. The pool hostile check
//! (`pool_hostile_check.zig`) calls a pool with TCP alone, in cleartext. This one calls the
//! paths that check leaves out: h11 and h2 over TLS, chosen by ALPN, h3 over QUIC, and the
//! pool's choice between TCP and QUIC, with the fallback delay, HTTPS records, Alt-Svc and
//! session tickets.
//!
//! A step is a step of one TCP server (`pool_secure_hostile_tcp.zig`), a step of the QUIC
//! server (`pool_secure_hostile_quic.zig`), or a call of the program
//! (`pool_secure_hostile_program.zig`). Each life of the pool draws its protocols, the transport
//! it prefers and its timeouts. A life whose protocols are h11 alone takes the websocket
//! upgrade, and its tunnel runs under TLS (decision 191). Once the pool reported `closed`, or a
//! while after `shutdown`, a new pool starts in the same storage.
//!
//! The check requires that each call returns: assertions stay on, so a halt stops the run. It
//! requires what `pool_secure_hostile_events.zig` names of each event, and of each call that no
//! write passes its space, that no `receive` consumes past its input, and that each refusal is
//! the one its documentation states. A seed of the `honest` shape sends no false value, closes
//! nothing and passes no deadline. There each handshake completes, each record the pool wrote
//! opens at its server, and each exchange a server answered ends with that response, byte for
//! byte. Each seed runs twice and must do the same (invariant 6). The census counts what the
//! seeds reached, and its test pins it.
//!
//! The pool's TLS is chapulin's, so each server holds a real session and no server forges a
//! record or a packet under keys it lacks. The check leaves out content codings, key updates,
//! connection migration, version negotiation, Retry and 0-RTT.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");
const pool_secure_hostile_tcp = @import("pool_secure_hostile_tcp.zig");
const pool_secure_hostile_quic = @import("pool_secure_hostile_quic.zig");
const pool_secure_hostile_program = @import("pool_secure_hostile_program.zig");

const Random = sim.Random;
const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;
const World = pool_secure_hostile_world.World;
const Plan = pool_secure_hostile_world.Plan;
const Shape = pool_secure_hostile_world.Shape;
const Paths = pool_secure_hostile_world.Paths;
const Counts = pool_secure_hostile_world.Counts;

pub const Violation = pool_secure_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// pool, a connection, a TLS session, a writer or a draw changes, and is committed with the new
/// value after both build modes agree.
pub const census_crc32_expected: u32 = 0xaa8f066d;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

const tcp_kinds = std.meta.fields(pool_secure_hostile_tcp.Kind).len;
const quic_kinds = std.meta.fields(pool_secure_hostile_quic.Kind).len;
const program_kinds = std.meta.fields(pool_secure_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;
const paths = std.meta.fields(Paths).len;

/// What one run did.
pub const Record = struct {
    crc32: u32 = 0,
    draws: u64 = 0,
    counts: Counts = .{},
    tcp: [tcp_kinds]u64 = @splat(0),
    quic: [quic_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
};

/// One seed's plan and what its run did.
pub const Result = struct {
    plan: Plan,
    record: Record,
};

/// The plan of a seed: its shape, and the transports of its lives.
pub fn plan_of(random: *Random) Plan {
    var shape: Shape = .hostile;
    if (random.below(limits.timed_one_in) == 0) shape = .timed;
    if (random.below(limits.honest_one_in) == 0) shape = .honest;
    return .{ .shape = shape, .paths = @enumFromInt(random.below(paths)) };
}

pub fn run_seed(storage: *Storage, seed: u64) Violation!Result {
    var random = Random.init(seed);
    const plan = plan_of(&random);
    const first = try run_once(&storage.world, plan, random, seed);
    const second = try run_once(&storage.world, plan, random, seed);
    if (!std.meta.eql(first, second)) return error.ReplayDiverged;
    return .{ .plan = plan, .record = first };
}

fn run_once(world: *World, plan: Plan, random: Random, seed: u64) Violation!Record {
    var record: Record = .{};
    try world.init(plan, random, seed);
    try world.start_life();
    for (0..secure.steps) |_| {
        world.advance();
        pool_secure_hostile_program.on_time(world);
        try step(world, &record);
        try after_step(world);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    return record;
}

/// One step: of the program for one draw in two, and else of a server of the transport the
/// seed draws among those the life offers.
fn step(world: *World, record: *Record) Violation!void {
    const of_program = world.coin();
    const of_quic = world.coin();
    if (of_program) {
        record.program[@intFromEnum(try pool_secure_hostile_program.step(world))] += 1;
        return;
    }
    const protocols = &world.config.protocols;
    const tcp_offered = protocols.h11 or protocols.h2;
    if (!tcp_offered or (protocols.h3 and of_quic)) {
        record.quic[@intFromEnum(try pool_secure_hostile_quic.step(world))] += 1;
    } else {
        record.tcp[@intFromEnum(try pool_secure_hostile_tcp.step(world))] += 1;
    }
}

/// Starts a new pool once the one before reported `closed` and took `after_closed_steps` more
/// steps, or `after_shutdown_steps` after `shutdown` where an exchange keeps the pool from its
/// end (decision 187 ruling 2), or once the QUIC server holds no space for one more response.
fn after_step(world: *World) Violation!void {
    if (world.quic.spent) {
        world.counts.quic_spent += 1;
        try world.end_life();
        return world.start_life();
    }
    if (!world.shut_down) return;
    world.ending_steps += 1;
    const steps_max: u32 = if (world.closed) limits.after_closed_steps else limits.after_shutdown_steps;
    if (world.ending_steps <= steps_max) return;
    try world.end_life();
    try world.start_life();
}

pub const Census = struct {
    seeds: u64 = 0,
    shapes: [shapes]u64 = @splat(0),
    paths: [paths]u64 = @splat(0),
    counts: Counts = .{},
    tcp: [tcp_kinds]u64 = @splat(0),
    quic: [quic_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.paths[@intFromEnum(result.plan.paths)] += 1;
        census.counts.add(result.record.counts);
        for (&census.tcp, result.record.tcp) |*sum, value| sum.* += value;
        for (&census.quic, result.record.quic) |*sum, value| sum.* += value;
        for (&census.program, result.record.program) |*sum, value| sum.* += value;
        census.crc32.update(std.mem.asBytes(&std.mem.nativeToLittle(u32, result.record.crc32)));
    }
};

/// Runs seeds `[first, end)` in order. `failed_seed` names the seed that runs, so on a violation
/// it names the seed that failed.
pub fn run_range(storage: *Storage, first: u64, end: u64, census: *Census, failed_seed: *?u64) Violation!void {
    assert(first <= end);
    for (first..end) |seed| {
        failed_seed.* = seed;
        census.count(try run_seed(storage, seed));
    }
    failed_seed.* = null;
}

const testing = std.testing;

var test_storage: Storage align(@alignOf(Storage)) = undefined;

test "pool secure hostile check: a long header packet in a small space carries its Length, in the seed that found it" {
    _ = run_seed(&test_storage, secure.seed_length_in_small_space) catch |failure| {
        std.debug.print("pool secure hostile check: seed 0x{x} failed: {t}\n", .{ secure.seed_length_in_small_space, failure });
        return failure;
    };
}

test "pool secure hostile check: each call returns whatever the servers and the program do, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, secure.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("pool secure hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // Every shape, every set of paths, every step of a server and every call occurs.
    for (census.shapes) |seeds| try testing.expect(seeds > 0);
    for (census.paths) |seeds| try testing.expect(seeds > 0);
    for (census.tcp) |steps| try testing.expect(steps > 0);
    for (census.quic) |steps| try testing.expect(steps > 0);
    for (census.program) |steps| try testing.expect(steps > 0);
    try expect_exchanges(&census.counts);
    try expect_secure(&census.counts);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}

/// Connections open, are refused and are cut, pools close, and exchanges end each way.
fn expect_exchanges(counts: *const Counts) !void {
    try testing.expect(counts.opens > 0 and counts.connects_refused > 0 and counts.connected > 0);
    try testing.expect(counts.closes > 0 and counts.cut > 0 and counts.recycled > 0);
    try testing.expect(counts.closed > 0 and counts.lives > counts.closed);
    try testing.expect(counts.requests > 0 and counts.requests_full > 0 and counts.requests_refused > 0);
    try testing.expect(counts.pieces > 0 and counts.pieces_taken > 0 and counts.headers > 0 and counts.bodies > 0);
    try testing.expect(counts.responses > 0 and counts.failures > 0 and counts.cancelled > 0);
    try testing.expect(counts.calls_refused > 0 and counts.calls > counts.calls_refused);
    try testing.expect(counts.stale_calls > 0 and counts.bytes_out > 0 and counts.false_values > 0);
    // A pool that speaks h11 alone takes upgrades, a piece waits for its tunnel, and tunnels
    // open, carry bytes each way and end whole.
    try testing.expect(counts.upgrades > 0 and counts.tunnels > 0 and counts.tunnel_waits > 0);
    try testing.expect(counts.tunnel_pieces > 0 and counts.tunnel_writes > 0 and counts.tunnel_bodies > 0);
    try testing.expect(counts.tunnels_ended > 0);
    // Decision 208: the pool names the connections whose piece the program holds.
    try testing.expect(counts.pieces_held > 0);
}

/// Handshakes complete, stall and fail over TCP and over QUIC, each version is selected, both
/// transports open at once, sessions resume, and each server does each harm.
fn expect_secure(counts: *const Counts) !void {
    try testing.expect(counts.handshakes > 0 and counts.handshakes_failed > 0 and counts.handshakes_stalled > 0);
    try testing.expect(counts.connected_h11 > 0 and counts.connected_h2 > 0 and counts.connected_h3 > 0);
    try testing.expect(counts.tickets > 0 and counts.resumes_offered > 0 and counts.resumed > 0);
    try testing.expect(counts.starts_refused > 0 and counts.init_refused > 0);
    try testing.expect(counts.records_sealed > 0 and counts.records_opened > 0 and counts.records_refused > 0);
    try testing.expect(counts.close_notifies > 0 and counts.alerts > 0 and counts.wire_damaged > 0);
    try testing.expect(counts.quic_opens > 0 and counts.races > 0 and counts.alternatives > 0);
    try testing.expect(counts.quic_handshakes > 0 and counts.quic_replies > 0 and counts.datagrams_false > 0);
    try testing.expect(counts.datagrams_out > 0 and counts.datagrams_in > 0);
    try testing.expect(counts.quic_resets > 0 and counts.quic_closes > 0 and counts.goaways > 0);
}
