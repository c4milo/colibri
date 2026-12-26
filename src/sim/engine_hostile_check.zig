//! The engine hostile check (decision 187): one `server.Engine` of several TCP slots in
//! cleartext, and a driver that is both its peers and its program. The h2, QUIC and h3 hostile
//! checks each call one connection. This one calls the engine that holds the connections: its
//! slots, which a later connection takes again while the program holds the handle and the ids
//! of the one before, its table of requests, its deadlines, and its shutdown.
//!
//! A step is a write or a close of one peer (`engine_hostile_peer.zig`) or a call of the
//! program (`engine_hostile_program.zig`). Peers speak h11 and h2, which the engine tells apart
//! by a connection's first bytes (decision 117). Once the engine reported `closed`, or a while
//! after `shutdown`, a new engine starts in the same storage.
//!
//! The check requires that each call returns: assertions stay on, so a halt stops the run. It
//! requires what `engine_hostile_world.zig` names of each call and each event: no call writes
//! past its space, and no event names a request or a connection the program was told ended. A
//! seed of the `honest` shape sends no false value, closes nothing early and passes no deadline,
//! and there a connection the engine fails is a violation. Each seed runs twice and must do the
//! same (invariant 6). The census counts what the seeds reached, and its test pins it.
//!
//! The check leaves out TLS, QUIC and h3, and it reads no byte the engine writes: a peer acts
//! on what it sent alone.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_hostile_peer = @import("engine_hostile_peer.zig");
const engine_hostile_program = @import("engine_hostile_program.zig");

const Random = sim.Random;
const limits = sim.constants.engine_hostile;
const World = engine_hostile_world.World;
const Plan = engine_hostile_world.Plan;
const Shape = engine_hostile_world.Shape;
const Counts = engine_hostile_world.Counts;

pub const Violation = engine_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// engine, a connection, a writer or a draw changes, and is committed with the new value after
/// both build modes agree.
pub const census_crc32_expected: u32 = 0x10aac18b;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

const peer_kinds = std.meta.fields(engine_hostile_peer.Kind).len;
const program_kinds = std.meta.fields(engine_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;

/// What one run did.
pub const Record = struct {
    crc32: u32 = 0,
    draws: u64 = 0,
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
};

/// One seed's plan and what its run did.
pub const Result = struct {
    plan: Plan,
    record: Record,
};

/// The plan of `seed`: its shape.
pub fn plan_of(random: *Random) Plan {
    var shape: Shape = .hostile;
    if (random.below(limits.timed_one_in) == 0) shape = .timed;
    if (random.below(limits.honest_one_in) == 0) shape = .honest;
    return .{ .shape = shape };
}

pub fn run_seed(storage: *Storage, seed: u64) Violation!Result {
    var random = Random.init(seed);
    const plan = plan_of(&random);
    const first = try run_once(&storage.world, plan, random);
    const second = try run_once(&storage.world, plan, random);
    if (!std.meta.eql(first, second)) return error.ReplayDiverged;
    return .{ .plan = plan, .record = first };
}

fn run_once(world: *World, plan: Plan, random: Random) Violation!Record {
    var record: Record = .{};
    world.init(plan, random);
    try world.start_life();
    for (0..limits.steps) |_| {
        world.advance();
        if (world.coin()) {
            record.peer[@intFromEnum(try engine_hostile_peer.step(world))] += 1;
        } else {
            record.program[@intFromEnum(try engine_hostile_program.step(world))] += 1;
        }
        try after_step(world);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    return record;
}

/// Starts a new engine once the one before reported `closed` and took `after_closed_steps`
/// more steps, or `after_shutdown_steps` after `shutdown` where a peer keeps a connection from
/// its end (decision 187 ruling 2).
fn after_step(world: *World) Violation!void {
    if (!world.shut_down) return;
    world.ending_steps += 1;
    const steps_max: u32 = if (world.closed) limits.after_closed_steps else limits.after_shutdown_steps;
    if (world.ending_steps <= steps_max) return;
    try world.start_life();
}

pub const Census = struct {
    seeds: u64 = 0,
    shapes: [shapes]u64 = @splat(0),
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.counts.add(result.record.counts);
        for (&census.peer, result.record.peer) |*sum, value| sum.* += value;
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

/// The storage the check test runs in, placed outside any stack frame.
var test_storage: Storage align(@alignOf(Storage)) = undefined;

test "engine hostile check: each call returns whatever the peers and the program do, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("engine hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    const counts = &census.counts;
    // Every shape, every step of a peer and every call occurs.
    for (census.shapes) |seeds| try testing.expect(seeds > 0);
    for (census.peer) |steps| try testing.expect(steps > 0);
    for (census.program) |steps| try testing.expect(steps > 0);
    // Connections end, fail and are cut, slots take a later connection, and engines close.
    try testing.expect(counts.ended > 0 and counts.failed > 0 and counts.cut > 0);
    try testing.expect(counts.recycled > 0 and counts.accepts_refused > 0);
    try testing.expect(counts.closed > 0 and counts.lives > counts.closed);
    // Requests arrive with bodies and trailers, and end sent and cancelled.
    try testing.expect(counts.requests > 0 and counts.bodies > 0 and counts.trailers > 0);
    try testing.expect(counts.sent > 0 and counts.cancelled > 0 and counts.writables > 0);
    try testing.expect(counts.sends > 0 and counts.half_closes > 0 and counts.closes > 0);
    // Decision 191: a 101 opens a tunnel, and the peer's bytes come through it.
    try testing.expect(counts.tunnels > 0 and counts.tunnel_bodies > 0);
    // Decision 192: requests' timers pass.
    try testing.expect(counts.timers > 0);
    // Decision 199: the program's wakes come.
    try testing.expect(counts.wakes > 0);
    try testing.expect(counts.calls_refused > 0 and counts.calls > counts.calls_refused);
    try testing.expect(counts.stale_calls > 0 and counts.bytes_out > 0);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}
