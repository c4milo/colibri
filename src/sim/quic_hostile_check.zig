//! The QUIC hostile check (decision 187): one colibri QUIC connection, and a driver that is both
//! its peer and its program. The h2 hostile check (`h2_hostile_check.zig`) is the same check of
//! an h2 connection.
//!
//! A connection's life starts with an honest handshake against a second colibri endpoint. From
//! then on a step is a datagram of the peer (`quic_hostile_peer.zig`), whose packets the driver
//! seals itself, or a call of the program (`quic_hostile_program.zig`), or a burst of one. The
//! program of one seed in `stalled_one_in` calls no `send`. The peer of one seed in
//! `honest_one_in` sends no false value. A connection that closed or failed takes
//! `after_close_steps` more steps, and then a new one starts.
//!
//! The check requires that each call returns: assertions stay on, so a halt stops the run. It
//! requires what `quic_hostile_world.zig` names of each `receive`, `send`, `read` and `peek`.
//! And each seed runs twice and must do the same (invariant 6). The census counts what the seeds
//! reached, and its test pins it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const quic_hostile_world = @import("quic_hostile_world.zig");
const quic_hostile_peer = @import("quic_hostile_peer.zig");
const quic_hostile_program = @import("quic_hostile_program.zig");

const Random = sim.Random;
const limits = sim.constants.quic_hostile;
const World = quic_hostile_world.World;
const Plan = quic_hostile_world.Plan;
const Shape = quic_hostile_world.Shape;
const Counts = quic_hostile_world.Counts;

pub const Violation = quic_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// connection, a frame of the driver or a draw changes.
pub const census_crc32_expected: u32 = 0x574dc067;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

const peer_kinds = std.meta.fields(quic_hostile_peer.Kind).len;
const program_kinds = std.meta.fields(quic_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;
const roles = std.meta.fields(quic.connection.Role).len;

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

/// The plan of a seed: the role of its connection, and its shape.
pub fn plan_of(random: *Random) Plan {
    const role: quic.connection.Role = @enumFromInt(random.below(roles));
    var shape: Shape = .busy;
    if (random.below(limits.stalled_one_in) == 0) shape = .stalled;
    if (random.below(limits.honest_one_in) == 0) shape = .honest;
    return .{ .role = role, .shape = shape };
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
            record.peer[@intFromEnum(try quic_hostile_peer.step(world))] += 1;
        } else {
            record.program[@intFromEnum(try quic_hostile_program.step(world))] += 1;
        }
        try after_step(world);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    return record;
}

/// Counts a connection that closed or failed, and starts a new one once it took its steps
/// (decision 187 ruling 2).
fn after_step(world: *World) Violation!void {
    if (!world.ended()) return;
    world.counts.ends += @intFromBool(world.ended_steps == 0);
    world.ended_steps += 1;
    if (world.ended_steps <= limits.after_close_steps) return;
    try world.start_life();
}

pub const Census = struct {
    seeds: u64 = 0,
    shapes: [shapes]u64 = @splat(0),
    roles: [roles]u64 = @splat(0),
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.roles[@intFromEnum(result.plan.role)] += 1;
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

test "QUIC hostile check: each call returns whatever the peer and the program do, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("QUIC hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // Every shape, every role, every frame and every call occurs, and connections end and go on.
    for (census.shapes) |seeds| try testing.expect(seeds > 0);
    for (census.roles) |seeds| try testing.expect(seeds > 0);
    for (census.peer) |steps| try testing.expect(steps > 0);
    for (census.program) |steps| try testing.expect(steps > 0);
    const counts = census.counts;
    try testing.expect(counts.ends > 0 and counts.lives > counts.ends and counts.handshakes > 0);
    try testing.expect(counts.receive_errors > 0 and counts.packets_processed > 0);
    try testing.expect(counts.datagrams_sent > 0 and counts.send_errors > 0);
    try testing.expect(counts.calls_refused > 0 and counts.calls > counts.calls_refused);
    try testing.expect(counts.moves > 0 and counts.tables_filled > 0);
    try testing.expect(counts.octets_read > 0 and counts.resets_read > 0 and counts.after_reset_calls > 0);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}
