//! The h3 hostile check (design §8 step 107, decision 187): one colibri endpoint, a QUIC
//! connection with an h3 connection over it, and a driver that is both its peer and its program.
//! The h2 hostile check (`h2_hostile_check.zig`) found halts that needed a peer whose well-formed
//! frames carry false values, or a program whose order of calls no check ran. This check draws
//! both from one seed for h3.
//!
//! A step is a step of the peer (`h3_hostile_peer.zig`) or a call of the program
//! (`h3_hostile_program.zig`), or a burst of one. The program of one seed in `stalled_one_in` sends
//! none of colibri's datagrams once the handshake is complete, and the peer of one in
//! `peer_deaf_one_in` reads no stream. A connection that failed or closed takes
//! `after_failure_steps` more steps, and then a new one starts.
//!
//! The check requires that each call returns: assertions stay on, so a halt stops the run. It
//! requires what `h3_hostile_world.zig` names of each `receive` and each write. And each seed runs
//! twice and must do the same (invariant 5). The census counts what the seeds reached, and its
//! test pins it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h3_hostile_world = @import("h3_hostile_world.zig");
const h3_hostile_peer = @import("h3_hostile_peer.zig");
const h3_hostile_program = @import("h3_hostile_program.zig");

const Random = sim.Random;
const limits = sim.constants.h3_hostile;
const World = h3_hostile_world.World;
const Plan = h3_hostile_world.Plan;
const Role = h3_hostile_world.Role;
const Shape = h3_hostile_world.Shape;
const Counts = h3_hostile_world.Counts;

pub const Violation = h3_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// connection, a writer or a draw changes, and is committed with the new value after both build
/// modes agree.
pub const census_crc32_expected: u32 = 0xa9819fc1;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

const peer_kinds = std.meta.fields(h3_hostile_peer.Kind).len;
const program_kinds = std.meta.fields(h3_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;
const roles = std.meta.fields(Role).len;

/// What one run did.
pub const Record = struct {
    crc32: u32 = 0,
    draws: u64 = 0,
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    failure_codes: [h3_hostile_world.failure_codes_len]u64 = @splat(0),
};

/// One seed's plan and what its run did.
pub const Result = struct {
    plan: Plan,
    record: Record,
};

/// The plan of a seed: the end colibri is, and its shape.
pub fn plan_of(random: *Random) Plan {
    const role: Role = @enumFromInt(random.below(roles));
    var shape: Shape = .busy;
    if (random.below(limits.stalled_one_in) == 0) shape = .stalled;
    if (random.below(limits.peer_deaf_one_in) == 0) shape = .deaf;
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
    try start_life(world);
    for (0..limits.steps) |_| {
        try world.advance();
        if (world.coin()) {
            record.peer[@intFromEnum(try h3_hostile_peer.step(world))] += 1;
        } else {
            record.program[@intFromEnum(try h3_hostile_program.step(world))] += 1;
        }
        try after_step(world);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    record.failure_codes = world.failure_codes;
    return record;
}

/// Starts a connection, with what an honest peer and an honest program each do first.
fn start_life(world: *World) Violation!void {
    try world.start_life();
    try h3_hostile_peer.preface(world);
    try h3_hostile_program.first(world);
}

/// Has the peer close a connection that took `life_steps_max` steps, and starts a new
/// connection once the one that failed or closed took its steps (decision 187 ruling 2).
fn after_step(world: *World) Violation!void {
    world.life_steps += 1;
    if (world.life_steps == limits.life_steps_max) h3_hostile_peer.close_honest(world);
    if (!world.over()) return;
    world.count_over();
    world.over_steps += 1;
    if (world.over_steps <= limits.after_failure_steps) return;
    try start_life(world);
}

pub const Census = struct {
    seeds: u64 = 0,
    roles: [roles]u64 = @splat(0),
    shapes: [shapes]u64 = @splat(0),
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    failure_codes: [h3_hostile_world.failure_codes_len]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.roles[@intFromEnum(result.plan.role)] += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.counts.add(result.record.counts);
        for (&census.peer, result.record.peer) |*sum, value| sum.* += value;
        for (&census.program, result.record.program) |*sum, value| sum.* += value;
        for (&census.failure_codes, result.record.failure_codes) |*sum, value| sum.* += value;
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

test "h3 hostile check: the peer keeps a slot for each stream colibri may open, in the seed that found it" {
    _ = run_seed(&test_storage, limits.seed_peer_table_full) catch |failure| {
        std.debug.print("h3 hostile check: seed 0x{x} failed: {t}\n", .{ limits.seed_peer_table_full, failure });
        return failure;
    };
}

test "h3 hostile check: each call returns whatever the peer and the program do, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("h3 hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // Every role, every shape, every step of the peer and every call occurs, and connections
    // fail, close and go on.
    for (census.roles) |seeds| try testing.expect(seeds > 0);
    for (census.shapes) |seeds| try testing.expect(seeds > 0);
    for (census.peer) |steps| try testing.expect(steps > 0);
    for (census.program) |steps| try testing.expect(steps > 0);
    try testing.expect(census.counts.failures > 0 and census.counts.closes > 0);
    try testing.expect(census.counts.lives > census.counts.failures + census.counts.closes);
    try testing.expect(census.counts.events > 0 and census.counts.datagrams > 0);
    try testing.expect(census.counts.heads > 0 and census.counts.contents > 0);
    try testing.expect(census.counts.holds > 0 and census.counts.released > 0);
    try testing.expect(census.counts.calls_refused > 0 and census.counts.calls > census.counts.calls_refused);
    try testing.expect(census.counts.peer_refused > 0 and census.counts.peer_writes > census.counts.peer_refused);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}
