//! The h11 hostile check (decision 187): one colibri h11 connection, and a driver that is both
//! its peer and its program. A peer whose well-formed messages carry false values, and a program
//! whose order of calls no other check runs, are drawn from one seed.
//!
//! A step is a unit of the peer's bytes (`h11_hostile_peer.zig`) or a call of the program
//! (`h11_hostile_program.zig`). A seed is a server's connection or a client's, in cleartext, and
//! has one of three shapes (`h11_hostile_world.Shape`). A connection that failed or closed takes
//! `after_end_steps` more steps, and then a new one starts. So does one that took
//! `life_steps_max` steps.
//!
//! The check requires that each call returns: assertions stay on, so a halt stops the run. It
//! requires what `h11_hostile_world.zig` names of each `receive` and each write, and that
//! `receive` refuses nothing of a peer that sends no false value. And each seed runs twice and
//! must do the same (invariant 6). The census counts what the seeds reached, and its test pins
//! it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h11_hostile_world = @import("h11_hostile_world.zig");
const h11_hostile_peer = @import("h11_hostile_peer.zig");
const h11_hostile_program = @import("h11_hostile_program.zig");

const Random = sim.Random;
const limits = sim.constants.h11_hostile;
const World = h11_hostile_world.World;
const Plan = h11_hostile_world.Plan;
const Shape = h11_hostile_world.Shape;
const Counts = h11_hostile_world.Counts;

pub const Violation = h11_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// connection, a writer or a draw changes, and is committed with the new value after both build
/// modes agree.
pub const census_crc32_expected: u32 = 0xeebcbb2a;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

const peer_kinds = std.meta.fields(h11_hostile_peer.Kind).len;
const program_kinds = std.meta.fields(h11_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;
const failure_kinds = h11_hostile_world.failure_set.len;
const event_kinds = h11_hostile_world.event_kinds;

/// One step in this many is the peer's, and the others are the program's.
const peer_one_in: u64 = 3;

/// What one run did.
pub const Record = struct {
    crc32: u32 = 0,
    draws: u64 = 0,
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    failures: [failure_kinds]u64 = @splat(0),
    events: [event_kinds]u64 = @splat(0),
};

/// One seed's plan and what its run did.
pub const Result = struct {
    plan: Plan,
    record: Record,
};

/// The plan of a seed: its role and its shape.
pub fn plan_of(random: *Random) Plan {
    const role: h11_hostile_world.Role = @enumFromInt(random.below(std.meta.fields(h11_hostile_world.Role).len));
    var shape: Shape = .busy;
    if (random.below(limits.deaf_one_in) == 0) shape = .deaf;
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
    for (0..limits.steps) |_| {
        if (world.one_in(peer_one_in)) {
            record.peer[@intFromEnum(try h11_hostile_peer.step(world))] += 1;
        } else {
            record.program[@intFromEnum(try h11_hostile_program.step(world))] += 1;
        }
        after_step(world);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    record.failures = world.failures;
    record.events = world.events;
    return record;
}

/// Starts a new connection once the one that failed or closed took its steps (decision 187
/// ruling 2), and once a connection took `life_steps_max` steps.
fn after_step(world: *World) void {
    world.life_steps += 1;
    world.ended_steps += @intFromBool(world.ended());
    if (world.ended_steps <= limits.after_end_steps and world.life_steps < limits.life_steps_max) return;
    world.start_life();
}

pub const Census = struct {
    seeds: u64 = 0,
    shapes: [shapes]u64 = @splat(0),
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    failures: [failure_kinds]u64 = @splat(0),
    events: [event_kinds]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.counts.add(result.record.counts);
        for (&census.peer, result.record.peer) |*sum, value| sum.* += value;
        for (&census.program, result.record.program) |*sum, value| sum.* += value;
        for (&census.failures, result.record.failures) |*sum, value| sum.* += value;
        for (&census.events, result.record.events) |*sum, value| sum.* += value;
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

test "h11 hostile check: each call returns whatever the peer and the program do, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("h11 hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // Every shape, every unit, every call and every event occurs, and connections fail and go on.
    for (census.shapes) |seeds| try testing.expect(seeds > 0);
    for (census.peer) |steps| try testing.expect(steps > 0);
    for (census.program) |steps| try testing.expect(steps > 0);
    for (census.events) |events| try testing.expect(events > 0);
    try testing.expect(census.counts.failures > 0 and census.counts.lives > census.counts.failures);
    try testing.expect(census.counts.closes > 0 and census.counts.consumed > 0);
    try testing.expect(census.counts.calls_refused > 0 and census.counts.calls > census.counts.calls_refused);
    // A server's program writes the 101 of the websocket upgrade, and a client reads one
    // (decision 191).
    try testing.expect(census.counts.switches_written > 0 and census.counts.switches_read > 0);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}
