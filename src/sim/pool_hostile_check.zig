//! The pool hostile check (decision 187): one `client.ConnectionPool` with TCP alone, in
//! cleartext, and a driver that is both its servers and its program. The h2, QUIC, h3 and h11
//! hostile checks each call one connection, and the engine hostile check calls a server's
//! engine. This one calls the pool that holds a client's connections: its TCP slots, which a
//! later connection takes again while the program holds the handle of the one before, its
//! table of exchanges, its h11 drops and its shutdown.
//!
//! A step is a step of one server (`pool_hostile_peer.zig`) or a call of the program
//! (`pool_hostile_program.zig`). Each life of the pool speaks h11 or h2 (decision 117). A life
//! that speaks h11 takes the websocket upgrade, which its server answers with a 101 at one
//! draw in two, and the two then pass the bytes of a tunnel (decision 191). Once the pool
//! reported `closed`, or a while after `shutdown`, a new pool starts in the same storage.
//!
//! The check requires that each call returns: assertions stay on, so a halt stops the run. It
//! requires what `pool_hostile_events.zig` names of each event, and of each call that no write
//! passes its space, that no `receive` consumes past its input, and that each refusal is the
//! one its documentation states. A seed of the `honest` shape sends no false value, closes
//! nothing and passes no deadline, and there each exchange a server answered ends with that
//! response, byte for byte. Each seed runs twice and must do the same (invariant 6). The census
//! counts what the seeds reached, and its test pins it.
//!
//! The check leaves out TLS, QUIC, h3 and content codings. Its servers parse no byte the pool
//! writes: they read which requests it sent from the pool's own fields.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_hostile_peer = @import("pool_hostile_peer.zig");
const pool_hostile_program = @import("pool_hostile_program.zig");

const Random = sim.Random;
const limits = sim.constants.pool_hostile;
const World = pool_hostile_world.World;
const Plan = pool_hostile_world.Plan;
const Shape = pool_hostile_world.Shape;
const Mix = pool_hostile_world.Mix;
const Counts = pool_hostile_world.Counts;

pub const Violation = pool_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// pool, a connection, a writer or a draw changes, and is committed with the new value after
/// both build modes agree.
pub const census_crc32_expected: u32 = 0x0aef437e;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

const peer_kinds = std.meta.fields(pool_hostile_peer.Kind).len;
const program_kinds = std.meta.fields(pool_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;
const mixes = std.meta.fields(Mix).len;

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

/// The plan of a seed: its shape, and the protocols of its lives.
pub fn plan_of(random: *Random) Plan {
    var shape: Shape = .hostile;
    if (random.below(limits.timed_one_in) == 0) shape = .timed;
    if (random.below(limits.honest_one_in) == 0) shape = .honest;
    const mix: Mix = @enumFromInt(random.below(limits.mixes));
    return .{ .shape = shape, .mix = mix };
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
            record.peer[@intFromEnum(try pool_hostile_peer.step(world))] += 1;
        } else {
            record.program[@intFromEnum(try pool_hostile_program.step(world))] += 1;
        }
        try after_step(world);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    return record;
}

/// Starts a new pool once the one before reported `closed` and took `after_closed_steps` more
/// steps, or `after_shutdown_steps` after `shutdown` where an exchange keeps the pool from its
/// end (decision 187 ruling 2).
fn after_step(world: *World) Violation!void {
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
    mixes: [mixes]u64 = @splat(0),
    counts: Counts = .{},
    peer: [peer_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.mixes[@intFromEnum(result.plan.mix)] += 1;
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

test "pool hostile check: a status under 100 is a final status, in the seeds that found it" {
    for (limits.status_under_100_seeds) |seed| {
        _ = run_seed(&test_storage, seed) catch |failure| {
            std.debug.print("pool hostile check: seed 0x{x} failed: {t}\n", .{ seed, failure });
            return failure;
        };
    }
}

test "pool hostile check: a request that waits behind an upgrade keeps its empty piece, in the seed that found it" {
    const seed = limits.seed_empty_piece_behind_upgrade;
    _ = run_seed(&test_storage, seed) catch |failure| {
        std.debug.print("pool hostile check: seed 0x{x} failed: {t}\n", .{ seed, failure });
        return failure;
    };
}

test "pool hostile check: a request behind two upgrades is answered, in the seed that found it" {
    const seed = limits.seed_request_behind_two_upgrades;
    _ = run_seed(&test_storage, seed) catch |failure| {
        std.debug.print("pool hostile check: seed 0x{x} failed: {t}\n", .{ seed, failure });
        return failure;
    };
}

test "pool hostile check: each call returns whatever the servers and the program do, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("pool hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    const counts = &census.counts;
    // Every shape, every mix, every step of a server and every call occurs.
    for (census.shapes) |seeds| try testing.expect(seeds > 0);
    for (census.mixes) |seeds| try testing.expect(seeds > 0);
    for (census.peer) |steps| try testing.expect(steps > 0);
    for (census.program) |steps| try testing.expect(steps > 0);
    // Connections open, are refused, close and are cut, slots take a later one, and pools close.
    try testing.expect(counts.opens > 0 and counts.connects_refused > 0 and counts.connected > 0);
    try testing.expect(counts.closes > 0 and counts.cut > 0 and counts.recycled > 0);
    try testing.expect(counts.closed > 0 and counts.lives > counts.closed);
    // Exchanges start, are refused, stream both bodies, and end with a response and without.
    try testing.expect(counts.requests > 0 and counts.requests_full > 0 and counts.requests_refused > 0);
    try testing.expect(counts.pieces > 0 and counts.pieces_taken > 0 and counts.headers > 0 and counts.bodies > 0);
    try testing.expect(counts.responses > 0 and counts.failures > 0 and counts.cancelled > 0);
    try testing.expect(counts.calls_refused > 0 and counts.calls > counts.calls_refused);
    try testing.expect(counts.stale_calls > 0 and counts.bytes_out > 0 and counts.false_values > 0);
    try expect_tunnels(counts);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}

/// The pool takes upgrades, a piece waits for its tunnel, and tunnels open, carry bytes each
/// way and end whole.
fn expect_tunnels(counts: *const Counts) !void {
    try testing.expect(counts.upgrades > 0 and counts.tunnels > 0 and counts.tunnel_waits > 0);
    try testing.expect(counts.tunnel_pieces > 0 and counts.tunnel_writes > 0 and counts.tunnel_bodies > 0);
    try testing.expect(counts.tunnels_ended > 0);
    // Decision 208: the pool names the connections whose piece the program holds.
    try testing.expect(counts.pieces_held > 0);
}
