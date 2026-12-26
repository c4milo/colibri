//! The engine secure hostile check (decision 187): one `server.Engine` whose TCP slots serve
//! h11 and h2 over TLS and whose QUIC slots serve h3, and a driver that is both its peers and
//! its program. The engine hostile check (`engine_hostile_check.zig`) calls the same engine in
//! cleartext. This one adds what a secure transport adds: the handshake, records and datagrams
//! cut at any byte, alerts and closes at any step, sessions that resume, QUIC connections that
//! come and go while the program holds the handles of those before, and h3 requests.
//!
//! The engine runs chapulin, and so do the peers (`engine_secure_hostile_session.zig`,
//! `engine_secure_hostile_datagram.zig`): the null providers of `src/sim/` do not fit an engine,
//! which holds its own sessions. Each session draws from a stream of the seed (decision 175).
//!
//! A step is a step of a TCP peer (`engine_secure_hostile_stream.zig`), of a QUIC peer
//! (`engine_secure_hostile_packet.zig`), a call of the program that both transports share
//! (`engine_hostile_program.zig`), or a call that QUIC alone has
//! (`engine_secure_hostile_program.zig`).
//!
//! The check requires what the engine hostile check requires of each call and each event. It
//! also requires that `send_datagram` stays inside its space and names a peer's address, and, in
//! a seed of the `honest` shape, that no peer's TLS session or QUIC connection fails: there the
//! peers read each byte the engine writes. Each seed runs twice and must do the same (invariant
//! 6). The census counts what the seeds reached, and its test pins it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const engine_hostile_check = @import("engine_hostile_check.zig");
const engine_hostile_program = @import("engine_hostile_program.zig");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_secure_hostile_world = @import("engine_secure_hostile_world.zig");
const engine_secure_hostile_stream = @import("engine_secure_hostile_stream.zig");
const engine_secure_hostile_packet = @import("engine_secure_hostile_packet.zig");
const engine_secure_hostile_program = @import("engine_secure_hostile_program.zig");

const Random = sim.Random;
const base = sim.constants.engine_hostile;
const limits = sim.constants.engine_secure_hostile;
const Secure = engine_secure_hostile_world.Secure;
const Plan = engine_hostile_world.Plan;
const Shape = engine_hostile_world.Shape;

pub const Violation = engine_secure_hostile_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// engine, a connection, chapulin, a writer or a draw changes, and is committed with the new
/// value after both build modes agree.
pub const census_crc32_expected: u32 = 0x33aa2028;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    secure: Secure,
};

const stream_kinds = std.meta.fields(engine_secure_hostile_stream.Kind).len;
const packet_kinds = std.meta.fields(engine_secure_hostile_packet.Kind).len;
const program_kinds = std.meta.fields(engine_hostile_program.Kind).len;
const datagram_kinds = std.meta.fields(engine_secure_hostile_program.Kind).len;
const shapes = std.meta.fields(Shape).len;

/// What one run did.
pub const Record = struct {
    crc32: u32 = 0,
    draws: u64 = 0,
    counts: engine_hostile_world.Counts = .{},
    secure: engine_secure_hostile_world.Counts = .{},
    stream: [stream_kinds]u64 = @splat(0),
    packet: [packet_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    datagram: [datagram_kinds]u64 = @splat(0),
};

/// One seed's plan and what its run did.
pub const Result = struct {
    plan: Plan,
    record: Record,
};

pub fn run_seed(storage: *Storage, seed: u64) Violation!Result {
    var random = Random.init(seed);
    const plan = engine_hostile_check.plan_of(&random);
    const first = try run_once(&storage.secure, plan, random);
    const second = try run_once(&storage.secure, plan, random);
    if (!std.meta.eql(first, second)) return error.ReplayDiverged;
    return .{ .plan = plan, .record = first };
}

fn run_once(secure: *Secure, plan: Plan, random: Random) Violation!Record {
    var record: Record = .{};
    try secure.init(plan, random);
    try secure.start_life();
    const world = &secure.world;
    for (0..limits.steps) |_| {
        world.advance();
        try step(secure, &record);
        try after_step(secure);
    }
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.counts = world.counts;
    record.secure = secure.counts;
    return record;
}

const trace = engine_secure_hostile_world.trace;

fn step(secure: *Secure, record: *Record) Violation!void {
    const world = &secure.world;
    var turn = world.random.below(limits.turns);
    if (turn < limits.turn_stream_peer) {
        const kind = try engine_secure_hostile_stream.step(secure);
        if (trace) std.debug.print("tcp peer {t}\n", .{kind});
        record.stream[@intFromEnum(kind)] += 1;
        return;
    }
    turn -= limits.turn_stream_peer;
    if (turn < limits.turn_datagram_peer) {
        const kind = try engine_secure_hostile_packet.step(secure);
        if (trace) std.debug.print("quic peer {t}\n", .{kind});
        record.packet[@intFromEnum(kind)] += 1;
        return;
    }
    turn -= limits.turn_datagram_peer;
    if (turn < limits.turn_program) {
        const kind = try engine_hostile_program.step(world);
        if (trace) std.debug.print("program {t}\n", .{kind});
        record.program[@intFromEnum(kind)] += 1;
        return secure.check();
    }
    const kind = try engine_secure_hostile_program.step(secure);
    if (trace) std.debug.print("quic program {t}\n", .{kind});
    record.datagram[@intFromEnum(kind)] += 1;
}

/// Starts a new engine once the one before reported `closed` and took `after_closed_steps`
/// more steps, or `after_shutdown_steps` after `shutdown` where a peer keeps a connection from
/// its end (decision 187 ruling 2).
fn after_step(secure: *Secure) Violation!void {
    const world = &secure.world;
    if (!world.shut_down) return;
    world.ending_steps += 1;
    const steps_max: u32 = if (world.closed) base.after_closed_steps else base.after_shutdown_steps;
    if (world.ending_steps <= steps_max) return;
    try secure.start_life();
}

pub const Census = struct {
    seeds: u64 = 0,
    shapes: [shapes]u64 = @splat(0),
    counts: engine_hostile_world.Counts = .{},
    secure: engine_secure_hostile_world.Counts = .{},
    stream: [stream_kinds]u64 = @splat(0),
    packet: [packet_kinds]u64 = @splat(0),
    program: [program_kinds]u64 = @splat(0),
    datagram: [datagram_kinds]u64 = @splat(0),
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.shapes[@intFromEnum(result.plan.shape)] += 1;
        census.counts.add(result.record.counts);
        census.secure.add(result.record.secure);
        for (&census.stream, result.record.stream) |*sum, value| sum.* += value;
        for (&census.packet, result.record.packet) |*sum, value| sum.* += value;
        for (&census.program, result.record.program) |*sum, value| sum.* += value;
        for (&census.datagram, result.record.datagram) |*sum, value| sum.* += value;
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

test "engine secure hostile check: each call returns over TLS and QUIC, and each seed replays" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("engine secure hostile check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    const counts = &census.counts;
    const secure = &census.secure;
    // Every shape, every step of a peer and every call occurs.
    const kinds = [_][]const u64{ &census.shapes, &census.stream, &census.packet, &census.program, &census.datagram };
    for (kinds) |steps| try testing.expect(std.mem.indexOfScalar(u64, steps, 0) == null);
    // Over TLS: handshakes complete and resume, sessions fail, and the peers read the engine's
    // records, tickets and alerts.
    try testing.expect(secure.handshakes > 0 and secure.resumed > 0 and secure.sessions_failed > 0);
    try testing.expect(secure.records_sealed > 0 and secure.records_read > 0 and secure.tickets > 0);
    try testing.expect(secure.close_notifies_read > 0 and secure.cleartext > 0);
    // Over QUIC: connections complete, are reported and end, the engine sends a Retry, and the
    // peers read their responses.
    try testing.expect(secure.connections_complete > 0 and secure.connections_reported > 0 and secure.connections_ended > 0);
    try testing.expect(secure.retries > 0 and secure.datagrams_stateless > 0 and secure.datagrams_false > 0);
    try testing.expect(secure.streams > 0 and secure.streams_cut > 0 and secure.stream_bytes_read > 0);
    // What the engine hostile check requires holds here too.
    try testing.expect(counts.ended > 0 and counts.failed > 0 and counts.recycled > 0);
    try testing.expect(counts.closed > 0 and counts.lives > counts.closed);
    try testing.expect(counts.requests > 0 and counts.bodies > 0 and counts.sent > 0 and counts.cancelled > 0);
    // Decision 191: a 101 opens a tunnel over TLS too, and the peer's bytes come through it.
    try testing.expect(counts.tunnels > 0 and counts.tunnel_bodies > 0);
    // Decision 192: requests' timers pass over TLS and QUIC too.
    try testing.expect(counts.timers > 0);
    // Decision 199: the program's wakes come.
    try testing.expect(counts.wakes > 0);
    try testing.expect(counts.stale_calls > 0 and counts.bytes_out > 0);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}
