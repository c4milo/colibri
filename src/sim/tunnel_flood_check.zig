//! The tunnel flood check (decision 196): one `server.Engine` whose peers each open a websocket
//! tunnel and then write as fast as their sockets take, while the program sends what the engine has
//! to send at a pace the seed draws. The program echoes each byte, and holds what the engine does
//! not take in a memory of `memory_len` bytes for each tunnel (`tunnel_flood_world.zig`).
//!
//! A step is a peer's write, a delivery of a socket's bytes, a send of a connection's output into
//! a space the seed draws, or a poll. After `steps`, the peers write no more, and the drain sends
//! everything until each tunnel is quiet.
//!
//! The check requires that the engine reports each byte of a tunnel once and in its order, and
//! sends each echo once and in its order. It requires that no request and no connection ends,
//! and that the program's memory never fills: while a response waits for space, the engine reads
//! no byte of its tunnel. Without that hold, a client that keeps writing fills any memory, and
//! the test server's router cancelled such a tunnel (design §8 step 135). Each seed runs twice
//! and must do the same. The census counts what the seeds reached, and its test pins it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const tunnel_flood_world = @import("tunnel_flood_world.zig");

const Random = sim.Random;
const limits = sim.constants.tunnel_flood;
const World = tunnel_flood_world.World;
const Peer = tunnel_flood_world.Peer;
const Plan = tunnel_flood_world.Plan;
const Counts = tunnel_flood_world.Counts;

pub const Violation = tunnel_flood_world.Violation || error{
    /// Two runs of one seed did different things.
    ReplayDiverged,
};

/// The CRC-32 of the runs of seeds `[0, check_seeds_default)`, in order. It changes when the
/// engine, a connection, a writer or a draw changes, and is committed with the new value after
/// both build modes agree.
pub const census_crc32_expected: u32 = 0x9ebcb609;

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
};

/// What one step does.
pub const Kind = enum(u8) { write, deliver, send, poll };

/// The kinds a step draws from, each as often as it is listed.
const kinds = [_]Kind{ .write, .write, .deliver, .deliver, .send, .poll };

const kind_count = std.meta.fields(Kind).len;

/// What one run did.
pub const Record = struct {
    crc32: u32 = 0,
    draws: u64 = 0,
    held_max: usize = 0,
    counts: Counts = .{},
    steps: [kind_count]u64 = @splat(0),
};

/// One seed's plan and what its run did.
pub const Result = struct {
    plan: Plan,
    record: Record,
};

/// The plan of a seed: how often its program sends.
pub fn plan_of(random: *Random) Plan {
    return .{ .sends_one_in = limits.sends_one_in[random.below(limits.sends_one_in.len)] };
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
    try world.start();
    for (0..limits.steps) |_| {
        world.now_ns += limits.step_ns;
        record.steps[@intFromEnum(try step(world))] += 1;
    }
    try drain(world);
    record.crc32 = world.crc32.final();
    record.draws = world.random.draws;
    record.held_max = world.held_max;
    record.counts = world.counts;
    return record;
}

/// Takes one step and returns its kind. A send the plan does not take is a poll.
fn step(world: *World) Violation!Kind {
    var kind = world.pick(Kind, &kinds);
    if (kind == .send and !world.one_in(world.plan.sends_one_in)) kind = .poll;
    const peer = &world.peers[world.random.below(limits.slots)];
    switch (kind) {
        .write => write(world, peer, world.pick(usize, &limits.write_lens)),
        .deliver => try deliver(world, peer, world.one_in(limits.deliver_part_one_in)),
        .send => try send(world, peer, world.pick(usize, &limits.send_spaces)),
        .poll => try world.poll(),
    }
    return kind;
}

/// The peer writes the next `len` bytes of its tunnel, when they fit its socket.
fn write(world: *World, peer: *Peer, len: usize) void {
    const space = peer.free();
    if (space.len < len) return;
    @memcpy(space[0..len], tunnel_flood_world.pattern_at(peer.written, len));
    peer.wire_len += len;
    peer.written += len;
    world.counts.bytes_written += len;
}

/// Passes the engine the bytes the peer's socket holds, or the first of them: each byte a call
/// was given and did not consume, and then as many more as the seed says (decision 119).
fn deliver(world: *World, peer: *Peer, part: bool) Violation!void {
    assert(peer.offered_len <= peer.wire_len);
    var len = peer.wire_len;
    if (part) len = @intCast(world.random.between(peer.offered_len, peer.wire_len));
    if (len == 0) return;
    const waited = peer.waits;
    const consumed = try world.receive(.{ .stream = .{ .connection = peer.handle, .bytes = peer.wire[0..len] } });
    world.counts.deliveries += 1;
    world.counts.held_deliveries += @intFromBool(waited and consumed == 0);
    @memmove(peer.wire[0 .. peer.wire_len - consumed], peer.wire[consumed..peer.wire_len]);
    peer.wire_len -= consumed;
    peer.offered_len = len - consumed;
}

/// Sends what the connection has to send: a copy into a space of `space_len` bytes, or at most that
/// many bytes where the engine holds them (decision 176). Each byte must be the echo of the byte at
/// its place.
fn send(world: *World, peer: *Peer, space_len: usize) Violation!void {
    assert(space_len <= limits.send_space_max);
    var held_len: usize = 0;
    const bytes: []const u8 = if (peer.in_place) bytes: {
        const output = world.engine.output_stream(peer.handle, world.now_ns);
        held_len = output.len;
        break :bytes output[0..@min(output.len, space_len)];
    } else bytes: {
        const written = world.engine.send_stream(peer.handle, world.output[0..space_len], world.now_ns);
        if (written > space_len) return error.WrittenPastBuffer;
        for (world.output[space_len..][0..limits.guard_len]) |byte| {
            if (byte != tunnel_flood_world.guard_byte) return error.WrittenPastBuffer;
        }
        break :bytes world.output[0..written];
    };
    if (!std.mem.eql(u8, bytes, tunnel_flood_world.pattern_at(peer.sent, bytes.len))) return error.EchoWrong;
    peer.sent += bytes.len;
    world.counts.bytes_echoed += bytes.len;
    world.fold(tag_sent, bytes.len);
    // The send took the bytes it checked: `sent_stream` follows each `output_stream` that
    // returned bytes.
    if (held_len > 0) world.engine.sent_stream(peer.handle, bytes.len, world.now_ns);
    if (!peer.in_place) @memset(world.output[0..bytes.len], tunnel_flood_world.guard_byte);
}

/// The peers write no more. Each step sends each connection's whole output, polls, and delivers
/// each socket's bytes, until every tunnel is quiet.
fn drain(world: *World) Violation!void {
    for (0..limits.drain_steps_max) |_| {
        world.now_ns += limits.step_ns;
        for (&world.peers) |*peer| try send(world, peer, limits.send_space_max);
        try world.poll();
        for (&world.peers) |*peer| try deliver(world, peer, false);
        try world.poll();
        if (quiet(world)) return;
    }
    return error.DrainIncomplete;
}

fn quiet(world: *const World) bool {
    for (&world.peers) |*peer| {
        if (!peer.quiet()) return false;
    }
    return true;
}

pub const Census = struct {
    seeds: u64 = 0,
    counts: Counts = .{},
    steps: [kind_count]u64 = @splat(0),
    held_max: usize = 0,
    crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result) void {
        census.seeds += 1;
        census.counts.add(result.record.counts);
        for (&census.steps, result.record.steps) |*sum, value| sum.* += value;
        census.held_max = @max(census.held_max, result.record.held_max);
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

const tag_sent: u8 = 0xe0;

const testing = std.testing;

/// The storage the check test runs in, placed outside any stack frame.
var test_storage: Storage align(@alignOf(Storage)) = undefined;

test "decision 196: tunnels that a client floods stay open, echo each byte in its order, and never fill the program's memory" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_range(&test_storage, 0, limits.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("tunnel flood check: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    const counts = &census.counts;
    // Every kind of step occurs.
    for (census.steps) |steps| try testing.expect(steps > 0);
    // Responses waited for space, deliveries were held while they did, and writables came.
    try testing.expect(counts.waits > 0 and counts.held_deliveries > 0 and counts.writables > 0);
    // Each byte written came back, and the program held more than one frame of echoes at once.
    try testing.expectEqual(counts.bytes_written, counts.bytes_echoed);
    try testing.expect(census.held_max > limits.write_lens[limits.write_lens.len - 2]);
    try testing.expectEqual(census_crc32_expected, census.crc32.final());
}
