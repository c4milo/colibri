//! The state of one run of the tunnel flood check (`tunnel_flood_check.zig`, decision 196): one
//! `server.Engine` of `slots` TCP slots in cleartext, one peer on each, and the program that
//! answers each peer's websocket upgrade with a 101 and echoes each byte of the tunnel.
//!
//! A peer writes bytes of a pattern: byte `n` of a tunnel is `n % pattern_cycle`. So the driver
//! checks each byte the engine reports, and each byte it sends, against its place in the tunnel.
//! The program writes each echo with `write_body`, and holds what the engine did not take until
//! the response's `writable`, in a memory of `memory_len` bytes for each tunnel, as the router
//! does. While a response waits, the engine reads no byte of its tunnel, so the program never
//! holds more than the echo of one read. A run that fills the memory is a violation.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const server = @import("server");

const Random = sim.Random;
const limits = sim.constants.tunnel_flood;

pub const Engine = server.Engine(.{ .tcp_connections = limits.slots, .quic_connections = 0 });

pub const Violation = error{
    /// `Engine.init` refused a configuration in cleartext.
    EngineRefused,
    /// `accept` gave no handle with a slot free, or the upgrade's request did not come.
    TunnelNotOpened,
    /// `receive` consumed more bytes than it was given.
    ConsumedPastInput,
    /// `send_stream` returned more bytes than its space, or wrote past it.
    WrittenPastBuffer,
    /// `write_body` took more bytes than it was given.
    TakenPastContent,
    /// `respond` or `write_body` refused a tunnel that the engine holds open.
    WriteRefused,
    /// A byte the engine reported is not the peer's byte at its place in the tunnel, or a byte it
    /// sent is not the echo of the byte at its place.
    EchoWrong,
    /// The program held more echoes of one tunnel than its memory: the engine read a tunnel
    /// whose response waited for space (decision 196).
    MemoryFull,
    /// An event other than a tunnel's `body`, its `writable`, or a `send`: the engine ended a
    /// request or a connection that no one ended.
    EventWrong,
    /// The drain ended with bytes the engine did not consume, echoes the program holds, or bytes
    /// the engine still has to send.
    DrainIncomplete,
};

/// What the program of a seed does.
pub const Plan = struct {
    /// One send that the seed draws in this many takes place: a slow client in one seed, a fast
    /// one in another.
    sends_one_in: u64,
};

/// What a run did, which the census adds up.
pub const Counts = struct {
    deliveries: u64 = 0,
    /// Deliveries that consumed no byte while the connection's response waited (decision 196).
    held_deliveries: u64 = 0,
    bodies: u64 = 0,
    /// Takes of less than the echo given, after which the response waits for space.
    waits: u64 = 0,
    writables: u64 = 0,
    sends: u64 = 0,
    /// Bytes the peers wrote into their tunnels, and bytes of echo the engine sent back.
    bytes_written: u64 = 0,
    bytes_echoed: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// One peer: a client's socket, and the program's ledger of its tunnel.
pub const Peer = struct {
    handle: server.ConnectionHandle,
    id: server.RequestId,
    /// Whether the program sends from the engine's output in place (decision 176).
    in_place: bool,
    /// The bytes the peer wrote that the engine has not consumed, and how many of them a
    /// `receive` was given: the next call brings those again, and more.
    wire: [limits.wire_len]u8,
    wire_len: usize,
    offered_len: usize,
    /// The bytes of the tunnel that the peer wrote, that the engine reported, that the engine took
    /// of the program's echoes, and that the engine sent.
    written: u64,
    received: u64,
    echoed: u64,
    sent: u64,
    /// The echoes the program holds that the engine did not take, and whether the response waits
    /// for its `writable`.
    held_len: usize,
    waits: bool,

    pub fn free(peer: *Peer) []u8 {
        return peer.wire[peer.wire_len..];
    }

    /// Whether the peer's tunnel holds no byte on its way: each byte written came back.
    pub fn quiet(peer: *const Peer) bool {
        return peer.wire_len == 0 and peer.held_len == 0 and !peer.waits and peer.sent == peer.written;
    }
};

/// The bytes of the pattern from each place in the cycle, as long as the longest run the driver
/// checks or writes.
const pattern_len = limits.pattern_cycle + @max(limits.memory_len, limits.send_space_max);
const pattern: [pattern_len]u8 = pattern: {
    @setEvalBranchQuota(pattern_len * branches_per_byte);
    var bytes: [pattern_len]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @intCast(index % limits.pattern_cycle);
    break :pattern bytes;
};
const branches_per_byte = 2;

/// The `len` bytes of a tunnel from byte `at`.
pub fn pattern_at(at: u64, len: usize) []const u8 {
    assert(len <= pattern_len - limits.pattern_cycle);
    return pattern[@intCast(at % limits.pattern_cycle)..][0..len];
}

pub const World = struct {
    engine: Engine,
    config: server.Config,
    random: Random,
    plan: Plan,
    now_ns: u64,
    peers: [limits.slots]Peer,
    result: server.ReceiveResult,
    output: [limits.send_space_max + limits.guard_len]u8,
    /// The most echo bytes the program held for one tunnel.
    held_max: usize,
    crc32: std.hash.Crc32,
    counts: Counts,

    /// Sets every field of the driver, so a run reads nothing of the run before it.
    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.now_ns = limits.start_ns;
        world.result = .{ .consumed = 0, .event = null };
        world.output = @splat(guard_byte);
        world.held_max = 0;
        world.crc32 = .init();
        world.counts = .{};
        for (&world.peers) |*peer| {
            peer.* = .{
                .handle = .{ .slot = 0, .generation = 0 },
                .id = no_request,
                .in_place = world.random.below(coin_sides) == 0,
                .wire = @splat(0),
                .wire_len = 0,
                .offered_len = 0,
                .written = 0,
                .received = 0,
                .echoed = 0,
                .sent = 0,
                .held_len = 0,
                .waits = false,
            };
        }
    }

    /// One of `values`.
    pub fn pick(world: *World, comptime T: type, values: []const T) T {
        return values[world.random.below(values.len)];
    }

    /// True once in `count` draws.
    pub fn one_in(world: *World, count: u64) bool {
        return world.random.below(count) == 0;
    }

    /// Adds one thing that happened to the run's CRC-32.
    pub fn fold(world: *World, tag: u8, value: u64) void {
        var bytes: [1 + @sizeOf(u64)]u8 = undefined;
        bytes[0] = tag;
        std.mem.writeInt(u64, bytes[1..], value, .little);
        world.crc32.update(&bytes);
    }

    /// Starts the engine, and opens each peer's tunnel.
    pub fn start(world: *World) Violation!void {
        world.config = .{ .cpu_features = .none() };
        world.engine.init(&world.config, .{ .unix_seconds = limits.start_unix_seconds, .monotonic_ns = world.now_ns }) catch return error.EngineRefused;
        for (&world.peers) |*peer| try world.open_tunnel(peer);
        try world.poll();
    }

    /// The peer asks the websocket upgrade (RFC 6455 §4.1), the program answers 101 (RFC 9110
    /// §15.2.2), and a send takes the head. The engine's later bytes on the connection are echoes.
    fn open_tunnel(world: *World, peer: *Peer) Violation!void {
        peer.handle = world.engine.accept(.{ .tls = false }, world.now_ns) orelse return error.TunnelNotOpened;
        @memcpy(peer.wire[0..upgrade.len], upgrade);
        world.engine.receive(.{ .stream = .{ .connection = peer.handle, .bytes = peer.wire[0..upgrade.len] } }, world.now_ns, &world.result);
        if (world.result.consumed != upgrade.len) return error.TunnelNotOpened;
        const reported = world.result.event orelse return error.TunnelNotOpened;
        if (reported != .request) return error.TunnelNotOpened;
        peer.id = reported.request.id;
        const head: server.ResponseHeader = .{ .status = .switching_protocols, .headers = &accept, .end = false, .request_body = .keep_reading };
        world.engine.respond(peer.id, head) catch return error.WriteRefused;
        for (0..limits.poll_calls_max) |_| {
            if (world.engine.send_stream(peer.handle, world.output[0..limits.send_space_max], world.now_ns) == 0) break;
        } else return error.TunnelNotOpened;
        @memset(&world.output, guard_byte);
    }

    /// Makes one `receive`, checks what it took, and handles its event. Returns the bytes
    /// consumed.
    pub fn receive(world: *World, input: server.Input) Violation!usize {
        const given: usize = switch (input) {
            .stream => |stream| stream.bytes.len,
            .none, .datagram => 0,
        };
        world.engine.receive(input, world.now_ns, &world.result);
        const consumed = world.result.consumed;
        if (consumed > given) return error.ConsumedPastInput;
        world.fold(tag_consumed, consumed);
        const reported = world.result.event orelse return consumed;
        try world.on_event(&reported);
        return consumed;
    }

    /// `receive` with no input until it reports nothing.
    pub fn poll(world: *World) Violation!void {
        for (0..limits.poll_calls_max) |_| {
            _ = try world.receive(.none);
            if (world.result.event == null) return;
        }
    }

    fn on_event(world: *World, reported: *const server.Event) Violation!void {
        world.fold(tag_event, @intFromEnum(std.meta.activeTag(reported.*)));
        switch (reported.*) {
            .body => |*body| {
                const peer = try world.tunnel_of(body.id);
                if (body.end) return error.EventWrong;
                try world.echo(peer, body.bytes);
            },
            .writable => |*writable| {
                const peer = try world.tunnel_of(writable.id);
                world.counts.writables += 1;
                peer.waits = false;
                try world.write_held(peer);
            },
            .send => world.counts.sends += 1,
            else => return error.EventWrong,
        }
    }

    fn tunnel_of(world: *World, id: server.RequestId) Violation!*Peer {
        for (&world.peers) |*peer| {
            if (peer.id == id) return peer;
        }
        return error.EventWrong;
    }

    /// Checks the tunnel's bytes against the peer's, and holds their echo: the program writes it
    /// at once unless the response waits.
    fn echo(world: *World, peer: *Peer, bytes: []const u8) Violation!void {
        if (!std.mem.eql(u8, bytes, pattern_at(peer.received, bytes.len))) return error.EchoWrong;
        world.counts.bodies += 1;
        world.fold(tag_body, bytes.len);
        peer.received += bytes.len;
        peer.held_len += bytes.len;
        world.held_max = @max(world.held_max, peer.held_len);
        if (peer.held_len > limits.memory_len) return error.MemoryFull;
        if (!peer.waits) try world.write_held(peer);
    }

    /// Writes the echoes the program holds. A take of less, or `error.Blocked`, says the response
    /// waits for its `writable`.
    fn write_held(world: *World, peer: *Peer) Violation!void {
        assert(!peer.waits);
        if (peer.held_len == 0) return;
        const bytes = pattern_at(peer.echoed, peer.held_len);
        const taken = world.engine.write_body(peer.id, .{ .bytes = bytes, .end = false }) catch |failure| switch (failure) {
            error.Blocked => 0,
            else => return error.WriteRefused,
        };
        if (taken > bytes.len) return error.TakenPastContent;
        world.fold(tag_taken, taken);
        peer.echoed += taken;
        peer.held_len -= taken;
        peer.waits = peer.held_len > 0;
        world.counts.waits += @intFromBool(peer.waits);
    }
};

/// A client's websocket upgrade (RFC 6455 §4.1), and the field a 101 carries (§4.2.2).
const upgrade = "GET /flood HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
const accept = [_]server.Header{.{ .name = "sec-websocket-accept", .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" }};

/// An id that names no request: generation 0 names no connection.
const no_request: server.RequestId = .{ .connection = .{ .slot = 0, .generation = 0 }, .number = 0 };

/// What the bytes after a space hold, which no call may change.
pub const guard_byte: u8 = 0xa5;

const coin_sides: u64 = 2;

const tag_consumed: u8 = 0xf1;
const tag_event: u8 = 0xf2;
const tag_body: u8 = 0xf3;
const tag_taken: u8 = 0xf4;
