//! The state of one run of the h11 hostile check (`h11_hostile_check.zig`): one colibri h11
//! connection, and the driver that is both its peer and its program (decision 187 ruling 1).
//!
//! The peer writes its bytes at the end of `wire`. The program gives the connection a prefix of
//! them, `delivered_len` bytes, which grows by a piece of any length. The connection consumes
//! from the start, and the bytes it did not consume stay at the start of the next call's input,
//! as `receive` requires.
//!
//! The driver holds what an honest peer knows: the requests a client's program wrote and that
//! the peer has not answered, and whether its last message left bytes that are no message. It
//! sets each field at the start of each run and of each connection.
//!
//! `receive_once` and `sent` check what a caller relies on whatever the peer sent, and each adds
//! what happened to the run's CRC-32, which two runs of one seed must share.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h11 = @import("h11");

const Random = sim.Random;
const limits = sim.constants.h11_hostile;
const Connection = h11.Connection;

/// The end of the connection the subject is (RFC 9112 §3, §4).
pub const Role = @FieldType(Connection.Options, "role");

pub const Violation = error{
    /// `receive` consumed more bytes than it was given.
    ConsumedPastInput,
    /// `receive` returned its error and the connection names no failure.
    FailureNotRecorded,
    /// `receive` returned data that lies in neither buffer it was given.
    DataOutsideBuffers,
    /// A call returned more bytes than its space, or wrote past its space.
    WrittenPastBuffer,
    /// `receive` refused bytes of a peer that sends no false value.
    HonestPeerRefused,
};

/// What the peer and the program of a seed do.
pub const Shape = enum(u8) {
    /// One value of the peer in `hostile_one_in` is false, and the program makes every call.
    busy,
    /// The peer sends no false value, so `receive` refuses nothing.
    honest,
    /// The peer is as `busy` has it, and the program seldom calls `receive`.
    deaf,
};

/// What one seed runs.
pub const Plan = struct {
    role: Role,
    shape: Shape,
};

/// What a request asked, which decides what an honest response's body is (RFC 9112 §6.3).
/// `websocket` is a GET that asks the websocket upgrade, which a 101 may answer (decision 191).
pub const Asked = enum(u8) { head, connect, other, websocket };

/// What the peer may send next.
pub const PeerMode = enum(u8) {
    /// A whole message.
    messages,
    /// Any bytes: the subject reads them as a tunnel or a body that ends at the close, or reads
    /// none of them (RFC 9112 §6.3 rules 2 and 8, §9.6).
    free,
    /// Nothing: a coded body that ends at the close has ended (RFC 9112 §6.3 rule 8).
    silent,
};

/// 101 (Switching Protocols), RFC 9110 §15.2.2.
pub const status_switching_protocols: u16 = 101;

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Connections started, those that failed, and the closes of the transport.
    lives: u64 = 0,
    failures: u64 = 0,
    closes: u64 = 0,
    /// The peer's units that it wrote, and those that found no space in `wire`.
    units: u64 = 0,
    units_blocked: u64 = 0,
    /// The calls of `receive`, the bytes they consumed and the events they returned.
    receives: u64 = 0,
    consumed: u64 = 0,
    events: u64 = 0,
    /// The events `receive` returned on a connection that had failed.
    events_after_failure: u64 = 0,
    /// The program's calls that can refuse, and those that did.
    calls: u64 = 0,
    calls_refused: u64 = 0,
    /// The 101 responses that left HTTP/1.1 for the websocket upgrade (decision 191): those a
    /// server's program wrote, and those a client read.
    switches_written: u64 = 0,
    switches_read: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// The failures a connection names, in the order of the type.
pub const failure_set = @typeInfo(Connection.Failure).error_set.?;

/// The kinds of event `receive` returns.
pub const event_kinds = std.meta.fields(Connection.Event).len;

/// What the peer's bodies and the program's carry.
pub const payload: [limits.body_len_long]u8 = @splat('x');

/// The place of a unit the peer writes, kept so that a unit with no space leaves no part.
const Mark = struct {
    queued_len: usize,
    peer_mode: PeerMode,
    asked_first: u32,
    asked_len: u32,
};

const Pool = h11.coding.Pool(.{ .count = limits.pool_count });

pub const World = struct {
    connection: Connection,
    pool: Pool,
    random: Random,
    plan: Plan,
    /// The peer's bytes the connection has not consumed: `queued_len` of them, of which the
    /// program holds the first `delivered_len`.
    wire: [limits.wire_len]u8,
    queued_len: usize,
    delivered_len: usize,
    /// A write of the current unit found no space.
    wire_full: bool,
    mark: Mark,
    decoded: [limits.decoded_len + limits.guard_len]u8,
    output: [limits.output_len + limits.guard_len]u8,
    /// Whether the connection of this life has a decoder pool (decision 91).
    has_pool: bool,
    peer_mode: PeerMode,
    /// What each request asked that a client's program wrote and the peer has not answered, in
    /// a ring, the oldest first (RFC 9112 §9.2).
    asked: [h11.constants.limits.pipeline_depth_max]Asked,
    asked_first: u32,
    asked_len: u32,
    /// The steps this connection took, and those it took since it failed or closed.
    life_steps: u32,
    ended_steps: u32,
    crc32: std.hash.Crc32,
    counts: Counts,
    /// The connections that failed with each failure of `failure_set`.
    failures: [failure_set.len]u64,
    /// The events of each kind.
    events: [event_kinds]u64,

    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.wire = @splat(0);
        world.decoded = @splat(0);
        world.output = @splat(0);
        world.crc32 = .init();
        world.counts = .{};
        world.failures = @splat(0);
        world.events = @splat(0);
        world.start_life();
    }

    /// Starts a connection, and sets every field of the driver that one connection's steps read.
    pub fn start_life(world: *World) void {
        world.has_pool = !world.one_in(limits.no_pool_one_in);
        world.pool.init();
        const client = world.plan.role == .client;
        world.connection.init(.{
            .role = world.plan.role,
            .retrying = client and world.one_in(retrying_one_in),
            .decoders = if (world.has_pool) world.pool.storage() else null,
            .cpu_features = .none(),
            .discard_len_max = world.pick(u64, &limits.discard_len_maxes),
        });
        world.queued_len = 0;
        world.delivered_len = 0;
        world.wire_full = false;
        world.mark = .{ .queued_len = 0, .peer_mode = .messages, .asked_first = 0, .asked_len = 0 };
        world.peer_mode = .messages;
        world.asked = @splat(.other);
        world.asked_first = 0;
        world.asked_len = 0;
        world.life_steps = 0;
        world.ended_steps = 0;
        world.counts.lives += 1;
        world.fold(tag_life, @intFromBool(world.has_pool));
    }

    /// True for one draw in two.
    pub fn coin(world: *World) bool {
        return world.random.below(coin_sides) == 0;
    }

    /// True once in `count` draws.
    pub fn one_in(world: *World, count: u64) bool {
        return world.random.below(count) == 0;
    }

    /// One of `values`.
    pub fn pick(world: *World, comptime T: type, values: []const T) T {
        return values[world.random.below(values.len)];
    }

    /// Whether the peer's next value is false: never at an honest peer, and once in
    /// `hostile_one_in` at another.
    pub fn hostile(world: *World) bool {
        const drawn = world.one_in(limits.hostile_one_in);
        return drawn and world.plan.shape != .honest;
    }

    /// Adds one thing that happened to the run's CRC-32.
    pub fn fold(world: *World, tag: u8, value: u64) void {
        var bytes: [1 + @sizeOf(u64)]u8 = undefined;
        bytes[0] = tag;
        std.mem.writeInt(u64, bytes[1..], value, .little);
        world.crc32.update(&bytes);
    }

    /// Whether the connection failed or closed, so that it reads and writes no more.
    pub fn ended(world: *const World) bool {
        return world.connection.failure != null or world.connection.phase == .closed;
    }

    /// Starts a unit of the peer's bytes. `unit_end` keeps all of it, or none.
    pub fn unit_begin(world: *World) void {
        assert(!world.wire_full);
        world.mark = .{
            .queued_len = world.queued_len,
            .peer_mode = world.peer_mode,
            .asked_first = world.asked_first,
            .asked_len = world.asked_len,
        };
    }

    /// Ends the unit: when a write of it found no space, the peer wrote none of it.
    pub fn unit_end(world: *World) void {
        if (!world.wire_full) {
            world.counts.units += 1;
            world.fold(tag_unit, world.queued_len - world.mark.queued_len);
            return;
        }
        world.wire_full = false;
        world.queued_len = world.mark.queued_len;
        world.peer_mode = world.mark.peer_mode;
        world.asked_first = world.mark.asked_first;
        world.asked_len = world.mark.asked_len;
        world.counts.units_blocked += 1;
    }

    /// Writes `bytes` after the peer's last byte, or notes that the unit has no space.
    pub fn append(world: *World, bytes: []const u8) void {
        if (world.wire_full) return;
        if (bytes.len > world.wire.len - world.queued_len) {
            world.wire_full = true;
            return;
        }
        @memcpy(world.wire[world.queued_len..][0..bytes.len], bytes);
        world.queued_len += bytes.len;
    }

    /// Writes `len` copies of `byte`, as `append` writes bytes.
    pub fn append_fill(world: *World, byte: u8, len: usize) void {
        if (world.wire_full) return;
        if (len > world.wire.len - world.queued_len) {
            world.wire_full = true;
            return;
        }
        @memset(world.wire[world.queued_len..][0..len], byte);
        world.queued_len += len;
    }

    /// Keeps what a request asked that a client's program wrote, for the peer to answer.
    pub fn note_request(world: *World, asked: Asked) void {
        // `write_request` refuses a request past `pipeline_depth_max`, and the peer answers a
        // request no later than the connection reads the answer. A request that a client wrote
        // into a tunnel has no answer, and finds the ring full at most.
        if (world.asked_len == world.asked.len) return;
        world.asked[(world.asked_first + world.asked_len) % world.asked.len] = asked;
        world.asked_len += 1;
    }

    /// What the oldest request asked that the peer has not answered.
    pub fn asked_oldest(world: *const World) Asked {
        assert(world.asked_len > 0);
        return world.asked[world.asked_first];
    }

    /// The peer answered the oldest request.
    pub fn asked_pop(world: *World) void {
        assert(world.asked_len > 0);
        world.asked_first = (world.asked_first + 1) % @as(u32, world.asked.len);
        world.asked_len -= 1;
    }

    /// The first `len` bytes of `output` for a call to write into, with the guard set after them.
    pub fn space(world: *World, len: usize) []u8 {
        assert(len <= limits.output_len);
        @memset(world.output[len..][0..limits.guard_len], guard_byte);
        return world.output[0..len];
    }

    /// Takes the count a write returned into a space of `space_len` bytes, or its refusal.
    pub fn sent(world: *World, result: anyerror!usize, space_len: usize) Violation!void {
        world.counts.calls += 1;
        const len = result catch |refusal| {
            world.counts.calls_refused += 1;
            world.fold(tag_refused, std.hash.Crc32.hash(@errorName(refusal)));
            return check_guard(&world.output, space_len);
        };
        if (len > space_len) return error.WrittenPastBuffer;
        try check_guard(&world.output, space_len);
        world.crc32.update(world.output[0..len]);
        world.fold(tag_written, len);
    }

    /// Counts a call that writes nothing and can refuse.
    pub fn called(world: *World, result: anyerror!void) void {
        world.counts.calls += 1;
        result catch |refusal| {
            world.counts.calls_refused += 1;
            world.fold(tag_refused, std.hash.Crc32.hash(@errorName(refusal)));
            return;
        };
        world.fold(tag_called, 0);
    }

    /// The transport closed: the peer closed it, or it failed (RFC 9112 §8).
    pub fn close_transport(world: *World) void {
        const closed = world.connection.transport_closed();
        world.counts.closes += 1;
        var answers: u64 = closed.unanswered;
        answers = answers << 1 | @intFromBool(closed.ended_body);
        answers = answers << 1 | @intFromBool(closed.incomplete);
        world.fold(tag_closed, answers);
    }

    /// Calls `receive` once with the bytes the program holds, and returns whether it consumed
    /// bytes or returned an event.
    pub fn receive_once(world: *World) Violation!bool {
        const input = world.wire[0..world.delivered_len];
        const decoded = world.decoded_space();
        const failed_before = world.connection.failure != null;
        world.counts.receives += 1;
        const received = world.connection.receive(input, decoded) catch {
            return world.on_refusal();
        };
        if (received.consumed > input.len) return error.ConsumedPastInput;
        try check_guard(&world.decoded, decoded.len);
        if (received.event) |event| {
            try world.on_event(event, input, decoded);
            world.counts.events_after_failure += @intFromBool(failed_before);
        }
        world.fold(tag_received, received.consumed);
        world.consume(received.consumed);
        return received.consumed > 0 or received.event != null;
    }

    /// The space `receive` decodes a coded body into. A caller that placed a decoder pool passes
    /// space, and one that placed none may pass none (decision 98).
    fn decoded_space(world: *World) []u8 {
        var len = world.pick(usize, &limits.decoded_spaces);
        if (!world.has_pool and world.coin()) len = 0;
        @memset(world.decoded[len..][0..limits.guard_len], guard_byte);
        return world.decoded[0..len];
    }

    fn on_refusal(world: *World) Violation!bool {
        const failure = world.connection.failure orelse return error.FailureNotRecorded;
        if (world.plan.shape == .honest) return error.HonestPeerRefused;
        world.counts.failures += 1;
        inline for (failure_set, 0..) |entry, index| {
            if (failure == @field(anyerror, entry.name)) world.failures[index] += 1;
        }
        world.fold(tag_failed, std.hash.Crc32.hash(@errorName(failure)));
        return false;
    }

    fn on_event(world: *World, event: Connection.Event, input: []const u8, decoded: []const u8) Violation!void {
        world.counts.events += 1;
        world.events[@intFromEnum(event)] += 1;
        world.fold(tag_event, @intFromEnum(event));
        switch (event) {
            .data, .tunnel => |data| {
                if (data.len > 0 and !within(input, data) and !within(decoded, data)) return error.DataOutsideBuffers;
                world.crc32.update(data);
            },
            // The program reads the lines a head's event names, as a route does, and whether a
            // request asks the websocket upgrade (decision 191).
            .request => |request| {
                world.fold(tag_section, world.connection.section.len());
                world.fold(tag_section, @intFromBool(request.websocket));
            },
            .response => |response| {
                world.fold(tag_section, world.connection.section.len());
                // RFC 9110 §15.2.2: the connection returns a 101 as a response only where it
                // then reads a tunnel.
                world.counts.switches_read += @intFromBool(@intFromEnum(response.line.status) == status_switching_protocols);
            },
            .interim => world.fold(tag_section, world.connection.section.len()),
            .end => world.fold(tag_section, world.connection.trailers.len()),
        }
    }

    /// Takes the bytes the connection consumed off the start of `wire`.
    fn consume(world: *World, len: usize) void {
        assert(len <= world.delivered_len and world.delivered_len <= world.queued_len);
        world.counts.consumed += len;
        if (len == 0) return;
        const rest = world.queued_len - len;
        @memmove(world.wire[0..rest], world.wire[len..world.queued_len]);
        world.queued_len = rest;
        world.delivered_len -= len;
    }
};

/// Requires the guard after a space of `space_len` bytes in `buffer` to be as the driver set it.
fn check_guard(buffer: []const u8, space_len: usize) Violation!void {
    for (buffer[space_len..][0..limits.guard_len]) |byte| {
        if (byte != guard_byte) return error.WrittenPastBuffer;
    }
}

/// Whether `part` lies inside `whole`.
fn within(whole: []const u8, part: []const u8) bool {
    const start = @intFromPtr(whole.ptr);
    const first = @intFromPtr(part.ptr);
    return first >= start and first + part.len <= start + whole.len;
}

const coin_sides: u64 = 2;

/// One client's connection in this many is one opened to retry (RFC 9112 §9.3.2).
const retrying_one_in: u64 = 8;

/// The byte the driver writes after each space, which no call may change.
const guard_byte: u8 = 0xa5;

const tag_life: u8 = 0xf0;
const tag_unit: u8 = 0xf1;
const tag_refused: u8 = 0xf2;
const tag_written: u8 = 0xf3;
const tag_called: u8 = 0xf4;
const tag_closed: u8 = 0xf5;
const tag_received: u8 = 0xf6;
const tag_failed: u8 = 0xf7;
const tag_event: u8 = 0xf8;
const tag_section: u8 = 0xf9;
