//! The state of one run of the websocket hostile check (`websocket_hostile_check.zig`): one
//! colibri websocket connection, the subject, and the driver that is both its peer and its
//! program (decision 187 ruling 1).
//!
//! The peer writes its frames at the end of `wire`. The program gives the subject a prefix of
//! them, `delivered_len` bytes, which grows by a piece of any length. The subject consumes from
//! the start, and the bytes it did not consume stay at the start of the next call's input, as
//! `receive` requires.
//!
//! The driver holds what an honest peer knows. `expected_in` holds the records of the frames
//! that the peer wrote, and each event of the subject must be its record, until the peer writes
//! a false value. `expected_out` holds the records of the control frames that the program's
//! calls wrote, and `expected_out_data` those of its messages. Each frame the subject writes
//! goes to `mirror`, a second colibri connection of the other role, which must read it, and
//! whose events must be those records (`websocket_hostile_mirror.zig`). The two are apart
//! because an encoder holds bytes of a compressed message back: a control frame that the
//! program writes after them may leave before them (RFC 6455 §5.4).
//!
//! `receive_once` checks what a caller relies on whatever the peer sent, and adds what happened
//! to the run's CRC-32, which two runs of one seed must share.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const websocket = @import("websocket");
const websocket_hostile_expected = @import("websocket_hostile_expected.zig");

const Random = sim.Random;
const limits = sim.constants.websocket_hostile;
const protocol = websocket.constants.protocol;
const Connection = websocket.Connection;
const frame = websocket.frame;
const Expected = websocket_hostile_expected.Expected;

/// The end of the connection the subject is (RFC 6455 §5.1).
pub const Role = websocket.Role;

pub const Violation = error{
    /// `receive` consumed more bytes than it was given.
    ConsumedPastInput,
    /// `receive` returned its error and the connection names no failure.
    FailureNotRecorded,
    /// `receive` returned bytes that lie in neither buffer it was given.
    DataOutsideBuffers,
    /// A call returned more bytes than its room, or wrote past its room.
    WrittenPastRoom,
    /// `receive` refused bytes of a peer that sends no false value.
    HonestPeerRefused,
    /// `receive` returned an event that the peer's frames do not hold, or other bytes.
    EventDiffers,
    /// The subject wrote bytes that its peer does not read as frames.
    WrittenUnreadable,
    /// The subject's peer read an event that the program's calls do not give, or other bytes.
    WrittenDiffers,
    /// The subject wrote a frame after its Close frame (RFC 6455 §5.5.1).
    WrittenAfterClose,
    /// `closed` or `transport_closed` gave another answer than the frames that passed.
    StateDiffers,
};

/// What the peer and the program of a seed do.
pub const Shape = enum(u8) {
    /// One unit of the peer in `hostile_one_in` holds a false value, and the program makes
    /// every call.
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

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Connections started, those that failed, the closes of the transport and the clean ones.
    lives: u64 = 0,
    failures: u64 = 0,
    closes: u64 = 0,
    closes_clean: u64 = 0,
    /// The peer's units that it wrote, and those that found no room in `wire`.
    units: u64 = 0,
    units_blocked: u64 = 0,
    /// The calls of `receive`, the bytes they consumed and the events they returned.
    receives: u64 = 0,
    consumed: u64 = 0,
    events: u64 = 0,
    /// The events that were held to a record of the peer's.
    events_compared: u64 = 0,
    /// The program's calls that can refuse, and those that did.
    calls: u64 = 0,
    calls_refused: u64 = 0,
    /// The frames the subject wrote, the compressed messages among them, and the events the
    /// mirror read from them.
    frames_written: u64 = 0,
    compressed_written: u64 = 0,
    mirror_events: u64 = 0,
    /// The compressed messages of the peer, and its frames with a length of 64 bits.
    compressed_read: u64 = 0,
    long_read: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// The failures a connection names, in the order of the type.
pub const failure_set = @typeInfo(Connection.Failure).error_set.?;

/// The kinds of event `receive` returns.
pub const event_kinds = std.meta.fields(Connection.Event).len;

/// The place of a unit the peer writes, kept so that a unit with no room leaves no part.
const Mark = struct {
    queued_len: usize,
    expected_len: usize,
    peer_closed: bool,
    content_known: bool,
};

/// The Close frame the subject read, and the one it wrote.
pub const CloseSeen = struct {
    seen: bool = false,
    code: ?websocket.CloseCode = null,
};

const Pool = websocket.deflate.Pool(.{ .count = limits.pool_count });

pub const World = struct {
    connection: Connection,
    /// The subject's peer as colibri reads it: the other role, and the same extension.
    mirror: Connection,
    pool: Pool,
    mirror_pool: Pool,
    /// The encoder of the program's compressed messages, and the one of the peer's.
    encoder: websocket.deflate.Encoder,
    peer_encoder: websocket.deflate.Encoder,
    random: Random,
    plan: Plan,
    /// What this life's handshake agreed, and the limit of its subject.
    agreed: bool,
    message_len_max: u64,
    /// The peer's bytes the subject has not consumed: `queued_len` of them, of which the
    /// program holds the first `delivered_len`.
    wire: [limits.wire_len]u8,
    queued_len: usize,
    delivered_len: usize,
    /// A write of the current unit found no room.
    wire_full: bool,
    mark: Mark,
    /// Where the peer builds a message and compresses one.
    scratch: [limits.scratch_len]u8,
    decoded: [limits.decoded_len + limits.guard_len]u8,
    output: [limits.output_len + limits.guard_len]u8,
    mirror_decoded: [limits.mirror_decoded_len]u8,
    expected_in: Expected,
    expected_out: Expected,
    expected_out_data: Expected,
    /// Whether each frame the peer wrote in this life is in `expected_in`. A false value ends
    /// that: the subject's events from there are not held to a record.
    content_known: bool,
    /// The peer wrote its Close frame, and the transport closed.
    peer_closed: bool,
    transport_closed: bool,
    /// The payload of the last Ping the subject returned, which its Pong carries (RFC 6455
    /// §5.5.3).
    last_ping: [protocol.control_payload_len_max]u8,
    last_ping_len: u8,
    /// The peer's Close frame as the subject returned it, and whether the subject wrote its own.
    close_in: CloseSeen,
    out_closed: bool,
    /// The message the program writes: its kind, its coding and the bytes of it that left.
    out_message: ?websocket.Kind,
    out_compressed: bool,
    out_offset: usize,
    /// The steps this connection took, and those it took since it failed or closed.
    life_steps: u32,
    ended_steps: u32,
    failure_counted: bool,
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
        world.scratch = @splat(0);
        world.decoded = @splat(0);
        world.output = @splat(0);
        world.mirror_decoded = @splat(0);
        world.last_ping = @splat(0);
        world.crc32 = .init();
        world.counts = .{};
        world.failures = @splat(0);
        world.events = @splat(0);
        world.start_life();
    }

    /// Starts a connection, and sets every field of the driver that one connection's steps read.
    pub fn start_life(world: *World) void {
        world.agreed = world.coin();
        world.message_len_max = world.pick(u64, &limits.message_len_maxes);
        world.pool.init();
        world.mirror_pool.init();
        const deflate: ?websocket.deflate.Agreed = if (world.agreed) .{} else null;
        world.connection.init(.{
            .role = world.plan.role,
            .message_len_max = world.message_len_max,
            .deflate = deflate,
            .decoders = if (world.agreed) world.pool.storage() else null,
            .cpu_features = .none(),
        });
        world.mirror.init(.{
            .role = if (world.plan.role == .client) .server else .client,
            .message_len_max = std.math.maxInt(u64),
            .deflate = deflate,
            .decoders = if (world.agreed) world.mirror_pool.storage() else null,
            .cpu_features = .none(),
        });
        world.queued_len = 0;
        world.delivered_len = 0;
        world.wire_full = false;
        world.mark = .{ .queued_len = 0, .expected_len = 0, .peer_closed = false, .content_known = true };
        world.expected_in.reset();
        world.expected_out.reset();
        world.expected_out_data.reset();
        world.content_known = true;
        world.peer_closed = false;
        world.transport_closed = false;
        world.last_ping_len = 0;
        world.close_in = .{};
        world.out_closed = false;
        world.out_message = null;
        world.out_compressed = false;
        world.out_offset = 0;
        world.life_steps = 0;
        world.ended_steps = 0;
        world.failure_counted = false;
        world.counts.lives += 1;
        world.fold(tag_life, @as(u64, @intFromBool(world.agreed)) << @bitSizeOf(u32) | (world.message_len_max & std.math.maxInt(u32)));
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

    /// Whether the peer's next unit holds a false value: never at an honest peer, and once in
    /// `hostile_one_in` at another.
    pub fn hostile(world: *World) bool {
        const drawn = world.one_in(limits.hostile_one_in);
        return drawn and world.plan.shape != .honest;
    }

    /// A masking key (RFC 6455 §5.3), drawn from the seed.
    pub fn key(world: *World) frame.MaskKey {
        var bytes: frame.MaskKey = undefined;
        std.mem.writeInt(u32, &bytes, @truncate(world.random.next()), .little);
        return bytes;
    }

    /// The key of a frame that the subject writes: a client's, and none at a server (RFC 6455
    /// §5.1).
    pub fn subject_key(world: *World) ?frame.MaskKey {
        return if (world.plan.role == .client) world.key() else null;
    }

    /// Adds one thing that happened to the run's CRC-32.
    pub fn fold(world: *World, tag: u8, value: u64) void {
        var bytes: [1 + @sizeOf(u64)]u8 = undefined;
        bytes[0] = tag;
        std.mem.writeInt(u64, bytes[1..], value, .little);
        world.crc32.update(&bytes);
    }

    /// Adds the false value the peer drew to the run's CRC-32.
    pub fn fold_false(world: *World, value: u64) void {
        world.fold(tag_false, value);
    }

    /// Adds what the program's reads answered to the run's CRC-32.
    pub fn fold_query(world: *World, value: u64) void {
        world.fold(tag_query, value);
    }

    /// Whether the connection failed or closed, so that it reads and writes no more.
    pub fn ended(world: *const World) bool {
        return world.connection.failure != null or world.transport_closed or world.connection.closed();
    }

    /// Starts a unit of the peer's bytes. `unit_end` keeps all of it, or none.
    pub fn unit_begin(world: *World) void {
        assert(!world.wire_full);
        world.mark = .{
            .queued_len = world.queued_len,
            .expected_len = world.expected_in.len,
            .peer_closed = world.peer_closed,
            .content_known = world.content_known,
        };
        // A unit's records take no more room than its longest message and a few bytes for each
        // frame. A unit that may find no room for them writes nothing.
        if (world.expected_in.room() < limits.record_room_min) world.wire_full = true;
    }

    /// The records of the peer's frames, for a unit to add its own: null when the unit has no
    /// room, and after a false value.
    pub fn records(world: *World) ?*Expected {
        if (world.wire_full or !world.content_known) return null;
        return &world.expected_in;
    }

    /// Ends the unit: when a write of it found no room, the peer wrote none of it.
    pub fn unit_end(world: *World) void {
        if (!world.wire_full) {
            world.counts.units += 1;
            world.fold(tag_unit, world.queued_len - world.mark.queued_len);
            return;
        }
        world.wire_full = false;
        world.queued_len = world.mark.queued_len;
        world.expected_in.truncate(world.mark.expected_len);
        world.peer_closed = world.mark.peer_closed;
        world.content_known = world.mark.content_known;
        world.counts.units_blocked += 1;
    }

    /// Writes `bytes` after the peer's last byte, or notes that the unit has no room.
    pub fn append(world: *World, bytes: []const u8) void {
        if (world.wire_full) return;
        if (bytes.len > world.wire.len - world.queued_len) {
            world.wire_full = true;
            return;
        }
        @memcpy(world.wire[world.queued_len..][0..bytes.len], bytes);
        world.queued_len += bytes.len;
    }

    /// Writes one frame of the peer: `head`, the bytes of its header, and `payload`, masked
    /// with `mask_key` when the header names one (RFC 6455 §5.3).
    pub fn append_frame(world: *World, head: []const u8, payload: []const u8, mask_key: ?frame.MaskKey) void {
        if (head.len + payload.len > world.wire.len - world.queued_len) world.wire_full = true;
        world.append(head);
        const start = world.queued_len;
        world.append(payload);
        if (world.wire_full) return;
        if (mask_key) |held| frame.mask(world.wire[start..world.queued_len], held, 0);
    }

    /// The first `len` bytes of `output` for a call to write into, with the guard set after them.
    pub fn room(world: *World, len: usize) []u8 {
        assert(len <= limits.output_len);
        @memset(world.output[len..][0..limits.guard_len], guard_byte);
        return world.output[0..len];
    }

    /// Counts a call that can refuse, and returns the bytes it wrote, or null for its refusal.
    pub fn written(world: *World, result: anyerror!usize, room_len: usize) Violation!?usize {
        world.counts.calls += 1;
        const len = result catch |refusal| {
            world.counts.calls_refused += 1;
            world.fold(tag_refused, std.hash.Crc32.hash(@errorName(refusal)));
            try check_guard(&world.output, room_len);
            return null;
        };
        if (len > room_len) return error.WrittenPastRoom;
        try check_guard(&world.output, room_len);
        world.crc32.update(world.output[0..len]);
        world.fold(tag_written, len);
        return len;
    }

    /// The transport closed: the peer closed it, or the program did (RFC 6455 §7.1.1).
    pub fn close_transport(world: *World) Violation!void {
        const clean_expected = world.transport_closed or (world.out_closed and world.close_in.seen);
        const closed = world.connection.transport_closed();
        // RFC 6455 §7.1.4: the connection closed cleanly when both Close frames passed.
        if (closed.clean != clean_expected) return error.StateDiffers;
        world.transport_closed = true;
        world.counts.closes += 1;
        world.counts.closes_clean += @intFromBool(closed.clean);
        world.fold(tag_closed, @intFromBool(closed.clean));
    }

    /// Calls `receive` once with the bytes the program holds, and returns whether it consumed
    /// bytes or returned an event.
    pub fn receive_once(world: *World) Violation!bool {
        const input = world.wire[0..world.delivered_len];
        const decoded = world.decoded_room();
        world.counts.receives += 1;
        const received = world.connection.receive(input, decoded) catch {
            return world.on_refusal();
        };
        if (received.consumed > input.len) return error.ConsumedPastInput;
        try check_guard(&world.decoded, decoded.len);
        if (received.event) |event| try world.on_event(event, input, decoded);
        world.fold(tag_received, received.consumed);
        world.consume(received.consumed);
        return received.consumed > 0 or received.event != null;
    }

    /// The room `receive` decompresses a message into, which may be none.
    fn decoded_room(world: *World) []u8 {
        const len = world.pick(usize, &limits.decoded_rooms);
        @memset(world.decoded[len..][0..limits.guard_len], guard_byte);
        return world.decoded[0..len];
    }

    fn on_refusal(world: *World) Violation!bool {
        const failure = world.connection.failure orelse return error.FailureNotRecorded;
        if (world.plan.shape == .honest) return error.HonestPeerRefused;
        if (world.failure_counted) return false;
        world.failure_counted = true;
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
            .data, .ping, .pong => |bytes| {
                if (bytes.len > 0 and !within(input, bytes) and !within(decoded, bytes)) return error.DataOutsideBuffers;
                world.crc32.update(bytes);
            },
            .close => |closing| world.close_in = .{ .seen = true, .code = closing.code },
            .message, .end => {},
        }
        if (event == .ping) {
            world.last_ping_len = @intCast(event.ping.len);
            @memcpy(world.last_ping[0..event.ping.len], event.ping);
        }
        // The events of a false value, and each event after it, have no record.
        if (world.expected_in.len == 0 and !world.content_known) return;
        if (!world.expected_in.takes(event)) return error.EventDiffers;
        world.counts.events_compared += 1;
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

/// Requires the guard after a room of `room_len` bytes in `buffer` to be as the driver set it.
fn check_guard(buffer: []const u8, room_len: usize) Violation!void {
    for (buffer[room_len..][0..limits.guard_len]) |byte| {
        if (byte != guard_byte) return error.WrittenPastRoom;
    }
}

/// Whether `part` lies inside `whole`.
fn within(whole: []const u8, part: []const u8) bool {
    const start = @intFromPtr(whole.ptr);
    const first = @intFromPtr(part.ptr);
    return first >= start and first + part.len <= start + whole.len;
}

const coin_sides: u64 = 2;

/// The byte the driver writes after each room, which no call may change.
const guard_byte: u8 = 0xa5;

const tag_life: u8 = 0xf0;
const tag_unit: u8 = 0xf1;
const tag_refused: u8 = 0xf2;
const tag_written: u8 = 0xf3;
const tag_closed: u8 = 0xf5;
const tag_received: u8 = 0xf6;
const tag_failed: u8 = 0xf7;
const tag_event: u8 = 0xf8;
const tag_false: u8 = 0xf9;
const tag_query: u8 = 0xfa;
