//! The peer of the websocket hostile check (`websocket_hostile_check.zig`): one unit a step.
//! A unit is whole frames, which the peer writes at the end of `World.wire`: a data message in
//! one frame or in fragments, compressed or not, a Ping, a Pong, the peer's Close frame, or the
//! close of the transport. The peer adds a record of each frame, which the subject's events
//! are held to (`websocket_hostile_expected.zig`).
//!
//! One unit in `hostile_one_in` holds a value that an honest peer never sends
//! (`websocket_hostile_peer_false.zig`), unless the seed's peer is honest. After the peer's
//! Close frame, each unit is bytes that the subject discards (RFC 6455 §1.4).
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const websocket = @import("websocket");
const websocket_hostile_world = @import("websocket_hostile_world.zig");
const websocket_hostile_pattern = @import("websocket_hostile_pattern.zig");
const websocket_hostile_peer_false = @import("websocket_hostile_peer_false.zig");

const limits = sim.constants.websocket_hostile;
const protocol = websocket.constants.protocol;
const frame = websocket.frame;
const World = websocket_hostile_world.World;
const Violation = websocket_hostile_world.Violation;

/// What the peer does at one step.
pub const Kind = enum(u8) {
    /// A data message that an honest peer sends.
    message,
    ping,
    pong,
    /// The peer's Close frame.
    close,
    /// A frame or a message with a false value.
    false_value,
    /// Bytes after the peer's Close frame.
    after_close,
    /// The close of the transport.
    transport,
    /// Nothing: the transport is closed.
    idle,
};

/// One honest unit in this many is a Ping, and one a Pong. The others are data messages.
const control_one_in: u64 = 8;
/// One fragment of a message that is not compressed in this many has a control frame after it
/// (RFC 6455 §5.4).
const between_one_in: u64 = 4;

/// The reasons an honest Close frame carries (RFC 6455 §5.5.1).
const close_reasons = [_][]const u8{ "", "bye", "caf\u{e9}", "r" ** protocol.close_reason_len_max };
/// One Close frame in this many has no body.
const close_empty_one_in: u64 = 4;

pub fn step(world: *World) Violation!Kind {
    if (world.transport_closed) return .idle;
    if (world.one_in(limits.ending_one_in)) {
        try world.close_transport();
        return .transport;
    }
    world.unit_begin();
    const kind = unit(world);
    world.unit_end();
    return kind;
}

fn unit(world: *World) Kind {
    if (world.peer_closed) {
        noise(world);
        return .after_close;
    }
    if (world.hostile()) {
        websocket_hostile_peer_false.unit(world);
        return .false_value;
    }
    if (world.one_in(limits.close_one_in)) {
        close(world);
        return .close;
    }
    if (world.one_in(control_one_in)) {
        control(world, .ping);
        return .ping;
    }
    if (world.one_in(control_one_in)) {
        control(world, .pong);
        return .pong;
    }
    message(world);
    return .message;
}

/// Whether the subject's peer masks its frames: a client does, so the peer of a server (RFC
/// 6455 §5.1).
pub fn masks(world: *const World) bool {
    return world.plan.role == .server;
}

/// Writes one frame as an honest peer of the subject does.
pub fn put(world: *World, header: frame.Header, payload: []const u8) void {
    assert(header.payload_len == payload.len and header.mask_key == null);
    var held = header;
    held.mask_key = if (masks(world)) world.key() else null;
    var head: [protocol.frame_header_len_max]u8 = undefined;
    const head_len = frame.write_header(&head, held) catch unreachable;
    world.append_frame(head[0..head_len], payload, held.mask_key);
    if (!world.wire_full and payload.len > std.math.maxInt(u16)) world.counts.long_read += 1;
}

/// Bytes that are no frame of the peer's: any bytes, which the subject discards after the
/// peer's Close frame.
pub fn noise(world: *World) void {
    var bytes: [limits.noise_len_max]u8 = undefined;
    const len = world.random.between(1, bytes.len);
    for (bytes[0..len]) |*byte| byte.* = @truncate(world.random.next());
    world.append(bytes[0..len]);
}

/// A Ping or a Pong, with its record.
fn control(world: *World, opcode: frame.Opcode) void {
    const payload = websocket_hostile_pattern.binary[0..world.pick(usize, &limits.control_lens)];
    put(world, .{ .opcode = opcode, .payload_len = payload.len }, payload);
    const records = world.records() orelse return;
    if (opcode == .ping) records.ping(payload) else records.pong(payload);
}

/// The peer's Close frame (RFC 6455 §5.5.1), with its record. The peer writes no frame after it.
fn close(world: *World) void {
    var body: [protocol.control_payload_len_max]u8 = undefined;
    var len: usize = 0;
    if (!world.one_in(close_empty_one_in)) {
        const reason = world.pick([]const u8, &close_reasons);
        std.mem.writeInt(u16, body[0..protocol.close_code_len], world.pick(u16, &limits.close_codes), .big);
        @memcpy(body[protocol.close_code_len..][0..reason.len], reason);
        len = protocol.close_code_len + reason.len;
    }
    put(world, .{ .opcode = .close, .payload_len = len }, body[0..len]);
    if (world.records()) |records| records.close(body[0..len]);
    world.peer_closed = true;
}

/// The bytes of a message of `kind` and of `len` bytes at most. A text ends between two
/// characters (RFC 6455 §5.6).
pub fn payload_of(kind: websocket.Kind, len: usize) []const u8 {
    if (kind == .binary) return websocket_hostile_pattern.binary[0..len];
    const text = &websocket_hostile_pattern.text;
    var end = len;
    // Bounded: a character holds three continuation bytes at most (RFC 3629 §3).
    for (0..continuation_bytes_max) |_| {
        if (end == 0 or !is_continuation(text[end])) break;
        end -= 1;
    }
    return text[0..end];
}

/// Whether `byte` continues a character of UTF-8 (RFC 3629 §3): its top bits are 10.
fn is_continuation(byte: u8) bool {
    return byte & continuation_mask == continuation_bits;
}
const continuation_bytes_max = 3;
const continuation_mask: u8 = 0xc0;
const continuation_bits: u8 = 0x80;

/// Compresses `plain` as the payload of one message (RFC 7692 §7.2.1), into `World.scratch`.
pub fn compress(world: *World, plain: []const u8) []const u8 {
    world.peer_encoder.init(.none());
    const progress = world.peer_encoder.encode(plain, &world.scratch, .flush);
    assert(progress.status == .needs_input and progress.consumed == plain.len);
    // RFC 7692 §7.2.3.6: a message of no bytes is the header bits of an empty stored block.
    if (progress.written == 0) return &protocol.deflate_empty;
    // RFC 7692 §7.2.1: the sender removes the four bytes that end the flush.
    assert(std.mem.endsWith(u8, world.scratch[0..progress.written], &protocol.deflate_tail));
    return world.scratch[0 .. progress.written - protocol.deflate_tail.len];
}

/// An honest data message: one frame or fragments, compressed where the handshake agreed it
/// and the seed draws it, with its records.
fn message(world: *World) void {
    const kind: websocket.Kind = if (world.coin()) .text else .binary;
    var len = world.pick(usize, &limits.payload_lens);
    if (world.one_in(limits.long_one_in)) len = limits.payload_len_long;
    // RFC 6455 §10.4: an honest peer sends no message past the limit the subject states.
    const plain = payload_of(kind, @intCast(@min(len, world.message_len_max)));
    var compressed = world.agreed and world.coin();
    const deflated = if (compressed) compress(world, plain) else plain;
    // Nor a compressed message whose payload passes the limit (decision 191 as amended on
    // 2026-12-20). RFC 7692 §6 lets it send that message uncompressed.
    if (deflated.len > world.message_len_max) compressed = false;
    if (world.records()) |records| records.message(kind);
    if (compressed) {
        world.counts.compressed_read += 1;
        if (world.records()) |records| records.data(plain);
        fragments(world, kind, deflated, true);
    } else {
        fragments(world, kind, plain, false);
    }
    if (world.records()) |records| records.end();
}

/// Writes `body` as the frames of one message (RFC 6455 §5.4). The fragments of a message that
/// is not compressed add their own records, and a control frame may follow one.
fn fragments(world: *World, kind: websocket.Kind, body: []const u8, compressed: bool) void {
    const count = world.random.between(1, limits.fragments_max);
    var rest = body;
    for (0..count) |index| {
        const last = index + 1 == count;
        const take: usize = if (last) rest.len else @intCast(world.random.below(rest.len + 1));
        // RFC 7692 §6.1: the first frame of a compressed message alone has RSV1.
        put(world, .{ .fin = last, .rsv1 = compressed and index == 0, .opcode = fragment_opcode(kind, index), .payload_len = take }, rest[0..take]);
        if (!compressed) after_fragment(world, rest[0..take], last);
        rest = rest[take..];
    }
}

/// The opcode of fragment `index` of a message of `kind` (RFC 6455 §5.4): the kind's for the
/// first, and a continuation for each other.
fn fragment_opcode(kind: websocket.Kind, index: usize) frame.Opcode {
    if (index > 0) return .continuation;
    return if (kind == .text) .text else .binary;
}

/// Adds the record of a fragment that is not compressed, and a control frame after one that is
/// not the last, once in `between_one_in`.
fn after_fragment(world: *World, bytes: []const u8, last: bool) void {
    if (world.records()) |records| records.data(bytes);
    if (!last and world.one_in(between_one_in)) control(world, if (world.coin()) .ping else .pong);
}
