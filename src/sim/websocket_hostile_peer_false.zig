//! The false values of the websocket hostile check's peer (`websocket_hostile_peer.zig`): a
//! unit that an honest peer never sends. Each breaks one rule of RFC 6455 or RFC 7692, which
//! the subject must answer with a failure and never with a halt (decision 187).
//!
//! The subject's events from a false value on are held to no record: the unit clears
//! `World.content_known`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const websocket = @import("websocket");
const websocket_hostile_world = @import("websocket_hostile_world.zig");
const websocket_hostile_peer = @import("websocket_hostile_peer.zig");
const websocket_hostile_pattern = @import("websocket_hostile_pattern.zig");

const limits = sim.constants.websocket_hostile;
const protocol = websocket.constants.protocol;
const frame = websocket.frame;
const World = websocket_hostile_world.World;

/// The false values, each named for the rule it breaks.
pub const False = enum(u8) {
    /// RFC 6455 §5.1: a frame with the mask bit of the other role.
    mask,
    /// RFC 6455 §5.2: a reserved bit that no extension defines.
    reserved,
    /// RFC 6455 §5.2: an opcode that the RFC reserves.
    opcode,
    /// RFC 6455 §5.5: a control frame of more than 125 bytes, and one that is a fragment.
    control_long,
    control_fragment,
    /// RFC 6455 §5.2: a length in more bytes than it needs, and one with the top bit set.
    length_long_form,
    length_top_bit,
    /// RFC 6455 §5.4: a continuation frame with no message, and a message inside another.
    continuation,
    interleaved,
    /// RFC 7692 §6.1: the compressed bit on a control frame, and on a continuation frame.
    compressed_control,
    compressed_continuation,
    /// RFC 6455 §7.4: a Close frame with a status code that no endpoint sends, with a body of
    /// one byte, and with a reason that is not UTF-8.
    close_code,
    close_short,
    close_reason,
    /// RFC 6455 §5.6: a text message that is not UTF-8, and one that ends inside a character.
    text_invalid,
    text_cut,
    /// RFC 6455 §10.4: a message past the subject's limit, plain and compressed.
    too_big,
    too_big_compressed,
    /// RFC 7692 §7.2.2: a compressed message that is no DEFLATE.
    deflate_corrupt,
    /// Bytes that are no frame.
    noise,
};

const falses = std.enums.values(False);

/// The forms of a header's length (RFC 6455 §5.2).
const Form = enum { short, two, eight };

/// A frame's header as a false peer writes it: any first byte, and a length in any form.
const Raw = struct {
    first: u8,
    /// Whether the frame is masked as an honest peer of the subject masks.
    masked_as_role: bool = true,
    form: Form = .short,
    len: u64,
};

const fin = protocol.fin_bit;
const opcode_text: u8 = @intFromEnum(frame.Opcode.text);
const opcode_binary: u8 = @intFromEnum(frame.Opcode.binary);
const opcode_continuation: u8 = @intFromEnum(frame.Opcode.continuation);
const opcode_ping: u8 = @intFromEnum(frame.Opcode.ping);
const opcode_close: u8 = @intFromEnum(frame.Opcode.close);

/// The opcodes RFC 6455 §5.2 reserves: 3 to 7 for data frames, and 0xB to 0xF for control
/// frames. The first and the last of each.
const opcode_data_reserved_first: u8 = 0x3;
const opcode_data_reserved_last: u8 = 0x7;
const opcode_control_reserved_first: u8 = 0xb;
const opcode_control_reserved_last: u8 = 0xf;
const opcodes_reserved = [_]u8{ opcode_data_reserved_first, opcode_data_reserved_last, opcode_control_reserved_first, opcode_control_reserved_last };
/// The top bit of a length of 64 bits, which RFC 6455 §5.2 requires to be 0.
const length_top_bit: u64 = 1 << (@bitSizeOf(u64) - 1);
/// A byte that no UTF-8 text holds (RFC 3629 §3).
const byte_never_utf8 = "\xff";
/// The first byte of a character of three bytes, with no byte after it.
const character_cut = "\xe2";
/// A DEFLATE block of the reserved type 3, with BFINAL set (RFC 1951 §3.2.3).
const block_reserved = "\x07\x00";

pub fn unit(world: *World) void {
    world.content_known = false;
    const drawn = world.pick(False, falses);
    world.fold_false(@intFromEnum(drawn));
    switch (drawn) {
        .mask => put(world, .{ .first = fin | opcode_text, .masked_as_role = false, .len = 1 }, "x"),
        .reserved => reserved(world),
        .opcode => put(world, .{ .first = fin | world.pick(u8, &opcodes_reserved), .len = 0 }, ""),
        .control_long => put(world, .{ .first = fin | opcode_ping, .form = .two, .len = limits.control_len_past }, websocket_hostile_pattern.binary[0..limits.control_len_past]),
        .control_fragment => put(world, .{ .first = opcode_ping, .len = 0 }, ""),
        .length_long_form => length_long_form(world),
        .length_top_bit => put(world, .{ .first = fin | opcode_binary, .form = .eight, .len = length_top_bit | 1 }, "x"),
        .continuation => put(world, .{ .first = fin | opcode_continuation, .len = 1 }, "x"),
        .interleaved => {
            put(world, .{ .first = opcode_text, .len = 1 }, "a");
            put(world, .{ .first = fin | opcode_text, .len = 1 }, "b");
        },
        .compressed_control => put(world, .{ .first = fin | protocol.rsv1_bit | opcode_ping, .len = 0 }, ""),
        .compressed_continuation => {
            put(world, .{ .first = opcode_binary, .len = 1 }, "a");
            put(world, .{ .first = fin | protocol.rsv1_bit | opcode_continuation, .len = 1 }, "b");
        },
        .close_code, .close_short, .close_reason => close(world, drawn),
        .text_invalid => text(world, "ab" ++ byte_never_utf8 ++ "cd"),
        .text_cut => text(world, "ab" ++ character_cut),
        .too_big => too_big(world, false),
        .too_big_compressed => too_big(world, world.agreed),
        .deflate_corrupt => put(world, .{ .first = fin | protocol.rsv1_bit | opcode_binary, .len = block_reserved.len }, block_reserved),
        .noise => websocket_hostile_peer.noise(world),
    }
}

/// Writes a frame with the header `raw` and `payload`, whose length the header may not state.
fn put(world: *World, raw: Raw, payload: []const u8) void {
    var head: [protocol.frame_header_len_max]u8 = undefined;
    var writer = websocket.core.Writer.init(&head);
    const masked = websocket_hostile_peer.masks(world) == raw.masked_as_role;
    writer.write_byte(raw.first) catch unreachable;
    write_length(&writer, raw, if (masked) protocol.mask_bit else 0) catch unreachable;
    const key: ?frame.MaskKey = if (masked) world.key() else null;
    if (key) |held| writer.write_bytes(&held) catch unreachable;
    world.append_frame(writer.written(), payload, key);
}

/// Writes the mask bit and the length of `raw` in its form (RFC 6455 §5.2).
fn write_length(writer: *websocket.core.Writer, raw: Raw, mask_flag: u8) websocket.core.Writer.Error!void {
    switch (raw.form) {
        .short => try writer.write_byte(mask_flag | @as(u8, @intCast(raw.len))),
        .two => {
            try writer.write_byte(mask_flag | protocol.length_is_16);
            try writer.write_int_big(u16, @intCast(raw.len));
        },
        .eight => {
            try writer.write_byte(mask_flag | protocol.length_is_64);
            try writer.write_int_big(u64, raw.len);
        },
    }
}

/// RSV2 or RSV3, which no extension of colibri's defines, or RSV1 where the handshake agreed
/// none (RFC 6455 §5.2).
fn reserved(world: *World) void {
    var bits = [_]u8{ protocol.rsv2_bit, protocol.rsv3_bit, protocol.rsv2_bit | protocol.rsv3_bit, protocol.rsv2_bit };
    if (!world.agreed) bits[bits.len - 1] = protocol.rsv1_bit;
    put(world, .{ .first = fin | world.pick(u8, &bits) | opcode_binary, .len = 1 }, "x");
}

/// A length of 5 bytes in two bytes or in eight, or one of 300 bytes in eight (RFC 6455 §5.2:
/// the minimal number of bytes MUST be used).
fn length_long_form(world: *World) void {
    const payload = websocket_hostile_pattern.binary[0..world.pick(usize, &.{ limits.payload_len_short, limits.payload_len_medium })];
    const form: Form = if (payload.len == limits.payload_len_short and world.coin()) .two else .eight;
    put(world, .{ .first = fin | opcode_binary, .form = form, .len = payload.len }, payload);
}

fn close(world: *World, drawn: False) void {
    var body: [protocol.close_code_len + byte_never_utf8.len]u8 = undefined;
    const code: u16 = if (drawn == .close_code) world.pick(u16, &limits.close_codes_refused) else @intFromEnum(websocket.CloseCode.normal);
    std.mem.writeInt(u16, body[0..protocol.close_code_len], code, .big);
    @memcpy(body[protocol.close_code_len..], byte_never_utf8);
    const len: usize = switch (drawn) {
        .close_code => protocol.close_code_len,
        .close_short => 1,
        .close_reason => body.len,
        else => unreachable,
    };
    put(world, .{ .first = fin | opcode_close, .len = len }, body[0..len]);
}

/// A text message of `bytes`, in one frame or two, compressed where the seed draws it.
fn text(world: *World, bytes: []const u8) void {
    if (world.agreed and world.coin()) {
        const payload = websocket_hostile_peer.compress(world, bytes);
        return put(world, .{ .first = fin | protocol.rsv1_bit | opcode_text, .len = payload.len }, payload);
    }
    if (world.coin()) return put(world, .{ .first = fin | opcode_text, .len = bytes.len }, bytes);
    const cut: usize = @intCast(world.random.below(bytes.len + 1));
    put(world, .{ .first = opcode_text, .len = cut }, bytes[0..cut]);
    put(world, .{ .first = fin | opcode_continuation, .len = bytes.len - cut }, bytes[cut..]);
}

/// A message of one byte more than the subject's limit, where the driver's buffers hold one.
fn too_big(world: *World, compressed: bool) void {
    if (world.message_len_max >= limits.payload_len_long) return websocket_hostile_peer.noise(world);
    const plain = websocket_hostile_pattern.binary[0 .. @as(usize, @intCast(world.message_len_max)) + 1];
    if (compressed) {
        const payload = websocket_hostile_peer.compress(world, plain);
        return put_sized(world, fin | protocol.rsv1_bit | opcode_binary, payload);
    }
    // The first fragment is within the limit, and the second passes it.
    const cut: usize = @intCast(world.random.below(plain.len));
    put_sized(world, opcode_binary, plain[0..cut]);
    put_sized(world, fin | opcode_continuation, plain[cut..]);
}

/// Writes a frame whose header states `payload`'s length in the least bytes.
fn put_sized(world: *World, first: u8, payload: []const u8) void {
    const form: Form = if (payload.len <= protocol.length_short_max) .short else if (payload.len <= std.math.maxInt(u16)) .two else .eight;
    put(world, .{ .first = first, .form = form, .len = payload.len }, payload);
}
