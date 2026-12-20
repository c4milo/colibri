//! A message that one frame holds whole, read in one call (design §8 step 132).
//!
//! `receive_into` gives each message in three events at least: its start, its bytes and its
//! end. One frame holds most messages whole (RFC 6455 §5.2), and all of that frame often is in
//! the bytes a transport read. `peek` finds such a message at the start of an input, and
//! changes nothing: the caller learns the message's length before it chooses where the bytes
//! go. `take` then unmasks them there, and holds a text message to UTF-8.
//!
//! `peek` fails no connection. It returns null at each frame that is not such a message, and
//! at each header that breaks a rule, so `receive_into` reads that frame and each rule of a
//! header stays written once, in `connection_receive.zig`.
const std = @import("std");
const assert = std.debug.assert;
const utf8 = @import("stdx").unicode.utf8;
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const connection_module = @import("connection.zig");
const connection_receive = @import("connection_receive.zig");

const protocol = constants.protocol;
const Connection = connection_module.Connection;
const Kind = connection_module.Kind;

/// A message that one frame holds whole, at the start of an input.
pub const Message = struct {
    kind: Kind,
    /// The bytes of the message.
    len: usize,
    /// The bytes of the frame: its header, then the message.
    frame_len: usize,
    /// The frame's masking key, which `take` reads (RFC 6455 §5.3).
    mask_key: ?frame.MaskKey,
};

pub fn peek(connection: *const Connection, input: []const u8) ?Message {
    // RFC 6455 §7.1.7, §1.4: a failed connection reads nothing more, and neither does one
    // whose peer's Close frame arrived.
    if (connection.failure != null or connection.close_received) return null;
    // RFC 6455 §5.4: a frame starts a message between two messages alone.
    if (connection.reading != null) return null;
    assert(connection.phase == .header);
    if (input.len < protocol.frame_head_len) return null;
    const short = input[1] & protocol.length_mask;
    // RFC 6455 §5.2: a 7-bit length of 126 or 127 says that the length follows the two bytes.
    if (short > protocol.length_short_max) return peek_long(connection, input);
    // RFC 6455 §5.2: the first byte of a whole text or binary message is FIN and the opcode,
    // with no reserved bit. RFC 7692 §6: RSV1 marks a compressed message, which a decoder reads.
    const kind: Kind = switch (input[0]) {
        protocol.fin_bit | @intFromEnum(frame.Opcode.text) => .text,
        protocol.fin_bit | @intFromEnum(frame.Opcode.binary) => .binary,
        else => return null,
    };
    const masked = input[1] & protocol.mask_bit != 0;
    // RFC 6455 §5.1: a client masks each frame it sends, and a server masks none.
    if (masked != (connection.role == .server)) return null;
    // RFC 6455 §10.4: a message past the limit fails the connection, which `receive_into` does.
    if (short > connection.message_len_max) return null;
    // RFC 6455 §5.2: the masking key is the four bytes after the length.
    const header_len = protocol.frame_head_len + @as(usize, if (masked) protocol.mask_key_len else 0);
    const frame_len = header_len + short;
    if (input.len < frame_len) return null;
    const mask_key: ?frame.MaskKey = if (masked) input[protocol.frame_head_len..][0..protocol.mask_key_len].* else null;
    return .{ .kind = kind, .len = short, .frame_len = frame_len, .mask_key = mask_key };
}

/// The message of a frame whose length follows its first two bytes (RFC 6455 §5.2), which
/// `frame.read_header` reads and holds to the rules of that form.
fn peek_long(connection: *const Connection, input: []const u8) ?Message {
    const read = (frame.read_header(input) catch return null) orelse return null;
    const header = &read.header;
    // RFC 6455 §5.2: FIN marks the final fragment, and a text or a binary frame that carries it
    // is a whole message. RFC 7692 §6: RSV1 marks a compressed message.
    if (!header.fin or header.rsv1 or header.rsv2 or header.rsv3) return null;
    const kind: Kind = switch (header.opcode) {
        .text => .text,
        .binary => .binary,
        else => return null,
    };
    // RFC 6455 §5.1: a client masks each frame it sends, and a server masks none.
    if ((header.mask_key != null) != (connection.role == .server)) return null;
    // RFC 6455 §10.4: a message past the limit fails the connection, which `receive_into` does.
    if (header.payload_len > connection.message_len_max) return null;
    if (header.payload_len > input.len - read.len) return null;
    const len: usize = @intCast(header.payload_len);
    return .{ .kind = kind, .len = len, .frame_len = read.len + len, .mask_key = header.mask_key };
}

pub fn take(connection: *Connection, input: []const u8, message: Message, output: []u8) Connection.Error!void {
    assert(connection.failure == null and connection.reading == null);
    assert(output.len == message.len and input.len >= message.frame_len);
    const payload = input[message.frame_len - message.len .. message.frame_len];
    // RFC 6455 §5.3: the payload of a masked frame is unmasked, here into the caller's output.
    if (message.mask_key) |key| frame.mask_copy(output, payload, key, 0) else @memcpy(output, payload);
    // RFC 6455 §5.6: a text message MUST contain valid UTF-8. §8.1: bytes that are not fail
    // the connection.
    if (message.kind == .text and !utf8.is_valid(output, connection.cpu_features)) {
        return connection_receive.fail(connection, error.TextInvalid);
    }
}
