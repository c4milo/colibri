//! What a connection writes (RFC 6455 §5 and §6): one frame a call, into the caller's buffer.
//!
//! A client masks each frame with four bytes that the caller draws from its random source, new
//! for each frame (RFC 6455 §5.3). A server masks none (§5.1). So each write call takes the key,
//! and a server passes null.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const utf8 = @import("stdx").unicode.utf8;
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const deflate = @import("../deflate.zig");
const connection_module = @import("connection.zig");

const protocol = constants.protocol;
const Connection = connection_module.Connection;
const Close = connection_module.Close;
const Kind = connection_module.Kind;
const SendError = Connection.SendError;

/// What a data write names.
pub const Data = struct {
    /// The kind of the message. Each call of one message names the same kind.
    kind: Kind,
    /// Whether the call's payload ends the message. The message ends with the frame for which
    /// `Sent.ended` is true: the one that holds the payload's last byte, or for a compressed
    /// message whose payload already left, a frame with none.
    last: bool = true,
    /// A client's masking key for the frame: four bytes from the caller's random source, new for
    /// each call (RFC 6455 §5.3). A server passes null.
    mask_key: ?frame.MaskKey = null,
    /// The encoder that compresses the message (RFC 7692 §7.2.1), or null for a message that
    /// is sent as it is. Each call of one message names the same encoder, and no other message
    /// uses that encoder until this one ends.
    encoder: ?*deflate.Encoder = null,
};

/// What a data write did.
pub const Sent = struct {
    /// Bytes of the payload that the call took.
    consumed: usize,
    /// Bytes of the output that hold the frame. 0 when the call wrote none.
    written: usize,
    /// Whether the frame ends the message.
    ended: bool,
};

/// Whether the connection takes a data frame, a Ping or a Pong. RFC 6455 §5.5.1: an endpoint
/// sends no data frame after its Close frame. After the peer's Close, the Close that answers
/// it is all this side sends.
fn open(connection: *const Connection) bool {
    return connection.failure == null and !connection.close_sent and !connection.close_received;
}

pub fn write_data(connection: *Connection, output: []u8, payload: []const u8, data: Data) SendError!Sent {
    // RFC 6455 §5.1: a client masks each frame, and a server masks none.
    assert((connection.role == .client) == (data.mask_key != null));
    // RFC 6455 §5.5.1: an endpoint sends no data frame after its Close frame.
    if (!open(connection)) return error.Closing;
    const compressed = data.encoder != null;
    if (connection.sending) |kind| {
        // RFC 6455 §5.4: the fragments of one message are not interleaved with another's.
        if (kind != data.kind or connection.sending_compressed != compressed) return error.MessageInProgress;
    } else if (compressed and connection.agreed == null) {
        // RFC 7692 §5: both endpoints use the extension only once the server accepted it.
        return error.ExtensionNotAgreed;
    }
    const sent = if (data.encoder) |encoder|
        try write_compressed(connection, output, payload, data, encoder)
    else
        try write_plain(connection, output, payload, data);
    connection.sending = if (sent.ended) null else data.kind;
    connection.sending_compressed = compressed and !sent.ended;
    connection.sending_started = !sent.ended and (connection.sending_started or sent.written > 0);
    return sent;
}

pub inline fn write_data_header(connection: *Connection, output: []u8, payload_len: u64, data: Data) SendError!usize {
    // RFC 6455 §5.1: a client masks each frame, and a server masks none.
    assert((connection.role == .client) == (data.mask_key != null));
    // RFC 7692 §7.2.1: a compressed frame's payload is the encoder's, which `write_data` writes.
    assert(data.encoder == null);
    // RFC 6455 §5.5.1: an endpoint sends no data frame after its Close frame.
    if (!open(connection)) return error.Closing;
    if (connection.sending) |kind| {
        // RFC 6455 §5.4: the fragments of one message are not interleaved with another's.
        if (kind != data.kind or connection.sending_compressed) return error.MessageInProgress;
    }
    const header: frame.Header = .{ .fin = data.last, .opcode = opcode_of(connection, data.kind), .mask_key = data.mask_key, .payload_len = payload_len };
    if (frame.header_len(payload_len, data.mask_key != null) > output.len) return error.NoSpaceLeft;
    const written = frame.write_header(output, header) catch unreachable;
    connection.sending = if (data.last) null else data.kind;
    connection.sending_started = !data.last;
    return written;
}

/// The opcode of the next frame of the message being written (RFC 6455 §5.4): the kind's for
/// the first frame, and a continuation for each later one.
fn opcode_of(connection: *const Connection, kind: Kind) frame.Opcode {
    if (connection.sending_started) return .continuation;
    return switch (kind) {
        .text => .text,
        .binary => .binary,
    };
}

/// The most bytes of a payload of `payload_len` that one frame in `space` bytes holds.
fn payload_fit(space: usize, payload_len: usize, masked: bool) usize {
    if (payload_len <= space and frame.header_len(payload_len, masked) <= space - payload_len) return payload_len;
    // A frame that fills the space has a header no longer than one for `space` bytes of payload.
    return space -| frame.header_len(space, masked);
}

fn write_plain(connection: *const Connection, output: []u8, payload: []const u8, data: Data) SendError!Sent {
    const masked = data.mask_key != null;
    const take = payload_fit(output.len, payload.len, masked);
    const ended = data.last and take == payload.len;
    if (take == 0) {
        if (payload.len > 0 or (ended and frame.header_len(0, masked) > output.len)) return error.NoSpaceLeft;
        // A call with no bytes that does not end the message writes no frame.
        if (!ended) return .{ .consumed = 0, .written = 0, .ended = false };
    }
    const header: frame.Header = .{ .fin = ended, .opcode = opcode_of(connection, data.kind), .mask_key = data.mask_key, .payload_len = take };
    const written = write_frame(output, header, payload[0..take]) catch unreachable;
    return .{ .consumed = take, .written = written, .ended = ended };
}

fn write_compressed(connection: *Connection, output: []u8, payload: []const u8, data: Data, encoder: *deflate.Encoder) SendError!Sent {
    // The payload is compressed past the longest header a frame in this space takes, and moves
    // down once its length says how long the header is.
    const reserved = frame.header_len(output.len, data.mask_key != null);
    // Space for the header, for the four bytes the encoder holds back, and for one byte more.
    if (output.len <= reserved + protocol.deflate_tail.len) return error.NoSpaceLeft;
    const compressed = connection.deflating.compress(encoder, payload, output[reserved..], data.last, connection.cpu_features);
    // A call that neither wrote a payload byte nor ended the message writes no frame. The
    // encoder may end a message with no byte left to send: the frames before it hold the whole
    // payload, and the four bytes held back are the ones RFC 7692 §7.2.1 removes. The frame
    // that ends such a message has no payload (RFC 6455 §5.2: FIN on the final fragment).
    if (compressed.written == 0 and !compressed.ended) {
        return .{ .consumed = compressed.consumed, .written = 0, .ended = false };
    }
    assert(compressed.written > 0 or connection.sending_started);
    const header: frame.Header = .{
        .fin = compressed.ended,
        // RFC 7692 §6.1: the "Per-Message Compressed" bit is set on the first frame of a
        // compressed message, and on no other.
        .rsv1 = !connection.sending_started,
        .opcode = opcode_of(connection, data.kind),
        .mask_key = data.mask_key,
        .payload_len = compressed.written,
    };
    const header_len = frame.write_header(output, header) catch unreachable;
    assert(header_len <= reserved);
    const body = output[header_len..][0..compressed.written];
    @memmove(body, output[reserved..][0..compressed.written]);
    if (data.mask_key) |key| frame.mask(body, key, 0);
    return .{ .consumed = compressed.consumed, .written = header_len + compressed.written, .ended = compressed.ended };
}

/// Writes one frame whole: its header, then `payload`, masked with the header's key.
fn write_frame(output: []u8, header: frame.Header, payload: []const u8) error{NoSpaceLeft}!usize {
    assert(header.payload_len == payload.len);
    const header_len = frame.header_len(payload.len, header.mask_key != null);
    if (payload.len > output.len or header_len > output.len - payload.len) return error.NoSpaceLeft;
    const written = frame.write_header(output, header) catch unreachable;
    assert(written == header_len);
    const body = output[header_len..][0..payload.len];
    @memcpy(body, payload);
    // RFC 6455 §5.3: a client masks the payload with the key in the frame.
    if (header.mask_key) |key| frame.mask(body, key, 0);
    return header_len + payload.len;
}

pub fn write_control(connection: *Connection, output: []u8, opcode: frame.Opcode, payload: []const u8, mask_key: ?frame.MaskKey) SendError!usize {
    assert(opcode == .ping or opcode == .pong);
    assert((connection.role == .client) == (mask_key != null));
    // RFC 6455 §7.1.2: after its Close frame an endpoint sends no further data, and after the
    // peer's the Close frame that answers it is all it sends (§5.5.1).
    if (!open(connection)) return error.Closing;
    // RFC 6455 §5.5: all control frames MUST have a payload length of 125 bytes or less.
    if (payload.len > protocol.control_payload_len_max) return error.PayloadTooLong;
    return write_frame(output, .{ .opcode = opcode, .mask_key = mask_key, .payload_len = payload.len }, payload);
}

pub fn write_close(connection: *Connection, output: []u8, close: Close, mask_key: ?frame.MaskKey) SendError!usize {
    assert((connection.role == .client) == (mask_key != null));
    // RFC 6455 §7.1.2: an endpoint starts the closing handshake once. A connection that failed
    // writes the Close frame that reports its failure itself.
    if (connection.close_sent or connection.failure != null) return error.Closing;
    const written = try write_close_frame(connection, output, close, mask_key);
    sent_close(connection);
    return written;
}

fn write_close_frame(connection: *const Connection, output: []u8, close: Close, mask_key: ?frame.MaskKey) SendError!usize {
    const code = close.code orelse {
        // RFC 6455 §5.5.1: a body starts with the status code, so a reason needs one.
        if (close.reason.len > 0) return error.CloseCodeInvalid;
        return write_frame(output, .{ .opcode = .close, .mask_key = mask_key, .payload_len = 0 }, "");
    };
    // RFC 6455 §7.4.1: 1005, 1006 and 1015 MUST NOT be set in a Close frame. §7.4.2: codes
    // under 1000 are not used, and no range holds a code past 4999.
    if (!code.is_sendable()) return error.CloseCodeInvalid;
    // RFC 6455 §5.5: a control frame holds 125 bytes of payload at most.
    if (close.reason.len > protocol.close_reason_len_max) return error.PayloadTooLong;
    // RFC 6455 §5.5.1: the reason is UTF-8.
    if (!utf8.is_valid(close.reason, connection.cpu_features)) return error.ReasonInvalid;
    const body_len = protocol.close_code_len + close.reason.len;
    const header: frame.Header = .{ .opcode = .close, .mask_key = mask_key, .payload_len = body_len };
    const header_len = frame.header_len(body_len, mask_key != null);
    if (header_len + body_len > output.len) return error.NoSpaceLeft;
    var writer = core.Writer.init(output[0 .. header_len + body_len]);
    writer.advance(frame.write_header(output, header) catch unreachable);
    writer.write_int_big(u16, @intFromEnum(code)) catch unreachable;
    writer.write_bytes(close.reason) catch unreachable;
    assert(writer.remaining_len() == 0);
    if (mask_key) |key| frame.mask(output[header_len..][0..body_len], key, 0);
    return header_len + body_len;
}

/// This side's Close frame left: it writes no data frame after it (RFC 6455 §5.5.1).
fn sent_close(connection: *Connection) void {
    connection.close_sent = true;
    connection.close_unsent = false;
    connection.pong_unsent = false;
    connection.sending = null;
    connection.sending_compressed = false;
    connection.sending_started = false;
    connection.deflating.reset();
}

pub fn write_pending(connection: *Connection, output: []u8, mask_key: ?frame.MaskKey) usize {
    assert((connection.role == .client) == (mask_key != null));
    if (connection.pong_unsent) {
        // RFC 6455 §5.5.3: a Pong carries the payload of the Ping it answers.
        const payload = connection.pong[0..connection.pong_len];
        const written = write_frame(output, .{ .opcode = .pong, .mask_key = mask_key, .payload_len = payload.len }, payload) catch return 0;
        connection.pong_unsent = false;
        return written;
    }
    if (connection.close_unsent) {
        // The code is the peer's, which `receive` held to RFC 6455 §7.4, or a failure's.
        const written = write_close_frame(connection, output, .{ .code = connection.close_unsent_code }, mask_key) catch |failure| switch (failure) {
            error.NoSpaceLeft => return 0,
            else => unreachable,
        };
        sent_close(connection);
        return written;
    }
    return 0;
}
