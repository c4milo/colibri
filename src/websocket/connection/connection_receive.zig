//! What a connection reads (RFC 6455 §5): the frames of its peer, in the order §5.4 allows, as
//! the events `Connection.receive` returns.
//!
//! A header is held to the rules that need the connection: the reserved bits (§5.2, RFC 7692
//! §6.1), the mask (§5.1), and the order of the frames of a message (§5.4). `frame.read_header`
//! holds it to the others.
//!
//! `receive` unmasks a payload where the caller's input holds it. `receive_into` reads an input
//! that it does not write, and unmasks each payload into the caller's output in the pass that
//! copies it (design §8 step 132). Both are one function, which `in_place` tells apart at
//! compile time, so each rule of a header is written once.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const utf8 = @import("stdx").unicode.utf8;
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const connection_module = @import("connection.zig");

const protocol = constants.protocol;
const Connection = connection_module.Connection;
const Close = connection_module.Close;
const CloseCode = connection_module.CloseCode;
const Kind = connection_module.Kind;
const Error = Connection.Error;
const Event = Connection.Event;
const Failure = Connection.Failure;
const Received = Connection.Received;

/// Where `receive` stands between two calls.
pub const Phase = enum(u8) {
    /// Before a frame's header.
    header,
    /// In the payload of a data frame.
    payload,
    /// After the last payload byte of a compressed message, before the decoder gave all of it.
    finish,
    /// After a message's last byte, before its `end` event.
    end,
};

/// What `receive` returns when it needs more bytes, or more space for decompressed ones.
const nothing: Received = .{ .consumed = 0, .event = null };

/// The longest character of UTF-8, in bytes (RFC 3629 §3).
const character_len_max = 4;

/// The input of a read: bytes the connection writes for `receive`, and bytes it only reads for
/// `receive_into`.
fn Input(comptime in_place: bool) type {
    return if (in_place) []u8 else []const u8;
}

pub fn receive(connection: *Connection, comptime in_place: bool, input: Input(in_place), decoded: []u8) Error!Received {
    // RFC 6455 §7.1.7: an endpoint that failed the connection MUST NOT continue to process data
    // from its peer.
    if (connection.failure != null) return error.ConnectionFailed;
    // RFC 6455 §1.4: after it receives a Close frame, a peer discards any further data received.
    if (connection.close_received) return .{ .consumed = input.len, .event = null };
    return switch (connection.phase) {
        .header => read_frame(connection, in_place, input, decoded),
        .payload => if (in_place) read_payload(connection, input, decoded) else copy_payload(connection, input, decoded),
        .finish => finish_message(connection, decoded),
        .end => end_message(connection),
    };
}

/// Fails the connection (RFC 6455 §7.1.7): it reads nothing more, and the Close frame that
/// reports `failure` waits unsent.
pub fn fail(connection: *Connection, failure: Failure) Error {
    assert(connection.failure == null);
    connection.failure = failure;
    connection.inflating.release(connection.decoders);
    connection.pong_unsent = false;
    if (!connection.close_sent) {
        connection.close_unsent = true;
        connection.close_unsent_code = close_code_of(failure);
    }
    // RFC 6455 §7.1.7: the connection is failed, and each later `receive` says so.
    return error.ConnectionFailed;
}

/// The status code that reports `failure` (RFC 6455 §7.4.1).
fn close_code_of(failure: Failure) CloseCode {
    return switch (failure) {
        // 1007: data within a message that was not consistent with the type of the message.
        error.TextInvalid, error.DeflateCorrupt => .invalid_payload,
        // 1009: a message that is too big to process.
        error.MessageTooBig => .message_too_big,
        // 1011: an unexpected condition that prevented the endpoint from fulfilling the request.
        error.DecodersExhausted => .internal_error,
        // 1002: a protocol error.
        else => .protocol_error,
    };
}

fn read_frame(connection: *Connection, comptime in_place: bool, input: Input(in_place), decoded: []u8) Error!Received {
    const read = (frame.read_header(input) catch |failure| return fail(connection, failure)) orelse return nothing;
    try check_header(connection, &read.header);
    if (read.header.opcode.is_control()) return read_control(connection, in_place, input, read);
    return read_data_header(connection, in_place, input, decoded, read);
}

inline fn check_header(connection: *Connection, header: *const frame.Header) Error!void {
    // RFC 6455 §5.2: a reserved bit that no negotiated extension defines MUST fail the
    // connection. No extension of colibri's defines RSV2 or RSV3.
    if (header.rsv2 or header.rsv3) return fail(connection, error.ReservedBitSet);
    if (header.rsv1) {
        // RFC 6455 §5.2: RSV1 with no extension agreed fails the connection.
        if (connection.agreed == null) return fail(connection, error.ReservedBitSet);
        // RFC 7692 §6.1: an endpoint that receives a control frame or a non-first fragment
        // with the "Per-Message Compressed" bit MUST fail the connection.
        if (header.opcode != .text and header.opcode != .binary) return fail(connection, error.CompressedBitMisplaced);
    }
    const masked = header.mask_key != null;
    switch (connection.role) {
        // RFC 6455 §5.1: a server MUST close the connection upon receiving a frame that is not
        // masked.
        .server => if (!masked) return fail(connection, error.FrameUnmasked),
        // RFC 6455 §5.1: a client MUST close a connection if it detects a masked frame.
        .client => if (masked) return fail(connection, error.FrameMasked),
    }
}

fn read_control(connection: *Connection, comptime in_place: bool, input: Input(in_place), read: frame.Read) Error!Received {
    assert(read.header.payload_len <= protocol.control_payload_len_max);
    const frame_len = read.len + @as(usize, @intCast(read.header.payload_len));
    // A control frame is read whole: its payload is 125 bytes at most (RFC 6455 §5.5).
    if (input.len < frame_len) return nothing;
    const payload = control_payload(connection, in_place, input[read.len..frame_len], read.header.mask_key);
    const event: Event = switch (read.header.opcode) {
        .ping => ping(connection, payload),
        .pong => .{ .pong = payload },
        .close => .{ .close = try close(connection, payload) },
        .continuation, .text, .binary, _ => unreachable,
    };
    return .{ .consumed = frame_len, .event = event };
}

/// A control frame's payload, unmasked (RFC 6455 §5.3): where the input holds it, or in the
/// connection's `control` for an input the connection does not write. So a control frame is
/// read whatever space the caller has for a message's bytes.
fn control_payload(connection: *Connection, comptime in_place: bool, masked: Input(in_place), mask_key: ?frame.MaskKey) []const u8 {
    if (in_place) {
        if (mask_key) |key| frame.mask(masked, key, 0);
        return masked;
    }
    const payload = connection.control[0..masked.len];
    if (mask_key) |key| frame.mask_copy(payload, masked, key, 0) else @memcpy(payload, masked);
    return payload;
}

fn ping(connection: *Connection, payload: []const u8) Event {
    // RFC 6455 §5.5.2: an endpoint MUST send a Pong in response to a Ping. §5.5.3: the Pong
    // carries the Ping's payload, and an endpoint MAY answer the most recent Ping alone.
    if (!connection.close_sent) {
        @memcpy(connection.pong[0..payload.len], payload);
        connection.pong_len = @intCast(payload.len);
        connection.pong_unsent = true;
    }
    return .{ .ping = payload };
}

fn close(connection: *Connection, payload: []const u8) Error!Close {
    var body: Close = .{};
    if (payload.len > 0) {
        // RFC 6455 §5.5.1: if there is a body, its first two bytes MUST be the status code.
        if (payload.len < protocol.close_code_len) return fail(connection, error.CloseBodyInvalid);
        var reader = core.Reader.init(payload);
        const code: CloseCode = @enumFromInt(reader.take_int_big(u16) catch unreachable);
        // RFC 6455 §7.4.1: 1005, 1006 and 1015 MUST NOT be set in a Close frame. §7.4.2: codes
        // under 1000 are not used, and no range holds a code past 4999.
        if (!code.is_sendable()) return fail(connection, error.CloseCodeInvalid);
        const reason = reader.take_rest();
        // RFC 6455 §5.5.1: the reason is UTF-8. §8.1: bytes that are not fail the connection.
        if (!utf8.is_valid(reason, connection.cpu_features)) return fail(connection, error.TextInvalid);
        body = .{ .code = code, .reason = reason };
    }
    connection.close_received = true;
    connection.inflating.release(connection.decoders);
    connection.pong_unsent = false;
    // RFC 6455 §5.5.1: an endpoint that receives a Close frame and did not send one MUST send
    // one in response, and typically echoes the status code it received.
    if (!connection.close_sent) {
        connection.close_unsent = true;
        connection.close_unsent_code = body.code;
    }
    return body;
}

fn read_data_header(connection: *Connection, comptime in_place: bool, input: Input(in_place), decoded: []u8, read: frame.Read) Error!Received {
    const header = &read.header;
    const first = header.opcode != .continuation;
    if (first) {
        // RFC 6455 §5.4: the fragments of one message MUST NOT be interleaved between the
        // fragments of another message.
        if (connection.reading != null) return fail(connection, error.MessageInterleaved);
        try start_message(connection, header);
    } else {
        // RFC 6455 §5.4: a continuation frame continues a fragmented message, and none is open.
        if (connection.reading == null) return fail(connection, error.ContinuationUnexpected);
    }
    try check_payload_len(connection, header);
    connection.frame_left = header.payload_len;
    connection.frame_offset = 0;
    connection.frame_key = header.mask_key;
    connection.frame_fin = header.fin;
    connection.phase = if (header.payload_len > 0) .payload else after_payload(connection);
    if (first) return .{ .consumed = read.len, .event = .{ .message = connection.reading.? } };
    if (connection.phase != .payload) return .{ .consumed = read.len, .event = null };
    // A continuation frame's payload is read in the call that reads its header.
    const rest = input[read.len..];
    const received = try if (in_place) read_payload(connection, rest, decoded) else copy_payload(connection, rest, decoded);
    return .{ .consumed = read.len + received.consumed, .event = received.event };
}

/// The most payload bytes the frames of one compressed message hold: `message_len_max` and
/// zlib's margin for bytes that do not compress (decision 191 as amended on 2026-12-20). A sum
/// past the integer's range holds every length.
pub fn compressed_len_max(message_len_max: u64) u64 {
    var bound = message_len_max +| constants.policy.compressed_margin_len;
    for (constants.policy.compressed_margin_terms) |term| bound +|= (message_len_max +| term.round) >> term.shift;
    assert(bound > message_len_max or message_len_max == std.math.maxInt(u64));
    return bound;
}

/// Holds a data frame's payload to `message_len_max` at its header, before a byte of the payload
/// is read. A compressed message is held twice: its payload here, to `compressed_len_max`, and
/// its bytes after decompression in `take_data`, to `message_len_max`.
inline fn check_payload_len(connection: *Connection, header: *const frame.Header) Error!void {
    if (!connection.reading_compressed) {
        // RFC 6455 §10.4: an implementation limits the size of a message after reassembly. A
        // frame that is not compressed states its bytes in its header.
        if (header.payload_len > connection.message_len_max - connection.reading_len) return fail(connection, error.MessageTooBig);
        return;
    }
    // `start_message` took the message's decoder. The message's end, a failure, the peer's Close
    // frame and the transport's close give it back, and no frame of the message comes after one.
    assert(connection.inflating.active());
    // RFC 6455 §10.4: an implementation SHOULD impose a limit on frame sizes and on the total
    // message size after reassembly. The payload of a compressed message's frames is its size
    // before decompression, held to the limit and zlib's margin (decision 191 as amended on
    // 2026-12-20).
    const payload_len_max = compressed_len_max(connection.message_len_max);
    if (header.payload_len > payload_len_max - connection.reading_compressed_len) return fail(connection, error.MessageTooBig);
    connection.reading_compressed_len += header.payload_len;
    assert(connection.reading_compressed_len <= payload_len_max);
}

inline fn start_message(connection: *Connection, header: *const frame.Header) Error!void {
    assert(connection.reading == null and !connection.inflating.active());
    connection.reading = if (header.opcode == .text) .text else .binary;
    connection.reading_compressed = header.rsv1;
    connection.reading_len = 0;
    connection.reading_compressed_len = 0;
    connection.text = .{};
    if (!header.rsv1) return;
    // RFC 7692 §6: RSV1 on the first frame marks a compressed message, which takes a decoder.
    const agreed = connection.agreed.?;
    connection.inflating.start(connection.decoders.?, agreed.peer_window_bits, connection.cpu_features) catch |failure| {
        return fail(connection, failure);
    };
}

/// The phase after the last payload byte of the frame being read.
fn after_payload(connection: *const Connection) Phase {
    if (!connection.frame_fin) return .header;
    return if (connection.reading_compressed) .finish else .end;
}

fn read_payload(connection: *Connection, input: []u8, decoded: []u8) Error!Received {
    assert(connection.frame_left > 0 and connection.reading != null);
    const take: usize = @intCast(@min(connection.frame_left, input.len));
    if (take == 0) return nothing;
    if (connection.reading_compressed and decoded.len == 0) return nothing;
    const bytes = input[0..take];
    // RFC 6455 §5.3: the payload of a masked frame is unmasked, here in the caller's buffer.
    if (connection.frame_key) |key| frame.mask(bytes, key, connection.frame_offset);
    var consumed = take;
    var data: []const u8 = bytes;
    if (connection.reading_compressed) {
        const progress = connection.inflating.decode(connection.decoders.?, bytes, decoded, connection.cpu_features) catch |failure| {
            return fail(connection, failure);
        };
        consumed = progress.consumed;
        data = decoded[0..progress.written];
        // The bytes the decoder did not take are masked again: the caller presents them again,
        // and that call unmasks them.
        if (connection.frame_key) |key| frame.mask(bytes[consumed..], key, connection.frame_offset + consumed);
    }
    took_payload(connection, consumed);
    try take_data(connection, data);
    return .{ .consumed = consumed, .event = if (data.len > 0) .{ .data = data } else null };
}

/// Counts `consumed` bytes of the payload of the frame being read.
fn took_payload(connection: *Connection, consumed: usize) void {
    assert(consumed <= connection.frame_left);
    connection.frame_left -= consumed;
    connection.frame_offset += consumed;
    if (connection.frame_left == 0) connection.phase = after_payload(connection);
}

/// Reads bytes of a frame's payload from an input the connection does not write (design §8
/// step 132): as many as `output` holds, unmasked in the pass that copies them.
fn copy_payload(connection: *Connection, input: []const u8, output: []u8) Error!Received {
    assert(connection.frame_left > 0 and connection.reading != null);
    if (connection.reading_compressed) return inflate_payload(connection, input, output);
    const take: usize = @intCast(@min(connection.frame_left, input.len, output.len));
    if (take == 0) return nothing;
    const data = output[0..take];
    // RFC 6455 §5.3: the payload of a masked frame is unmasked, here into the caller's output.
    if (connection.frame_key) |key| frame.mask_copy(data, input[0..take], key, connection.frame_offset) else @memcpy(data, input[0..take]);
    took_payload(connection, take);
    try take_data(connection, data);
    return .{ .consumed = take, .event = .{ .data = data } };
}

/// Reads bytes of a compressed frame's payload from an input the connection does not write. A
/// masked run is unmasked into memory of the call, `unmask_len` bytes at most, and the decoder
/// reads it there.
fn inflate_payload(connection: *Connection, input: []const u8, output: []u8) Error!Received {
    const take: usize = @intCast(@min(connection.frame_left, input.len));
    if (take == 0 or output.len == 0) return nothing;
    var unmasked: [constants.policy.unmask_len]u8 = undefined;
    var source = input[0..take];
    if (connection.frame_key) |key| {
        const run = unmasked[0..@min(take, unmasked.len)];
        // RFC 6455 §5.3: the payload of a masked frame is unmasked before an extension reads it.
        frame.mask_copy(run, input[0..run.len], key, connection.frame_offset);
        source = run;
    }
    const progress = connection.inflating.decode(connection.decoders.?, source, output, connection.cpu_features) catch |failure| {
        return fail(connection, failure);
    };
    took_payload(connection, progress.consumed);
    const data = output[0..progress.written];
    try take_data(connection, data);
    return .{ .consumed = progress.consumed, .event = if (data.len > 0) .{ .data = data } else null };
}

/// Counts the bytes of the message that a call gives, and holds a text message to UTF-8.
fn take_data(connection: *Connection, data: []const u8) Error!void {
    // RFC 6455 §10.4: an implementation limits the size of a message after reassembly, which
    // for a compressed message is its size after decompression.
    if (data.len > connection.message_len_max - connection.reading_len) return fail(connection, error.MessageTooBig);
    connection.reading_len += data.len;
    // RFC 6455 §5.6: a text message MUST contain valid UTF-8. §8.1: bytes that are not fail
    // the connection.
    if (connection.reading.? == .text and !text_accepts(connection, data)) return fail(connection, error.TextInvalid);
}

/// Whether `data` continues the text so far as UTF-8. A character that the end of `data` cuts
/// stays in the validator for the next piece.
fn text_accepts(connection: *Connection, data: []const u8) bool {
    var rest = data;
    // A character that an earlier piece cut ends first, a byte at a time.
    for (0..character_len_max) |_| {
        if (connection.text.between_characters() or rest.len == 0) break;
        if (!connection.text.accept(rest[0])) return false;
        rest = rest[1..];
    }
    if (!connection.text.between_characters()) return true;
    // The whole characters are checked at once, and the bytes of a character that the end cuts
    // go to the validator.
    const cut_len = utf8.cut_character_len(rest);
    if (!utf8.is_valid(rest[0 .. rest.len - cut_len], connection.cpu_features)) return false;
    for (rest[rest.len - cut_len ..]) |octet| {
        if (!connection.text.accept(octet)) return false;
    }
    return true;
}

fn finish_message(connection: *Connection, decoded: []u8) Error!Received {
    assert(connection.reading_compressed and connection.inflating.active());
    if (decoded.len == 0) return nothing;
    // RFC 7692 §7.2.2: the receiver appends 0x00 0x00 0xff 0xff to the payload and decompresses.
    const finished = connection.inflating.finish(connection.decoders.?, decoded, connection.cpu_features) catch |failure| {
        return fail(connection, failure);
    };
    const data = decoded[0..finished.written];
    // The decoder takes the four bytes unless the space fills first.
    assert(data.len > 0 or finished.whole);
    if (finished.whole) {
        connection.inflating.release(connection.decoders);
        connection.phase = .end;
    }
    try take_data(connection, data);
    if (data.len > 0) return .{ .consumed = 0, .event = .{ .data = data } };
    return end_message(connection);
}

fn end_message(connection: *Connection) Error!Received {
    assert(connection.reading != null and !connection.inflating.active());
    // RFC 6455 §5.6: the whole message MUST contain valid UTF-8, so a message that ends inside
    // a character fails the connection (§8.1).
    if (connection.reading.? == .text and !connection.text.between_characters()) return fail(connection, error.TextInvalid);
    connection.reading = null;
    connection.phase = .header;
    return .{ .consumed = 0, .event = .end };
}
