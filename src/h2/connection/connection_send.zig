//! What the caller asks the connection to send: a response at a server, the DATA that follows it,
//! the trailer section that may end it, a RST_STREAM that ends one stream and the GOAWAY that ends
//! the connection.
//! Every one writes into the caller's buffer and returns the bytes it wrote (design §4.1); none
//! of them touches a socket.
//!
//! A field section is encoded into the caller's buffer, after the HEADERS frame's header, and cut
//! there into a HEADERS frame and as many CONTINUATION frames as it needs, each at most the peer's
//! SETTINGS_MAX_FRAME_SIZE (RFC 9113 §4.2, §6.10): each later fragment moves after the frame
//! headers before it (design §8 step 61b). A block holds at most `send_block_len_max` bytes,
//! which the section limit colibri advertises bounds.
//!
//! DATA is bounded by four things at once: what the connection's send window holds, what the
//! stream's holds (§6.9.1), what one frame carries and what the caller's buffer has space for. The
//! call writes what all four allow and says how much of the payload that was, and which of them
//! held it short, so a caller loops until the whole payload is sent or a call sends nothing, and
//! waits for a WINDOW_UPDATE when a window held it. Once the peer has sent a small increment, a
//! window below `data_frame_len_min` sends nothing unless it holds the whole payload
//! (`connection_send_window.zig`).
//!
//! The state machine decides every send before a frame is written (§5.1): a frame colibri may not
//! send on a stream is `error.StreamNotSendable` and writes nothing, which is the `illegal` verdict
//! `stream.zig` names. Nothing here ends the connection: only the peer's frames do that.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const hpack = @import("hpack");
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const stream = @import("../stream/stream.zig");
const streams_table = @import("../stream/streams.zig");
const connection = @import("connection.zig");
const connection_send_window = @import("connection_send_window.zig");
const connection_request = @import("connection_request.zig");

const Connection = connection.Connection;
const Stream = streams_table.Stream;
const Writer = core.Writer;

/// Why a send did not happen. Each leaves the connection as it was and counts no byte of the
/// caller's buffer as written. A refused block may have been encoded into the buffer: bytes past
/// what a call returns are scratch.
pub const Error = error{
    /// RFC 9113 §5.1 does not let colibri send this frame on this stream, or the stream is not one
    /// colibri holds a record for.
    StreamNotSendable,
    /// The caller's buffer is too small for the frames, or the field section's block is longer than `send_block_len_max`. A larger caller buffer sends the same frames only in the first case; a section past the limit is refused whole (RFC 9113 §4.3).
    OutputTooSmall,
    /// The status is not a three-digit code RFC 9110 §15 defines.
    StatusInvalid,
    /// A field line the caller passed is not one RFC 9110 §5.1 and §5.5 admit, is uppercase or
    /// connection-specific (RFC 9113 §8.2, §8.2.2), or is a pseudo-header field in a trailer
    /// section (§8.1).
    FieldLineInvalid,
    /// RFC 9113 §8.1: a response after the final one, or a trailer section before it.
    SectionOutOfOrder,
    /// RFC 9113 §8.1: an interim response that carries END_STREAM, which only the final response
    /// or the trailers after it may.
    InterimEndsStream,
};

/// What `write_data` did: the bytes of the payload it sent, and the bytes it wrote.
pub const DataWritten = struct {
    /// Bytes of the caller's payload that went into frames. 0 means no window or no space.
    consumed: usize,
    /// Bytes written into the caller's buffer, headers included.
    written: usize,
    /// What held the frame short of the whole payload, if anything did.
    short_by: ShortBy,
};

pub const ShortBy = connection_send_window.ShortBy;

/// Writes the response field section for `stream_id`: a `:status` pseudo-header field and the
/// field lines after it (RFC 9113 §8.3.2). A server's call.
pub fn write_response(
    target: *Connection,
    output: []u8,
    stream_id: u32,
    status: u16,
    fields: []const hpack.Field,
    end_stream: bool,
) Error!usize {
    assert(target.role == .server);
    // RFC 9110 §15: a status code is a three-digit integer between 100 and 599.
    const code = http.Status.from_code(status) catch return error.StatusInvalid;
    // RFC 9113 §8.1: "A HEADERS frame with the END_STREAM flag set that carries an informational
    // status code is malformed".
    if (code.class() == .informational and end_stream) return error.InterimEndsStream;
    try validate_fields(fields);
    const record = try sendable(target, stream_id, .headers, end_stream);
    // RFC 9113 §8.1: one final response per request, and the peer reads a section after it as the
    // trailer section.
    if (record.final_sent) return error.SectionOutOfOrder;
    const block = try encode_response(target, block_space(output), code, fields);
    const written = try frame_block(target, output, stream_id, block.len, end_stream);
    // RFC 7541 §4.2: the block is on its way, so the capacity its size updates named is the
    // peer's now. A block refused for space is never declared, and the next one carries them again.
    target.encoder.commit_block();
    const verdict = stream.on_send(record.state, record.closed, .headers, end_stream, target.role, record.peer_initiated);
    target.streams.transition(record, verdict, .send, .headers, end_stream);
    // RFC 9113 §8.1: zero or more interim responses precede the final one.
    record.final_sent = code.class() != .informational;
    return written;
}

/// Writes a trailer section on `stream_id`, which ends colibri's side of the stream (RFC 9113
/// §8.1): a HEADERS frame carrying END_STREAM, and the CONTINUATION frames the section needs. A
/// client sends one after its request, and a server after its final response, each after any DATA.
pub fn write_trailers(target: *Connection, output: []u8, stream_id: u32, fields: []const hpack.Field) Error!usize {
    // RFC 9113 §8.1: "Trailers MUST NOT include pseudo-header fields", and a pseudo-header name is
    // not a token, so the field-line rules refuse one.
    try validate_fields(fields);
    const record = try sendable(target, stream_id, .headers, true);
    // RFC 9113 §8.1: the trailer section follows the final header section.
    if (!record.final_sent) return error.SectionOutOfOrder;
    const block = try encode_trailers(target, block_space(output), fields);
    const written = try frame_block(target, output, stream_id, block.len, true);
    // RFC 7541 §4.2: declared once written, as `write_response` does.
    target.encoder.commit_block();
    const verdict = stream.on_send(record.state, record.closed, .headers, true, target.role, record.peer_initiated);
    target.streams.transition(record, verdict, .send, .headers, true);
    return written;
}

/// Refuses a field line colibri would send malformed, before anything changes (RFC 9113 §8.2).
fn validate_fields(fields: []const hpack.Field) Error!void {
    for (fields) |line| {
        // RFC 9113 §8.2.1: a field line that breaks its rules makes the message malformed.
        connection_request.validate_field_line(line) catch return error.FieldLineInvalid;
    }
}

/// Writes as much of `payload` as the windows, one frame and the caller's buffer allow, as DATA on
/// `stream_id` (RFC 9113 §6.1). END_STREAM is set only on the frame that carries the last byte.
pub fn write_data(
    target: *Connection,
    output: []u8,
    stream_id: u32,
    payload: []const u8,
    end_stream: bool,
) Error!DataWritten {
    const record = try sendable(target, stream_id, .data, end_stream);
    // RFC 9113 §8.1: a message's DATA frames follow its final header section, so a server sends
    // none before its final response.
    if (!record.final_sent) return error.SectionOutOfOrder;
    const next = connection_send_window.sendable(target, record, output.len, payload.len);
    const space = next.len;
    // A frame that carries nothing and ends nothing is one RFC 9113 §6.1 has no use for.
    if (space == 0 and !(payload.len == 0 and end_stream)) return .{ .consumed = 0, .written = 0, .short_by = next.short_by };
    const last = space == payload.len;
    const flag = end_stream and last;
    var writer = Writer.init(output);
    // RFC 9113 §4.1: a frame is its header and its whole payload, so a buffer that holds less
    // holds no frame at all.
    frame.write_data(&writer, stream_id, payload[0..space], flag, 0) catch return error.OutputTooSmall;
    spend_windows(target, record, @intCast(space));
    const verdict = stream.on_send(record.state, record.closed, .data, flag, target.role, record.peer_initiated);
    target.streams.transition(record, verdict, .send, .data, flag);
    return .{ .consumed = space, .written = writer.written().len, .short_by = next.short_by };
}

/// Ends one stream with a RST_STREAM the caller asked for (RFC 9113 §6.4). The stream's record
/// holds the unsent frame and `write_pending` writes it, so the call needs no space in the reply
/// queue: a caller may reset every stream it holds between two writes (decision 113,
/// `streams_reset.zig`).
pub fn reset(target: *Connection, stream_id: u32, error_code: u32) Error!void {
    const record = try sendable(target, stream_id, .rst_stream, false);
    const verdict = stream.on_send(record.state, record.closed, .rst_stream, false, target.role, record.peer_initiated);
    target.streams.transition(record, verdict, .send, .rst_stream, false);
    // RFC 9113 §5.1: the RST_STREAM closes the stream, so no WINDOW_UPDATE may go out after it.
    target.replies.drop_window_updates(stream_id);
    target.streams.queue_reset(record, error_code);
}

/// Ends the connection gracefully: the GOAWAY of RFC 9113 §6.8 naming the last stream colibri
/// acted on, queued for `write_pending`. The connection goes on reading the streams below it.
pub fn shutdown(target: *Connection, error_code: u32) void {
    const last_stream_id = target.streams.last_peer_stream_id();
    target.streams.record_goaway_sent(last_stream_id);
    target.replies.set_goaway(.{ .last_stream_id = last_stream_id, .error_code = error_code });
}

/// Whether a program's `stream_id` can name a stream: 0 is the connection's, and an identifier
/// has 31 bits (RFC 9113 §5.1.1). The table's `lookup` takes no other identifier.
pub fn names_stream(stream_id: u32) bool {
    return stream_id != constants.protocol.connection_stream_id and stream_id <= constants.protocol.stream_id_max;
}

/// The record of `stream_id`, when RFC 9113 §5.1 lets colibri send a frame of `kind` on it.
pub fn sendable(target: *Connection, stream_id: u32, kind: stream.Kind, end_stream: bool) Error!*Stream {
    // RFC 9113 §5.1.1: stream 0 is the connection's, and an identifier has 31 bits.
    if (!names_stream(stream_id)) return error.StreamNotSendable;
    const found = target.streams.lookup(stream_id);
    // RFC 9113 §5.1: a stream the table holds no record for is idle or closed, and colibri sends
    // nothing on either; a stream it opens goes through the table first.
    if (found != .live) return error.StreamNotSendable;
    const record = found.live;
    const verdict = stream.on_send(record.state, record.closed, kind, end_stream, target.role, record.peer_initiated);
    // RFC 9113 §5.1: a frame the state does not permit is one colibri never puts on the wire.
    if (verdict != .state) return error.StreamNotSendable;
    return record;
}

/// Encodes the response's field section into the connection's block buffer (RFC 9113 §8.3.2). The
/// caller declares the block once its frames are written (`Encoder.commit_block`).
fn encode_response(target: *Connection, buffer: []u8, code: http.Status, fields: []const hpack.Field) Error![]const u8 {
    var writer = Writer.init(buffer);
    // RFC 7541 §4.2: a block may open with the size updates the encoder has to send, and a buffer
    // that cannot hold them holds no block.
    target.encoder.begin_block(&writer) catch return error.OutputTooSmall;
    var digits: [http.constants.protocol.status_digits_len]u8 = undefined;
    const status_text = code.write_digits(&digits);
    // RFC 9113 §8.3.2: a response carries the `:status` pseudo-header field, and it comes first.
    // Decision 132: a response's lines go into the dynamic table, so a line the next response
    // repeats is an index of one byte. The encoder empties both tables after a block it inserted
    // into and the caller abandoned, as a response that does not fit the caller's buffer leaves.
    target.encoder.write_field(&writer, ":status", status_text, .incremental) catch return error.OutputTooSmall;
    for (fields) |field_line| {
        target.encoder.write_field(&writer, field_line.name, field_line.value, .incremental) catch {
            // RFC 9113 §4.3: a field block is one sequence, so a section past the buffer is
            // refused whole rather than cut.
            return error.OutputTooSmall;
        };
    }
    return writer.written();
}

/// Encodes a trailer section into `buffer`: field lines alone (RFC 9113 §8.1). The caller declares
/// the block once its frames are written.
fn encode_trailers(target: *Connection, buffer: []u8, fields: []const hpack.Field) Error![]const u8 {
    var writer = Writer.init(buffer);
    // RFC 7541 §4.2: a block may open with the size updates the encoder has to send.
    target.encoder.begin_block(&writer) catch return error.OutputTooSmall;
    for (fields) |field_line| {
        // RFC 9113 §4.3: a field block is one sequence, so a section past the buffer is refused
        // whole rather than cut.
        target.encoder.write_field(&writer, field_line.name, field_line.value, .without_indexing) catch return error.OutputTooSmall;
    }
    return writer.written();
}

/// Bytes of the frames `write_block` cuts a block of `block_len` bytes into: a HEADERS frame, the
/// CONTINUATION frames after it, and a frame header each (RFC 9113 §4.1, §6.10).
pub fn block_frames_len(target: *const Connection, block_len: usize) usize {
    const limit = target.peer.max_frame_size;
    assert(limit > 0);
    // RFC 9113 §6.2: even an empty block opens in one HEADERS frame.
    const frames = @max(1, std.math.divCeil(usize, block_len, @as(usize, limit)) catch unreachable);
    return block_len + frames * constants.protocol.frame_header_len;
}

/// Where a field block is encoded so that `frame_block` cuts it into frames where it lies: the
/// caller's buffer after the HEADERS frame's header, at most `send_block_len_max` bytes.
pub fn block_space(output: []u8) []u8 {
    if (output.len <= constants.protocol.frame_header_len) return output[0..0];
    const space = output[constants.protocol.frame_header_len..];
    return space[0..@min(space.len, constants.limits.send_block_len_max)];
}

/// Cuts the block of `block_len` bytes that `block_space(output)` holds into a HEADERS frame and
/// the CONTINUATION frames it needs, each at most the peer's SETTINGS_MAX_FRAME_SIZE (RFC 9113
/// §4.2, §6.10). Each later fragment moves after the frame headers before it, and a block that
/// fits one frame does not move.
pub fn frame_block(target: *Connection, output: []u8, stream_id: u32, block_len: usize, end_stream: bool) Error!usize {
    assert(block_len <= constants.limits.send_block_len_max);
    const total = block_frames_len(target, block_len);
    // RFC 9113 §6.2: the block opens in a HEADERS frame, and its frames go out whole or not at all.
    if (total > output.len) return error.OutputTooSmall;
    const header_len = constants.protocol.frame_header_len;
    const limit: usize = target.peer.max_frame_size;
    const frames = (total - block_len) / header_len;
    // The block is bounded by `send_block_len_max` and a frame carries at least
    // `max_frame_size_min`, so it never needs more frames than `continuation_count_max` allows.
    assert(frames >= 1 and frames <= constants.limits.continuation_count_max + 1);
    // The last fragment moves first, so each one moves into bytes no fragment still holds.
    for (1..frames) |step| {
        const index = frames - step;
        const fragment_len = @min(limit, block_len - index * limit);
        const from = header_len + index * limit;
        @memmove(output[from + index * header_len ..][0..fragment_len], output[from..][0..fragment_len]);
    }
    for (0..frames) |index| {
        const last = index + 1 == frames;
        var flags: u8 = if (last) constants.protocol.flag_end_headers else 0;
        // RFC 9113 §6.2: END_STREAM is a flag of the HEADERS frame; §6.10: a CONTINUATION frame
        // carries END_HEADERS alone.
        if (index == 0 and end_stream) flags |= constants.protocol.flag_end_stream;
        var writer = Writer.init(output[index * (header_len + limit) ..][0..header_len]);
        frame.write_header(&writer, .{
            .length = @intCast(@min(limit, block_len - index * limit)),
            .type = if (index == 0) .headers else .continuation,
            .flags = flags,
            .stream_id = stream_id,
        }) catch unreachable;
    }
    return total;
}

/// Takes `len` bytes out of both send windows (RFC 9113 §6.9.1).
pub fn spend_windows(target: *Connection, record: *Stream, len: u32) void {
    // `sendable` took the smaller of the two windows, so neither can be exceeded here.
    target.send_window.consume(len) catch unreachable;
    record.send_window.consume(len) catch unreachable;
}

const testing = std.testing;
const support = @import("connection_test_support.zig");
const test_connection = &support.test_connection;
const feed = support.feed;
const feed_request = support.feed_request;
const frame_bytes = support.frame_bytes;
const start_server = support.start_server;
const write_queued = support.write_queued;
const test_input = &support.test_input;
const test_output = &support.test_output;

/// A response body the tests send. Test-only.
const test_body = "hello";

/// Where the tests that send more than one frame write: the largest block and the frame headers
/// that cut it. Test-only.
threadlocal var test_large_output: [constants.limits.send_block_len_max + constants.limits.frame_size_max]u8 = @splat(0);

test "a response ends the stream, and a HEADERS frame on it afterwards is STREAM_CLOSED (http2/5.1/12)" {
    try start_server();
    _ = try feed_request(1, "/", true);
    const written = try write_response(test_connection, test_output, 1, 200, &.{}, true);
    try testing.expectEqual(constants.protocol.frame_type_headers, test_output[3]);
    try testing.expectEqual(constants.protocol.flag_end_stream | constants.protocol.flag_end_headers, test_output[4]);
    try testing.expect(written > constants.protocol.frame_header_len);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(stream.State.closed, record.state);
    try testing.expectEqual(stream.Closed.end_stream, record.closed.?);
    try testing.expectEqual(0, test_connection.streams.peer_active);
    // The table still holds the record, so the frame the peer sends late is judged by §5.1.
    var block: [constants.limits.frame_size_max]u8 = undefined;
    const fragment = try support.request_block(&block, "/");
    const flags = constants.protocol.flag_end_headers | constants.protocol.flag_end_stream;
    const late = try frame_bytes(test_input, constants.protocol.frame_type_headers, flags, 1, fragment);
    try testing.expectEqual(error.ConnectionFailed, test_connection.receive(late, 0));
    try testing.expectEqual(constants.protocol.error_stream_closed, test_connection.failure.?);
}

test "a response and its body: the DATA frame carries END_STREAM and spends both windows" {
    try start_server();
    _ = try feed_request(1, "/", true);
    const head_len = try write_response(test_connection, test_output, 1, 200, &.{
        .{ .name = "content-type", .value = "text/plain" },
    }, false);
    const sent = try write_data(test_connection, test_output[head_len..], 1, test_body, true);
    try testing.expectEqual(test_body.len, sent.consumed);
    try testing.expectEqual(constants.protocol.frame_header_len + test_body.len, sent.written);
    const data = test_output[head_len..][0..sent.written];
    try testing.expectEqual(constants.protocol.frame_type_data, data[3]);
    try testing.expectEqual(constants.protocol.flag_end_stream, data[4]);
    try testing.expectEqualStrings(test_body, data[constants.protocol.frame_header_len..]);
    const spent: i64 = constants.protocol.initial_window_size_initial - test_body.len;
    try testing.expectEqual(spent, test_connection.send_window.available);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(stream.State.closed, record.state);
}

test "write_data sends what the windows allow and no more, and says how much that was" {
    try start_server();
    _ = try feed_request(1, "/", true);
    _ = try write_response(test_connection, test_output, 1, 200, &.{}, false);
    const record = test_connection.streams.lookup(1).live;
    record.send_window = @import("../window.zig").Window.init(2);
    var body: [8]u8 = @splat('x');
    const first = try write_data(test_connection, test_output, 1, &body, true);
    try testing.expectEqual(2, first.consumed);
    // The window is empty, so the next call writes nothing and the stream stays open.
    const stalled = try write_data(test_connection, test_output, 1, body[2..], true);
    try testing.expectEqual(0, stalled.consumed);
    try testing.expectEqual(0, stalled.written);
    try testing.expectEqual(stream.State.half_closed_remote, record.state);
    // A WINDOW_UPDATE from the peer lets the rest be sent, with END_STREAM on the last frame.
    const update = try frame_bytes(test_input, constants.protocol.frame_type_window_update, 0, 1, "\x00\x00\x00\x06");
    _ = try feed(update);
    const rest = try write_data(test_connection, test_output, 1, body[2..], true);
    try testing.expectEqual(6, rest.consumed);
    try testing.expectEqual(constants.protocol.flag_end_stream, test_output[4]);
    try testing.expectEqual(stream.State.closed, record.state);
}

test "the connection's window bounds a send as the stream's does (§6.9.1)" {
    try start_server();
    _ = try feed_request(1, "/", true);
    _ = try write_response(test_connection, test_output, 1, 200, &.{}, false);
    // The stream has space for the whole body and the connection has space for three bytes.
    test_connection.send_window = @import("../window.zig").Window.init(3);
    var body: [8]u8 = @splat('x');
    const sent = try write_data(test_connection, test_output, 1, &body, true);
    try testing.expectEqual(3, sent.consumed);
    try testing.expectEqual(0, test_connection.send_window.available);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(constants.protocol.initial_window_size_initial - 3, record.send_window.available);
    const stalled = try write_data(test_connection, test_output, 1, body[3..], true);
    try testing.expectEqual(0, stalled.consumed);
}

test "a field block longer than one frame is cut into a HEADERS frame and a CONTINUATION" {
    try start_server();
    _ = try feed_request(1, "/", true);
    // Values Huffman coding would not shorten, so the block is as long as its bytes.
    var values: [5][4000]u8 = undefined;
    for (&values, 0..) |*value, index| value.* = @splat(@intCast(0x80 + index));
    var fields: [5]hpack.Field = undefined;
    const names = [_][]const u8{ "x-a", "x-b", "x-c", "x-d", "x-e" };
    for (&fields, names, &values) |*field_line, name, *value| {
        field_line.* = .{ .name = name, .value = value };
    }
    const written = try write_response(test_connection, &test_large_output, 1, 200, &fields, false);
    try testing.expect(written > constants.limits.frame_size_max);
    // The HEADERS frame is a whole frame without END_HEADERS, and the CONTINUATION ends the block.
    try testing.expectEqual(constants.protocol.frame_type_headers, test_large_output[3]);
    try testing.expectEqual(0, test_large_output[4] & constants.protocol.flag_end_headers);
    const second = test_large_output[constants.protocol.frame_header_len + constants.limits.frame_size_max ..];
    try testing.expectEqual(constants.protocol.frame_type_continuation, second[3]);
    try testing.expectEqual(constants.protocol.flag_end_headers, second[4]);
}

test "a send RFC 9113 §5.1 forbids writes nothing, and so does a buffer with no space" {
    try start_server();
    _ = try feed_request(1, "/", true);
    _ = try write_response(test_connection, test_output, 1, 200, &.{}, true);
    // The stream is closed, so nothing else may be sent on it.
    try testing.expectError(error.StreamNotSendable, write_response(test_connection, test_output, 1, 200, &.{}, true));
    try testing.expectError(error.StreamNotSendable, write_data(test_connection, test_output, 1, test_body, true));
    try testing.expectError(error.StreamNotSendable, reset(test_connection, 1, constants.protocol.error_cancel));
    // A stream the table never held is not sendable either.
    try testing.expectError(error.StreamNotSendable, write_response(test_connection, test_output, 7, 200, &.{}, true));
    _ = try feed_request(3, "/", true);
    var cramped: [2]u8 = undefined;
    try testing.expectError(error.OutputTooSmall, write_response(test_connection, &cramped, 3, 200, &.{}, true));
    // RFC 9110 §15: a server sends no status outside 100 to 599, though a client reads one.
    for ([_]u16{ 99, 600, 800, 999 }) |status| {
        try testing.expectError(error.StatusInvalid, write_response(test_connection, test_output, 3, status, &.{}, true));
    }
}

test "a RST_STREAM the caller asks for closes the stream and is queued with the other replies" {
    try start_server();
    _ = try feed_request(1, "/", false);
    try reset(test_connection, 1, constants.protocol.error_cancel);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(stream.Closed.rst_stream_sent, record.closed.?);
    try testing.expectEqual(0, test_connection.streams.peer_active);
    const queued = write_queued();
    try testing.expectEqualStrings("\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08", queued);
}

test "shutdown queues a GOAWAY naming the last stream colibri acted on (§6.8)" {
    try start_server();
    _ = try feed_request(1, "/", true);
    _ = try feed_request(3, "/", true);
    shutdown(test_connection, constants.protocol.error_no_error);
    const queued = write_queued();
    try testing.expectEqualStrings("\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00", queued);
    // The connection is not failed: it goes on reading the streams below that identifier.
    try testing.expect(!test_connection.has_failed());
    const ping = try frame_bytes(test_input, constants.protocol.frame_type_ping, 0, 0, "12345678");
    try testing.expectEqual(null, try feed(ping));
    // RFC 9113 §6.8: a stream above the identifier the GOAWAY named is not opened, and its field
    // block is still decoded, so the connection can go on reading the streams below it.
    try testing.expectEqual(3, test_connection.streams.goaway_sent_last_id.?);
    const active_before = test_connection.streams.peer_active;
    try testing.expectEqual(null, try feed_request(5, "/", true));
    try testing.expectEqual(active_before, test_connection.streams.peer_active);
    try testing.expect(test_connection.streams.lookup(5) != .live);
    try testing.expect(!test_connection.has_failed());
}

test "RFC 7541 §4.2: a table-size change is declared once and not repeated on the next response" {
    try start_server();
    _ = try feed_request(1, "/", true);
    // RFC 9113 §6.5.2: SETTINGS_HEADER_TABLE_SIZE is the limit the peer sets on colibri's encoder.
    const settings = try frame_bytes(test_input, constants.protocol.frame_type_settings, 0, 0, "\x00\x01\x00\x00\x00\x64");
    _ = try support.feed(settings);
    _ = try write_response(test_connection, test_output, 1, 200, &.{}, true);
    // RFC 7541 §4.2: the block opens with the size update that the change requires, which for 100
    // is two bytes, the prefix full and the remainder 69.
    try testing.expectEqual(0x3f, test_output[constants.protocol.frame_header_len]);
    try testing.expectEqual(0x45, test_output[constants.protocol.frame_header_len + 1]);
    _ = try feed_request(3, "/", true);
    _ = try write_response(test_connection, test_output, 3, 200, &.{}, true);
    // The first block reached the peer, so the second carries no size update.
    try testing.expect(test_output[constants.protocol.frame_header_len] != 0x3f);
}

test {
    _ = @import("connection_send_trailers_test.zig");
    _ = @import("connection_send_space_test.zig");
    _ = @import("connection_send_frame_test.zig");
    _ = @import("connection_send_fuzz.zig");
    _ = @import("connection_send_window.zig");
    _ = @import("connection_send_reset_test.zig");
}
