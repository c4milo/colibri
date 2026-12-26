//! The DATA frame whose data the caller writes itself (decision 138): colibri writes the frame's
//! header and charges both flow-control windows, as `write_data` does, and the caller writes the
//! data after the header from its own buffer, with no copy through colibri.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const frame = @import("../frame/frame.zig");
const stream = @import("../stream/stream.zig");
const connection = @import("connection.zig");
const connection_send = @import("connection_send.zig");
const connection_send_window = @import("connection_send_window.zig");
const constants = @import("../constants.zig");

const Connection = connection.Connection;
const Writer = core.Writer;
const Error = connection_send.Error;
const DataWritten = connection_send.DataWritten;

/// Writes into `header` the header of the DATA frame on `stream_id` that carries the next
/// `consumed` bytes of a payload `payload_len` long, as many as `write_data` would send into a
/// buffer of `space_len` bytes. The caller sends those bytes right after the header, from its own
/// memory, before any other byte of the connection: in cleartext after it in one buffer, and over
/// TLS sealed with it (decision 139). `written` counts the header alone, or is 0 when no frame
/// goes out. END_STREAM is set only on the frame that carries the last byte.
pub fn write_data_header(
    target: *Connection,
    header: *[constants.protocol.frame_header_len]u8,
    space_len: usize,
    stream_id: u32,
    payload_len: usize,
    end_stream: bool,
) Error!DataWritten {
    const record = try connection_send.sendable(target, stream_id, .data, end_stream);
    // RFC 9113 §8.1: a message's DATA frames follow its final header section, so a server sends
    // none before its final response.
    if (!record.final_sent) return error.SectionOutOfOrder;
    const next = connection_send_window.sendable(target, record, space_len, payload_len);
    const space = next.len;
    // RFC 9113 §4.1: a frame is its header and its whole payload, so a space that holds less holds
    // no frame at all.
    if (space_len < header.len) return .{ .consumed = 0, .written = 0, .short_by = .space };
    // A frame that carries nothing and ends nothing is one RFC 9113 §6.1 has no use for.
    if (space == 0 and !(payload_len == 0 and end_stream)) return .{ .consumed = 0, .written = 0, .short_by = next.short_by };
    const flag = end_stream and space == payload_len;
    var writer = Writer.init(header);
    frame.write_data_header(&writer, stream_id, @intCast(space), flag) catch unreachable;
    // `sendable` left space for the data after the header.
    assert(space_len >= header.len + space);
    connection_send.spend_windows(target, record, @intCast(space));
    const verdict = stream.on_send(record.state, record.closed, .data, flag, target.role, record.peer_initiated);
    target.streams.transition(record, verdict, .send, .data, flag);
    return .{ .consumed = space, .written = header.len, .short_by = next.short_by };
}

const testing = std.testing;
const support = @import("connection_test_support.zig");
const test_connection = &support.test_connection;
const test_output = &support.test_output;

/// The bytes of the test's payload, and the status of its response. Test-only.
const test_payload_len: usize = 100;
const ok: u16 = 200;
const payload: [test_payload_len]u8 = @splat('x');
/// The bytes of one frame that carries the whole payload. Test-only.
const frame_len: usize = constants.protocol.frame_header_len + test_payload_len;

/// A server that has read a request on stream 1 and answered it with a head. Test-only.
fn start() !void {
    try support.start_server();
    _ = try support.feed_request(1, "/", true);
    _ = try connection_send.write_response(test_connection, test_output, 1, ok, &.{}, false);
}

test "decision 138: the header and the caller's data are the frame write_data writes, and spend as much" {
    // Where `write_data_header` and the caller write a frame, and where `write_data` writes the
    // frame it is compared with.
    var split: [frame_len]u8 = undefined;
    var whole: [frame_len]u8 = undefined;
    try start();
    const window_before = test_connection.send_window.sendable();
    const sent = try write_data_header(test_connection, split[0..constants.protocol.frame_header_len], split.len, 1, test_payload_len, true);
    try testing.expectEqual(test_payload_len, sent.consumed);
    try testing.expectEqual(constants.protocol.frame_header_len, sent.written);
    try testing.expectEqual(window_before - test_payload_len, test_connection.send_window.sendable());
    @memcpy(split[sent.written..][0..sent.consumed], &payload);
    try start();
    const frame_written = try connection_send.write_data(test_connection, &whole, 1, &payload, true);
    try testing.expectEqual(whole.len, frame_written.written);
    // Each call ended the stream (RFC 9113 §6.1), so the record is gone after both.
    try testing.expectEqualSlices(u8, &whole, &split);
}

test "decision 138: a short space carries part of the data, without END_STREAM, and none past a frame" {
    var header: [constants.protocol.frame_header_len]u8 = undefined;
    try start();
    const space = constants.protocol.frame_header_len + test_payload_len / 2;
    const sent = try write_data_header(test_connection, &header, space, 1, test_payload_len, true);
    try testing.expectEqual(test_payload_len / 2, sent.consumed);
    try testing.expectEqual(.space, sent.short_by);
    // RFC 9113 §6.1: END_STREAM is on the frame of the last byte, which is still to come.
    var reader = core.Reader.init(header[0..sent.written]);
    try testing.expect(!frame.has_flag(try frame.read_header(&reader), constants.protocol.flag_end_stream));
    const none = try write_data_header(test_connection, &header, constants.protocol.frame_header_len, 1, test_payload_len, true);
    try testing.expectEqual(0, none.consumed);
    try testing.expectEqual(0, none.written);
    // RFC 9113 §5.1: a stream that ended takes no more DATA.
    const rest = try write_data_header(test_connection, &header, test_output.len, 1, test_payload_len / 2, true);
    try testing.expectEqual(test_payload_len / 2, rest.consumed);
    try testing.expectError(error.StreamNotSendable, write_data_header(test_connection, &header, test_output.len, 1, 1, true));
}

test "RFC 9113 §8.1: a server's DATA header before its final response is SectionOutOfOrder" {
    try support.start_server();
    _ = try support.feed_request(1, "/", true);
    var header: [constants.protocol.frame_header_len]u8 = undefined;
    try testing.expectError(error.SectionOutOfOrder, write_data_header(test_connection, &header, test_output.len, 1, test_payload_len, true));
}

test "RFC 9113 §4.1: a space shorter than a frame header holds no frame, not even an empty one" {
    var header: [constants.protocol.frame_header_len]u8 = undefined;
    try start();
    const none = try write_data_header(test_connection, &header, header.len - 1, 1, 0, true);
    try testing.expectEqual(0, none.written);
    try testing.expectEqual(.space, none.short_by);
    // A space of a header holds the empty frame that ends the stream (RFC 9113 §6.1).
    const empty = try write_data_header(test_connection, &header, header.len, 1, 0, true);
    try testing.expectEqual(header.len, empty.written);
    try testing.expectEqual(0, empty.consumed);
}
