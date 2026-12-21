//! DATA frames (RFC 9113 §6.1) and the flow control they spend (§6.9). Split off
//! `connection_stream.zig`, which decides which stream the frame names.
//!
//! One DATA frame is counted twice, against the connection's window and against the stream's, and
//! the two are not the same error: §6.9.1 makes the connection's a connection error of
//! FLOW_CONTROL_ERROR and the stream's a stream error of the same code. Both windows count the
//! whole payload, padding included (§6.1, §10.7), and both are released as soon as the frame is
//! handed to the caller, because colibri holds no byte of it (design §4.1). A stream opened with
//! `hold_credit` is the one exception: its stream credit for the data waits for the caller's
//! `release_stream` (`connection_data_release.zig`).
//!
//! A DATA frame on a stream colibri has already closed still costs connection window, which §5.1
//! requires: the peer sent it before it read the close, and a receiver that did not count it would
//! stall the connection.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const streams_table = @import("../stream/streams.zig");
const connection = @import("connection.zig");
const stream_frames = @import("connection_stream.zig");

const Connection = connection.Connection;
const Event = connection.Event;
const Error = connection.Connection.Error;
const Stream = streams_table.Stream;

/// Reads one DATA frame.
pub fn on_data(target: *Connection, header: frame.Header, payload: frame.Data, now_ns: u64) Error!?Event {
    try count_connection_window(target, header.length, now_ns);
    const found = try stream_frames.find(target, header.stream_id, .data, payload.end_stream, now_ns);
    switch (found) {
        .refused => |event| return event,
        .discard => return null,
        // Only a HEADERS frame opens a stream (RFC 9113 §5.1), so DATA never finds an idle one.
        .open => unreachable,
        .act => |acting| {
            const record = acting.record;
            const padding_len: u32 = @intCast(header.length - payload.data.len);
            if (try count_stream_window(target, header, record, padding_len, now_ns)) |refused| return refused;
            // RFC 9113 §8.1: a message begins with the HEADERS frame of its field section, and at a
            // client zero or more interim responses come before it. DATA that arrives before the
            // final field section belongs to no message, which §8.1.1 makes a stream error of
            // PROTOCOL_ERROR. Both windows have counted it by now, as §6.9 requires of every DATA
            // frame.
            if (record.sections_received != .final) {
                return try stream_frames.reset_stream(target, header.stream_id, constants.protocol.error_protocol_error, now_ns);
            }
            record.data_received_len += payload.data.len;
            if (try check_content_length(target, header.stream_id, record, payload.end_stream, now_ns)) |refused| {
                return refused;
            }
            target.streams.transition(record, acting.verdict, .receive, .data, payload.end_stream);
            // RFC 9113 §5.1: the peer ended its side, so the stream's credit is never needed and
            // no WINDOW_UPDATE may follow once it closes.
            if (payload.end_stream) target.replies.drop_window_updates(header.stream_id);
            return .{ .data = .{
                .stream_id = header.stream_id,
                .payload = payload.data,
                .end_stream = payload.end_stream,
            } };
        },
    }
}

/// Counts the whole payload against the connection's receive window and releases it at once.
fn count_connection_window(target: *Connection, payload_len: u32, now_ns: u64) Error!void {
    target.receive_window.receive(payload_len) catch {
        // RFC 9113 §6.9.1: a receiver that is sent more than its connection window is a connection
        // error of FLOW_CONTROL_ERROR.
        return target.fail(constants.protocol.error_flow_control_error);
    };
    // RFC 9113 §6.9.1: the receiver gives the space back with a WINDOW_UPDATE once enough has been
    // consumed to be worth a frame, which `window.Receiver` decides.
    const increment = target.receive_window.release(payload_len, target.round_trip.timing(now_ns)) orelse return;
    // RFC 9113 §6.9.1: "A sender MUST NOT allow a flow-control window to exceed 2^31-1 octets." The
    // unsent increments are in no frame yet, so a peer that sent more than that many bytes
    // sent more than its window, which is a connection error of FLOW_CONTROL_ERROR.
    if (increment > constants.protocol.window_max - target.replies.connection_increment) {
        return target.fail(constants.protocol.error_flow_control_error);
    }
    target.replies.add_connection_increment(increment);
}

/// Counts the whole payload against the stream's receive window and releases it. A stream that
/// holds its credit releases only `padding_len`, the bytes around the data, which the caller
/// never sees. The event it returns is the stream's refusal, when the peer sent more than the
/// window held.
fn count_stream_window(target: *Connection, header: frame.Header, record: *Stream, padding_len: u32, now_ns: u64) Error!?Event {
    record.receive.receive(header.length) catch {
        // RFC 9113 §6.9.1: a stream sent more than its window is a stream error of
        // FLOW_CONTROL_ERROR.
        return try stream_frames.reset_stream(target, header.stream_id, constants.protocol.error_flow_control_error, now_ns);
    };
    assert(padding_len <= header.length);
    const released = if (record.hold_credit) padding_len else header.length;
    if (released == 0) return null;
    if (record.receive.release(released, target.round_trip.timing(now_ns))) |increment| {
        target.replies.push_stream_reply(.{
            .stream_id = header.stream_id,
            .kind = .window_update,
            .value = increment,
        });
    }
    return null;
}

/// Compares the bytes received with the Content-Length the message declared, once the peer says
/// it has sent them all (RFC 9113 §8.1.1).
fn check_content_length(
    target: *Connection,
    id: u32,
    record: *const Stream,
    end_stream: bool,
    now_ns: u64,
) Error!?Event {
    if (!end_stream) return null;
    const declared = record.content_length orelse return null;
    if (declared == record.data_received_len) return null;
    // RFC 9113 §8.1.1: a message whose content-length does not equal the sum of its DATA payload
    // lengths is malformed, and a malformed message is a stream error of PROTOCOL_ERROR.
    return try stream_frames.reset_stream(target, id, constants.protocol.error_protocol_error, now_ns);
}

const testing = std.testing;
const core = @import("core");
const window = @import("../window.zig");
const Writer = core.Writer;
const support = @import("connection_test_support.zig");
const test_connection = &support.test_connection;
const feed = support.feed;
const feed_request = support.feed_request;
const frame_bytes = support.frame_bytes;
const start_server = support.start_server;
const start_client = support.start_client;
const feed_response = support.feed_response;
const write_queued = support.write_queued;
const test_input = &support.test_input;
const feed_data = support.feed_data;
const updates_on = support.updates_on;

/// Feeds a POST request declaring `content_length` on `stream_id`. Test-only.
fn feed_post(stream_id: u32, content_length: []const u8) !?Event {
    var block: [constants.limits.frame_size_max]u8 = undefined;
    support.test_encoder.init(constants.protocol.header_table_size_initial, .never);
    var writer = Writer.init(&block);
    try support.test_encoder.begin_block(&writer);
    try support.test_encoder.write_field(&writer, ":method", "POST", .without_indexing);
    try support.test_encoder.write_field(&writer, ":scheme", "http", .without_indexing);
    try support.test_encoder.write_field(&writer, ":path", "/", .without_indexing);
    try support.test_encoder.write_field(&writer, ":authority", "example.com", .without_indexing);
    try support.test_encoder.write_field(&writer, "content-length", content_length, .without_indexing);
    support.test_encoder.commit_block();
    const bytes = try frame_bytes(test_input, constants.protocol.frame_type_headers, constants.protocol.flag_end_headers, stream_id, writer.written());
    return feed(bytes);
}

test "DATA on an open stream is reported, and counted against both windows" {
    try start_server();
    _ = try feed_request(1, "/", false);
    const event = (try feed_data(1, "test", false)).?;
    try testing.expectEqualStrings("test", event.data.payload);
    try testing.expectEqual(1, event.data.stream_id);
    try testing.expect(!event.data.end_stream);
    // Every byte is handed to the caller at once, so nothing is held back (design §4.1).
    try testing.expectEqual(0, test_connection.receive_window.unreleased);
    try testing.expectEqual("test".len, test_connection.receive_window.released);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual("test".len, record.data_received_len);
    try testing.expectEqual("test".len, record.receive.released);
}

test "a WINDOW_UPDATE goes back to the peer once half the window has been consumed (§6.9.1)" {
    // The connection's window opened to `window_connection_opened` at the preface (decision 179 as
    // amended), so only the stream's half is reached here.
    try start_server();
    _ = try feed_request(1, "/", false);
    // The threshold is more than one frame carries, so it takes two frames to reach it.
    var payload: [constants.limits.frame_size_max]u8 = @splat('x');
    _ = try feed_data(1, &payload, false);
    try testing.expectEqual(0, write_queued().len);
    _ = try feed_data(1, &payload, false);
    const queued = write_queued();
    const credited = 2 * constants.limits.frame_size_max;
    try testing.expect(credited >= constants.policy.window_update_threshold);
    var expected: [constants.protocol.frame_header_len + constants.protocol.window_update_len]u8 = undefined;
    var writer = Writer.init(&expected);
    try frame.write_window_update(&writer, 1, credited);
    try testing.expectEqualSlices(u8, writer.written(), queued);
}

test "§6.9.1: DATA past the connection window ends the connection, and past a stream window ends the stream" {
    try start_server();
    _ = try feed_request(1, "/", false);
    // The window is one byte shorter than a full frame, so the frame passes it.
    const shorter = constants.limits.frame_size_max - 1;
    test_connection.receive_window = window.Receiver.init(shorter);
    var payload: [constants.limits.frame_size_max]u8 = @splat('x');
    const bytes = try frame_bytes(test_input, constants.protocol.frame_type_data, 0, 1, &payload);
    try testing.expectEqual(error.ConnectionFailed, test_connection.receive(bytes, 0));
    try testing.expectEqual(constants.protocol.error_flow_control_error, test_connection.failure.?);
    try start_server();
    _ = try feed_request(1, "/", false);
    const record = test_connection.streams.lookup(1).live;
    record.receive = window.Receiver.init(shorter);
    const refused = (try feed_data(1, &payload, false)).?;
    try testing.expectEqual(1, refused.stream_refused.stream_id);
    try testing.expectEqual(constants.protocol.error_flow_control_error, refused.stream_refused.error_code);
}

test "http2/8.1.1: a content-length that differs from the DATA received is a stream error" {
    try start_server();
    _ = try feed_post(1, "5");
    const refused = (try feed_data(1, "test", true)).?;
    try testing.expectEqual(constants.protocol.error_protocol_error, refused.stream_refused.error_code);
    // The same request whose bytes match is reported and ends the stream.
    try start_server();
    _ = try feed_post(1, "4");
    const event = (try feed_data(1, "test", true)).?;
    try testing.expectEqualStrings("test", event.data.payload);
    try testing.expect(event.data.end_stream);
}

test "§5.1: DATA on a stream colibri reset still costs the connection window" {
    try start_server();
    _ = try feed_request(1, "/", false);
    const zero = try frame_bytes(test_input, constants.protocol.frame_type_window_update, 0, 1, "\x00\x00\x00\x00");
    _ = try feed(zero);
    _ = write_queued();
    const released = test_connection.receive_window.released;
    try testing.expectEqual(null, try feed_data(1, "test", false));
    try testing.expectEqual(released + "test".len, test_connection.receive_window.released);
}

test "the padding of a DATA frame costs window and is not part of the payload (§6.1, §10.7)" {
    try start_server();
    _ = try feed_request(1, "/", false);
    // Pad Length 4, then "ab", then four padding bytes.
    const padded = try frame_bytes(test_input, constants.protocol.frame_type_data, constants.protocol.flag_padded, 1, "\x04ab\x00\x00\x00\x00");
    const event = (try feed(padded)).?;
    try testing.expectEqualStrings("ab", event.data.payload);
    try testing.expectEqual(7, test_connection.receive_window.released);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(2, record.data_received_len);
}

/// Opens stream 1 at a client with a request that ends the client's side. Test-only.
fn open_stream_1() !void {
    try start_client();
    const request: connection.Connection.RequestHead = .{ .method = "GET", .scheme = "https", .path = "/", .authority = "example.com" };
    const sent = try test_connection.write_request(&support.test_output, &request, &.{}, &.{}, true);
    try testing.expectEqual(1, sent.stream_id);
}

test "§8.1: DATA before the response's field section is a stream error of PROTOCOL_ERROR" {
    try open_stream_1();
    const released = test_connection.receive_window.released;
    const event = (try feed_data(1, "test", true)).?;
    try testing.expectEqual(1, event.stream_refused.stream_id);
    try testing.expectEqual(constants.protocol.error_protocol_error, event.stream_refused.error_code);
    // RFC 9113 §6.9: the refused frame still cost the connection window, and gave it back.
    try testing.expectEqual(released + "test".len, test_connection.receive_window.released);
    try testing.expect(!test_connection.has_failed());
}

test "§8.1: DATA after an interim response alone is refused, and after the final one is read" {
    try open_stream_1();
    _ = try feed_response(1, "103", false);
    const early = (try feed_data(1, "test", false)).?;
    try testing.expectEqual(constants.protocol.error_protocol_error, early.stream_refused.error_code);

    try open_stream_1();
    _ = try feed_response(1, "103", false);
    _ = try feed_response(1, "200", false);
    const event = (try feed_data(1, "test", true)).?;
    try testing.expectEqualStrings("test", event.data.payload);
}

/// Makes a WINDOW_UPDATE due on stream 1 of a request, with the connection's, and leaves both
/// queued.
/// Test-only.
fn queue_stream_window_update() !void {
    try start_server();
    _ = try feed_request(1, "/", false);
    var payload: [constants.limits.frame_size_max]u8 = @splat('x');
    _ = try feed_data(1, &payload, false);
    _ = try feed_data(1, &payload, false);
}

/// A trailer section of one field, which ends the request (RFC 9113 §8.1). Test-only.
fn trailers_frame() ![]const u8 {
    var block: [constants.limits.frame_size_max]u8 = undefined;
    support.test_encoder.init(constants.protocol.header_table_size_initial, .never);
    var writer = Writer.init(&block);
    try support.test_encoder.begin_block(&writer);
    try support.test_encoder.write_field(&writer, "x-checked", "yes", .without_indexing);
    support.test_encoder.commit_block();
    const flags = constants.protocol.flag_end_headers | constants.protocol.flag_end_stream;
    return frame_bytes(test_input, constants.protocol.frame_type_headers, flags, 1, writer.written());
}

test "§5.1: once the peer ends a stream, or either side resets it, its unsent WINDOW_UPDATE is dropped" {
    // spec/tla/h2_flow_control's path: credit queued on the stream, then the peer ends its side.
    try queue_stream_window_update();
    _ = try feed_data(1, "", true);
    var queued = write_queued();
    try testing.expectEqual(0, try updates_on(queued, 1));
    // The connection's credit was freed all the same: the connection goes on.
    try testing.expectEqual(0, test_connection.receive_window.unreleased);
    try queue_stream_window_update();
    _ = try feed(try trailers_frame());
    try testing.expectEqual(0, try updates_on(write_queued(), 1));
    // RFC 9113 §6.4: a RST_STREAM from the peer closes the stream at once.
    try queue_stream_window_update();
    const cancel = [_]u8{ 0, 0, 0, @intCast(constants.protocol.error_cancel) };
    _ = try feed(try frame_bytes(test_input, constants.protocol.frame_type_rst_stream, 0, 1, &cancel));
    try testing.expectEqual(0, try updates_on(write_queued(), 1));
    // colibri's own reset closes it too, and its RST_STREAM still goes out.
    try queue_stream_window_update();
    try test_connection.reset_stream(1, constants.protocol.error_cancel);
    queued = write_queued();
    try testing.expectEqual(0, try updates_on(queued, 1));
    try testing.expect(std.mem.indexOfScalar(u8, queued, constants.protocol.frame_type_rst_stream) != null);
    // colibri's own refusal of the stream resets it too, here DATA past its window (§6.9.1).
    try queue_stream_window_update();
    // The window is one byte shorter than a full frame, so the frame passes it.
    test_connection.streams.lookup(1).live.receive = window.Receiver.init(constants.limits.frame_size_max - 1);
    var payload: [constants.limits.frame_size_max]u8 = @splat('x');
    try testing.expectEqual(1, (try feed_data(1, &payload, false)).?.stream_refused.stream_id);
    try testing.expectEqual(0, try updates_on(write_queued(), 1));
    // Credit the peer can still use is sent as before.
    try queue_stream_window_update();
    try testing.expectEqual(1, try updates_on(write_queued(), 1));
}

test "a DATA frame that makes a WINDOW_UPDATE due and then breaks its content-length takes one slot, the queue's last" {
    try start_server();
    _ = try feed_request(1, "/", false);
    _ = try feed_post(3, "5");
    // Every second full frame makes a WINDOW_UPDATE due on stream 1, until one slot is left.
    var payload: [constants.limits.frame_size_max]u8 = @splat('x');
    for (0..2 * (constants.limits.stream_replies_max - 1)) |_| _ = try feed_data(1, &payload, false);
    try testing.expectEqual(constants.limits.stream_replies_max - 1, test_connection.replies.stream_reply_count);
    // Stream 3's second frame makes a WINDOW_UPDATE due, then ends past its content-length
    // (§8.1.1). The reset drops the credit before it queues the RST_STREAM, so the frame queues one
    // reply.
    _ = try feed_data(3, &payload, false);
    const refused = (try feed_data(3, &payload, true)).?;
    try testing.expectEqual(constants.protocol.error_protocol_error, refused.stream_refused.error_code);
    try testing.expect(test_connection.replies.is_full());
    const queued = write_queued();
    try testing.expectEqual(0, try updates_on(queued, 3));
    try testing.expectEqual(constants.limits.stream_replies_max - 1, try updates_on(queued, 1));
}
