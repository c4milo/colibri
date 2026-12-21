//! The tests of decision 110's send deadlines in a server connection over TCP
//! (`connection_sends.zig`): a peer that takes too little of what the connection holds for it, or
//! in h2 opens a stream's window too slowly, is cut at its window's end, and a connection that has
//! ended closes once its last bytes are out or its linger passes.
const std = @import("std");
const h2 = @import("h2");
const http = @import("http");
const support = @import("connection_test_support.zig");
const h2_support = @import("connection_h2_test_support.zig");
const deadline_support = @import("connection_deadline_test_support.zig");

const testing = std.testing;
const connection = &support.connection;
const server_constants = support.server_constants;
const receive_at = deadline_support.receive_at;
const send_at = deadline_support.send_at;
const early_ns = deadline_support.early_ns;
const Timeout = @import("../deadline.zig").Timeout;
const ResponseBody = support.ResponseBody;

const grace_ns = server_constants.policy.rate_grace_ns;
const window_ns = server_constants.policy.rate_window_ns;
const linger_ns = server_constants.policy.close_linger_ns;
const first_end_ns = early_ns + grace_ns + window_ns;
/// The bytes the peer must take each window at the default send rate.
const quota: usize = server_constants.policy.send_rate_min * (window_ns / server_constants.nanoseconds_per_second);

const whole_request = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
const head_begun = "GET / HT";
/// An answer longer than the bytes the tests' peer takes at once, and the status it carries: 200
/// (OK), RFC 9110 §15.3.1.
const content: [answer_len]u8 = @splat('a');
const answer_len: usize = answer_windows * quota;
/// The windows of quota an answer holds: past the two a test's peer takes in full.
const answer_windows: usize = 3;
const ok_status: http.Status = .ok;
/// The bytes a test's peer takes in one `send`.
const taken_len: usize = 64;

/// Answers the h11 request `receive_at` read with `content`, and has the peer take `taken_len`
/// bytes of it at `early_ns`, so the rest waits in the output.
fn answer_slowly() !void {
    const id = (try receive_at(whole_request, early_ns)).event.?.request.id.number;
    try connection.respond(id, .{ .status = ok_status, .end = false });
    _ = try connection.write_body(id, .{ .bytes = &content, .end = true });
    try testing.expectEqual(taken_len, connection.send(support.output[0..taken_len], early_ns));
}

/// The peer takes `len` bytes at `now_ns`.
fn take(len: usize, now_ns: u64) usize {
    return connection.send(support.output[0..len], now_ns);
}

test "decision 110: a peer that takes too little of what the connection holds is cut when its window ends" {
    try support.start_cleartext(.h11);
    try answer_slowly();
    try testing.expectEqual(first_end_ns, connection.deadline_ns().?);
    try testing.expectEqual(quota - 1, take(quota - 1, early_ns + 1));
    connection.on_instant(first_end_ns - 1);
    try testing.expectEqual(null, connection.close_reason());
    connection.on_instant(first_end_ns);
    try testing.expectEqual(.send_rate, connection.close_reason().?.timeout);
    // RFC 9112 §9.6: nothing more goes out, and the connection closes when its linger passes.
    try testing.expect(!connection.should_close());
    try testing.expectEqual(first_end_ns + linger_ns, connection.deadline_ns().?);
    connection.on_instant(first_end_ns + linger_ns - 1);
    try testing.expect(!connection.should_close());
    connection.on_instant(first_end_ns + linger_ns);
    try testing.expect(connection.should_close());
}

test "decision 110: a peer that takes the quota each window is not cut, and an empty output stops the meter" {
    try support.start_cleartext(.h11);
    try answer_slowly();
    try testing.expectEqual(quota, take(quota, early_ns + 1));
    try testing.expectEqual(first_end_ns + window_ns, connection.deadline_ns().?);
    try testing.expectEqual(quota, take(quota, first_end_ns));
    connection.on_instant(first_end_ns + window_ns);
    try testing.expectEqual(null, connection.close_reason());
    _ = send_at(first_end_ns + window_ns);
    // The response is out, and only the idle deadline runs.
    try testing.expectEqual(first_end_ns + window_ns + server_constants.policy.idle_timeout_ns, connection.deadline_ns().?);
}

test "decision 110: a connection a deadline ended closes at its linger when the peer takes nothing, and at once when it takes all" {
    try support.start_cleartext(.h11);
    _ = try receive_at(head_begun, early_ns);
    const ended_ns = server_constants.policy.first_request_timeout_ns;
    connection.on_instant(ended_ns);
    // The 408 waits: the peer's socket takes nothing.
    try testing.expectEqual(0, take(0, ended_ns));
    try testing.expect(!connection.should_close());
    connection.on_instant(ended_ns + linger_ns);
    try testing.expect(connection.should_close());
    try support.start_cleartext(.h11);
    _ = try receive_at(head_begun, early_ns);
    connection.on_instant(ended_ns);
    _ = send_at(ended_ns);
    try testing.expect(connection.should_close());
}

test "decision 110: a connection that finished with no deadline closes at its linger when the peer takes nothing" {
    // RFC 9112 §9.6: the server closes after the response to a request with "close".
    try support.start_cleartext(.h11);
    const id = (try receive_at(closing_request, early_ns)).event.?.request.id.number;
    try connection.respond(id, .{ .status = ok_status, .end = true });
    // The response is whole, and the peer's socket takes nothing of it.
    try testing.expectEqual(0, take(0, early_ns));
    try testing.expectEqual(early_ns + linger_ns, connection.deadline_ns().?);
    connection.on_instant(early_ns + linger_ns - 1);
    try testing.expect(!connection.should_close());
    connection.on_instant(early_ns + linger_ns);
    try testing.expect(connection.should_close());
    try testing.expectEqual(null, connection.close_reason());
}

const closing_request = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

test "decision 110: with no send rate and no linger, a connection waits on its peer" {
    try support.start_cleartext(.h11);
    try connection.set_timeouts(.{ .send_rate_min = null, .linger_ns = null });
    try answer_slowly();
    try testing.expectEqual(null, connection.deadline_ns());
    connection.on_instant(first_end_ns + window_ns);
    try testing.expectEqual(null, connection.close_reason());
}

/// An h2 connection whose client asked for streams with a window of `stream_window` bytes, and
/// a request on stream 1 whose answer began and whose content, once the window is spent, waits on
/// it.
fn answer_blocked(stream_window: u32) !void {
    try h2_support.start();
    try block_first(stream_window, early_ns);
}

/// At `now_ns`, the client of a started h2 connection asks for streams with a window of
/// `stream_window` bytes. Then the answer to its request on stream 1 waits on the window.
fn block_first(stream_window: u32, now_ns: u64) !void {
    var frame: [h2.constants.protocol.frame_header_len + h2.constants.protocol.setting_len]u8 = undefined;
    var writer = h2.core.Writer.init(&frame);
    try h2.frame.write_settings(&writer, &.{.{ .id = h2.constants.protocol.setting_initial_window_size, .value = stream_window }});
    _ = try receive_at(writer.written(), now_ns);
    _ = try receive_at(try h2_support.request_frame(1, "/", true), now_ns);
    try connection.respond(1, .{ .status = ok_status, .end = false });
    const written = connection.write_body(1, .{ .bytes = &content, .end = true }) catch 0;
    try testing.expectError(error.Blocked, connection.write_body(1, .{ .bytes = content[written..], .end = true }));
}

test "RFC 9113 §10.5: a stream whose window stays under the floor is reset with CANCEL when its window ends" {
    // The client's windows start at the floor, so the floor holds the frames it opens less for.
    try answer_blocked(floor_len);
    _ = send_at(early_ns);
    try testing.expectEqual(first_end_ns, connection.deadline_ns().?);
    // The client opens the window by less than the floor, so no frame goes out.
    var frame: [h2.constants.protocol.frame_header_len + h2.constants.protocol.window_update_len]u8 = undefined;
    var writer = h2.core.Writer.init(&frame);
    try h2.frame.write_window_update(&writer, 1, server_constants.policy.data_frame_len_min - 1);
    _ = try receive_at(writer.written(), early_ns + 1);
    try testing.expectError(error.Blocked, connection.write_body(1, .{ .bytes = &content, .end = true }));
    connection.on_instant(first_end_ns);
    // The stream ends, and the connection goes on.
    try testing.expectEqual(null, connection.close_reason());
    try testing.expectEqual(h2.constants.protocol.error_cancel, try deadline_support.reset_code(send_at(first_end_ns), 1));
    const cancelled = (try connection.receive(&.{}, first_end_ns)).event.?.cancelled;
    try testing.expectEqual(1, cancelled.id.number);
    try testing.expectEqual(Timeout.send_rate, cancelled.reason.timeout);
}

test "decision 110: a stream's window meter waits while the connection holds other octets" {
    try answer_blocked(0);
    // The HEADERS frame stays in the output: the peer takes nothing.
    try testing.expectEqual(0, take(0, early_ns));
    connection.on_instant(first_end_ns);
    // The connection's meter judges it, not the stream's.
    try testing.expectEqual(.send_rate, connection.close_reason().?.timeout);
}

test "decision 110: a stream the connection's window holds ends the connection with ENHANCE_YOUR_CALM" {
    try h2_support.start();
    _ = try receive_at(try h2_support.request_frame(1, "/", true), early_ns);
    try connection.respond(1, .{ .status = ok_status, .end = false });
    connection.session.h2.send_window = h2.Window.init(server_constants.policy.data_frame_len_min - 1);
    // As after an increment below the floor, which makes the floor apply.
    connection.session.h2.tiny_update_read = true;
    try testing.expectError(error.Blocked, connection.write_body(1, .{ .bytes = &content, .end = true }));
    _ = send_at(early_ns);
    connection.on_instant(first_end_ns);
    try testing.expectEqual(.send_rate, connection.close_reason().?.timeout);
    try testing.expectEqual(h2.constants.protocol.error_enhance_your_calm, try deadline_support.goaway_code(send_at(first_end_ns)));
}

/// Whether `receive` has nothing more to report at `now_ns`.
fn reports_nothing(now_ns: u64) !bool {
    return (try connection.receive(&.{}, now_ns)).event == null;
}

test "decision 110: a stream held by its window that ends, or is cancelled, runs no send deadline" {
    // The caller ends the response with trailers before its content is out.
    try answer_blocked(0);
    try connection.write_trailers(1, &.{.{ .name = "checksum", .value = "1" }});
    _ = send_at(early_ns);
    try testing.expectEqual(1, (try connection.receive(&.{}, early_ns)).event.?.done.id.number);
    connection.on_instant(first_end_ns);
    try testing.expect(try reports_nothing(first_end_ns));
    // The peer resets the stream.
    try answer_blocked(0);
    _ = send_at(early_ns);
    var frame: [h2.constants.protocol.frame_header_len + h2.constants.protocol.rst_stream_len]u8 = undefined;
    var writer = h2.core.Writer.init(&frame);
    try h2.frame.write_rst_stream(&writer, 1, h2.constants.protocol.error_cancel);
    try testing.expect((try receive_at(writer.written(), early_ns + 1)).event.?.cancelled.reason == .peer_reset);
    connection.on_instant(first_end_ns);
    try testing.expect(try reports_nothing(first_end_ns));
    // The caller cancels the request.
    try answer_blocked(0);
    _ = send_at(early_ns);
    connection.cancel(1);
    connection.on_instant(first_end_ns);
    try testing.expect(try reports_nothing(first_end_ns));
}

/// An h2 connection with streams of window 0, and an upload on stream 1 whose answer began and
/// whose content waits on the window.
fn upload_blocked() !void {
    try h2_support.start();
    var frame: [h2.constants.protocol.frame_header_len + h2.constants.protocol.setting_len]u8 = undefined;
    var writer = h2.core.Writer.init(&frame);
    try h2.frame.write_settings(&writer, &.{.{ .id = h2.constants.protocol.setting_initial_window_size, .value = 0 }});
    _ = try receive_at(writer.written(), early_ns);
    _ = try receive_at(try h2_support.request_frame_with(1, "POST", "/u", &.{}, false), early_ns);
    try connection.respond(1, .{ .status = ok_status, .end = false });
    try testing.expectError(error.Blocked, connection.write_body(1, .{ .bytes = &content, .end = true }));
    _ = send_at(early_ns);
}

test "decision 110: a stream a body deadline ends gets one cancelled, not a second for its send" {
    try upload_blocked();
    connection.on_instant(first_end_ns);
    try testing.expectEqual(Timeout.body_rate, (try connection.receive(&.{}, first_end_ns)).event.?.cancelled.reason.timeout);
    try testing.expect(try reports_nothing(first_end_ns));
}

test "decision 110: a stream a send deadline ends gets one cancelled, not a second for its body" {
    try upload_blocked();
    // The body keeps its rate for a window, so the send deadline passes first.
    _ = try receive_at(try deadline_support.data_frame(1, content[0..quota], false, 0), early_ns + 1);
    connection.on_instant(first_end_ns);
    try testing.expectEqual(Timeout.send_rate, (try connection.receive(&.{}, first_end_ns)).event.?.cancelled.reason.timeout);
    connection.on_instant(first_end_ns + window_ns);
    try testing.expect(try reports_nothing(first_end_ns + window_ns));
}

/// A WINDOW_UPDATE frame for `stream_id` adding `increment` bytes.
fn window_update(stream_id: u32, increment: u32) ![h2.constants.protocol.frame_header_len + h2.constants.protocol.window_update_len]u8 {
    var frame: [h2.constants.protocol.frame_header_len + h2.constants.protocol.window_update_len]u8 = undefined;
    var writer = h2.core.Writer.init(&frame);
    try h2.frame.write_window_update(&writer, stream_id, increment);
    return frame;
}

const second_ns: u64 = server_constants.nanoseconds_per_second;
const floor_len: u32 = server_constants.policy.data_frame_len_min;

test "decision 110: a stream whose window opens a floor at a time, at the rate, is not cut" {
    try answer_blocked(0);
    _ = send_at(early_ns);
    var written: usize = 0;
    // A floor a second: the quota each window, the first window's bytes counted in it, and the
    // bytes at its end in the next.
    const windows_len = (grace_ns + 2 * window_ns) / second_ns;
    for (1..windows_len) |k| {
        const now_ns = early_ns + k * second_ns;
        _ = try receive_at(&(try window_update(1, floor_len)), now_ns);
        written += try connection.write_body(1, .{ .bytes = content[written..], .end = true });
        _ = send_at(now_ns);
    }
    connection.on_instant(first_end_ns + window_ns);
    try testing.expectEqual(null, connection.close_reason());
    try testing.expect(try reports_nothing(first_end_ns + window_ns));
}

test "decision 110: a stream whose window lets a write through is held no more" {
    try answer_blocked(0);
    _ = send_at(early_ns);
    _ = try receive_at(&(try window_update(1, answer_len)), early_ns + 1);
    // One frame's bytes go out, and the caller writes no more for a while.
    const frame_octets = content[0..h2.constants.protocol.max_frame_size_initial];
    try testing.expectEqual(frame_octets.len, try connection.write_body(1, .{ .bytes = frame_octets, .end = false }));
    _ = send_at(early_ns + 1);
    connection.on_instant(first_end_ns + window_ns);
    try testing.expect(try reports_nothing(first_end_ns + window_ns));
}

test "decision 110: a stream's window meter does not run while another stream's octets fill the output" {
    try answer_blocked(0);
    // Stream 3's answer fills the output, and its window lets it all through.
    _ = try receive_at(try h2_support.request_frame(3, "/", true), early_ns);
    _ = try receive_at(&(try window_update(3, answer_len)), early_ns);
    try connection.respond(3, .{ .status = ok_status, .end = false });
    var written: usize = 0;
    for (0..answer_windows + 1) |_| {
        written += connection.write_body(3, .{ .bytes = content[written..], .end = true }) catch break;
    }
    // The peer takes a quota each window, so the connection's meter holds.
    try testing.expectEqual(quota, take(quota, early_ns + 1));
    try testing.expectEqual(quota, take(quota, first_end_ns));
    connection.on_instant(first_end_ns);
    try testing.expectEqual(null, connection.close_reason());
    // Stream 3's answer is done, and stream 1 is not cut.
    try testing.expectEqual(3, (try connection.receive(&.{}, first_end_ns)).event.?.done.id.number);
    try testing.expect(try reports_nothing(first_end_ns));
}

test "decision 110: a held stream takes a freed entry before it writes a new one, so a long connection keeps one" {
    try answer_blocked(0);
    connection.cancel(1);
    // More streams than the table holds, each held by its window until the client opens it.
    var stream_id: u32 = 3;
    for (0..server_constants.limits.bodies_max + 4) |_| {
        _ = try receive_at(try h2_support.request_frame(stream_id, "/", true), early_ns);
        try connection.respond(stream_id, .{ .status = ok_status, .end = false });
        const last: ResponseBody = .{ .bytes = content[0..1], .end = true };
        try testing.expectError(error.Blocked, connection.write_body(stream_id, last));
        _ = try receive_at(&(try window_update(stream_id, 1)), early_ns);
        try testing.expectEqual(1, try connection.write_body(stream_id, last));
        _ = send_at(early_ns);
        try testing.expectEqual(stream_id, (try connection.receive(&.{}, early_ns)).event.?.done.id.number);
        stream_id += 2;
    }
    try testing.expectEqual(1, connection.sends.written);
}

test "decision 110: init forgets the entries the slot's last connection wrote" {
    // The connection ends while the meters of streams 1 and 3 run from `early_ns`.
    try answer_blocked(0);
    _ = try receive_at(try h2_support.request_frame(3, "/", true), early_ns);
    try connection.respond(3, .{ .status = ok_status, .end = false });
    try testing.expectError(error.Blocked, connection.write_body(3, .{ .bytes = &content, .end = true }));
    _ = send_at(early_ns);
    try testing.expectEqual(2, connection.sends.written);
    // The next connection in the slot starts from no entry written, and its stream's meter runs
    // from the instant its own window holds it. No scan reads the entry stream 3 left.
    try h2_support.start();
    try testing.expectEqual(0, connection.sends.written);
    try testing.expectEqual(0, connection.sends.used);
    try block_first(0, early_ns + 1);
    _ = send_at(early_ns + 1);
    try testing.expectEqual(1, connection.sends.written);
    connection.on_instant(first_end_ns);
    try testing.expect(try reports_nothing(first_end_ns));
    try testing.expectEqual(first_end_ns + 1, connection.deadline_ns().?);
}
