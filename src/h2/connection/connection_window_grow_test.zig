//! The tests of decision 179 at the connection: the round trip that the acknowledgment of
//! colibri's SETTINGS sets, and the growth that a WINDOW_UPDATE then carries, at a server and at a
//! client that holds a stream's credit. Beside `connection_data.zig`, `connection_control.zig` and
//! `connection_round_trip.zig`, which hold the code.
const std = @import("std");
const core = @import("core");
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const connection = @import("connection.zig");
const support = @import("connection_test_support.zig");
const window = @import("../window.zig");

const testing = std.testing;
const Event = connection.Event;
const test_connection = &support.test_connection;
const test_input = &support.test_input;
const write_queued = support.write_queued;

/// The largest DATA payload the peer sends colibri (RFC 9113 §4.2).
const full_payload: [constants.limits.frame_size_max]u8 = @splat('x');

/// The round trip the peer's answer gives, and an instant inside two of them and one at two.
const round_trip_ns: u64 = 50_000_000;
const inside_ns: u64 = 60_000_000;
const outside_ns: u64 = constants.policy.window_tune_round_trips * round_trip_ns;

/// The full frames whose credit makes a WINDOW_UPDATE due on the initial window, the credit they
/// free, and the increment once the window doubled with it.
const frames_per_update: u32 = 2;
const two_frames: u32 = frames_per_update * constants.limits.frame_size_max;
const grown_increment: u32 = two_frames + constants.policy.window_initial;

/// Feeds `input` whole at `now_ns` and requires the connection to consume all of it.
fn feed_at(input: []const u8, now_ns: u64) !?Event {
    const received = try test_connection.receive(input, now_ns);
    try testing.expectEqual(input.len, received.consumed);
    return received.event;
}

/// Feeds one full DATA frame on `stream_id` at `now_ns`.
fn data_at(stream_id: u32, now_ns: u64) !?Event {
    const bytes = try support.frame_bytes(test_input, constants.protocol.frame_type_data, 0, stream_id, &full_payload);
    return feed_at(bytes, now_ns);
}

/// Feeds the peer's acknowledgment of colibri's SETTINGS at `now_ns`. colibri wrote its SETTINGS
/// at instant 0, when the test started it, so the round trip is `now_ns`.
fn acknowledge_settings_at(now_ns: u64) !?Event {
    const bytes = try support.frame_bytes(test_input, constants.protocol.frame_type_settings, constants.protocol.flag_ack, constants.protocol.connection_stream_id, "");
    return feed_at(bytes, now_ns);
}

/// The frames of `queued` a reader reads, one at a time.
const Frames = struct {
    reader: core.Reader,

    fn next(frames: *Frames) !?struct { header: frame.Header, payload: []const u8 } {
        if (frames.reader.remaining_len() == 0) return null;
        const header = try frame.read_header(&frames.reader);
        return .{ .header = header, .payload = try frames.reader.take(header.length) };
    }
};

/// The increment of the first WINDOW_UPDATE on `stream_id` in `queued`, or null for none.
fn increment_on(queued: []const u8, stream_id: u32) !?u32 {
    var frames: Frames = .{ .reader = core.Reader.init(queued) };
    // Bounded: each frame takes at least its header from `queued`.
    for (0..queued.len) |_| {
        const read = try frames.next() orelse return null;
        if (read.header.type != .window_update or read.header.stream_id != stream_id) continue;
        // RFC 9113 §6.9: the increment is 31 bits after one reserved bit.
        return std.mem.readInt(u32, read.payload[0..constants.protocol.window_update_len], .big) & constants.protocol.window_max;
    }
    return null;
}

/// A server that read a request on stream 1 and two full frames of its content at instant 0, and
/// wrote the frames it queued for them.
fn server_credited_once() !void {
    try support.start_server();
    _ = try support.feed_request(1, "/", false);
    _ = try data_at(1, 0);
    _ = try data_at(1, 0);
    const queued = write_queued();
    try testing.expectEqual(two_frames, (try increment_on(queued, 1)).?);
}

test "decision 179: the acknowledgment of colibri's SETTINGS sets the round trip, once" {
    try server_credited_once();
    try testing.expectEqual(0, test_connection.round_trip.measured_ns);
    try testing.expectEqual(Event.settings_acknowledged, (try acknowledge_settings_at(round_trip_ns)).?);
    try testing.expectEqual(round_trip_ns, test_connection.round_trip.measured_ns);
    // RFC 9113 §6.5.3: an acknowledgment of no SETTINGS frame colibri sent is discarded, and
    // times nothing.
    try testing.expectEqual(null, try acknowledge_settings_at(inside_ns));
    try testing.expectEqual(round_trip_ns, test_connection.round_trip.measured_ns);
}

test "decision 179: the round trip runs from the instant colibri wrote its SETTINGS" {
    const written_ns: u64 = 1_000_000;
    test_connection.init(.{ .role = .server });
    _ = test_connection.write_pending(&support.test_output, written_ns);
    _ = try feed_at(constants.protocol.client_preface, written_ns);
    _ = try feed_at(support.empty_settings, written_ns);
    _ = write_queued();
    _ = try acknowledge_settings_at(written_ns + round_trip_ns);
    try testing.expectEqual(round_trip_ns, test_connection.round_trip.measured_ns);
}

test "decision 179: credit due again inside two round trips grows the stream's window" {
    try server_credited_once();
    _ = try acknowledge_settings_at(round_trip_ns);
    _ = try data_at(1, inside_ns);
    _ = try data_at(1, inside_ns);
    const queued = write_queued();
    try testing.expectEqual(grown_increment, (try increment_on(queued, 1)).?);
    const doubled = constants.policy.window_initial * constants.policy.window_growth;
    try testing.expectEqual(doubled, test_connection.streams.lookup(1).live.receive.size);
}

test "decision 179 as amended: the connection's window opens at the preface, and a client's streams start wide" {
    try support.start_server();
    try testing.expectEqual(constants.policy.window_connection_opened, test_connection.receive_window.size);
    try testing.expectEqual(constants.policy.window_connection_opened, test_connection.receive_window.window.available);
    try open_held_stream();
    try testing.expectEqual(constants.policy.window_connection_opened, test_connection.receive_window.size);
    try testing.expectEqual(constants.policy.window_initial_client, test_connection.streams.lookup(1).live.receive.size);
}

test "decision 179: credit due at two round trips, or with no SETTINGS acknowledged, grows no window" {
    try server_credited_once();
    _ = try acknowledge_settings_at(round_trip_ns);
    _ = try data_at(1, outside_ns);
    _ = try data_at(1, outside_ns);
    try testing.expectEqual(two_frames, (try increment_on(write_queued(), 1)).?);
    try server_credited_once();
    _ = try data_at(1, inside_ns);
    _ = try data_at(1, inside_ns);
    try testing.expectEqual(two_frames, (try increment_on(write_queued(), 1)).?);
    try testing.expectEqual(constants.policy.window_initial, test_connection.streams.lookup(1).live.receive.size);
}

/// A client that opened stream 1 holding its credit, and read the response's head.
fn open_held_stream() !void {
    try support.start_client();
    const request: connection.Connection.RequestHead = .{ .method = "GET", .scheme = "https", .path = "/", .authority = "a", .hold_credit = true };
    const sent = try test_connection.write_request(&support.test_output, &request, &.{}, &.{}, true);
    try testing.expectEqual(1, sent.stream_id);
    _ = try support.feed_response(1, "200", false);
}

/// Puts the window of stream 1 back at 65,535 bytes, which the test below grows from.
fn hold_initial_window() void {
    test_connection.streams.lookup(1).live.receive = window.Receiver.init(constants.policy.window_initial);
}

/// Feeds the stream's whole window on stream 1 at `now_ns`, in full frames and one shorter frame.
fn fill_window_at(now_ns: u64) !void {
    const size = test_connection.streams.lookup(1).live.receive.size;
    var left: usize = size;
    // Bounded: each frame carries at least one byte of what is left.
    while (left > 0) {
        const len = @min(left, full_payload.len);
        const bytes = try support.frame_bytes(test_input, constants.protocol.frame_type_data, 0, 1, full_payload[0..len]);
        _ = (try feed_at(bytes, now_ns)).?.data;
        left -= len;
    }
}

test "decision 179: a held stream's release takes the instant of the last receive, and grows inside two round trips" {
    try open_held_stream();
    hold_initial_window();
    try fill_window_at(0);
    _ = write_queued();
    test_connection.release_stream(1, constants.policy.window_initial);
    try testing.expectEqual(constants.policy.window_initial, (try increment_on(write_queued(), 1)).?);
    _ = try acknowledge_settings_at(round_trip_ns);
    try fill_window_at(inside_ns);
    _ = write_queued();
    test_connection.release_stream(1, constants.policy.window_initial);
    const doubled = constants.policy.window_initial * constants.policy.window_growth;
    try testing.expectEqual(doubled, (try increment_on(write_queued(), 1)).?);
    try testing.expectEqual(inside_ns, test_connection.streams.lookup(1).live.receive.credited_at_ns.?);
}

/// The bytes a route takes in the tests of `widen_stream_window`: a body of 1 MiB.
const route_takes: u64 = 1_048_576;

test "decision 179 as amended: widen_stream_window opens a stream's window and queues the difference" {
    try support.start_server();
    _ = try support.feed_request(1, "/", false);
    test_connection.widen_stream_window(1, route_takes);
    try testing.expectEqual(route_takes - constants.policy.window_initial, (try increment_on(write_queued(), 1)).?);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(route_takes, record.receive.size);
    try testing.expectEqual(@as(i64, route_takes), record.receive.window.available);
    // A narrower one, or the same, changes nothing: a window never shrinks.
    test_connection.widen_stream_window(1, route_takes / 2);
    test_connection.widen_stream_window(1, route_takes);
    try testing.expect(!test_connection.has_pending());
}

test "decision 179 as amended: widen_stream_window opens no more than the request's content-length" {
    try support.start_server();
    _ = try support.feed_request(1, "/", false);
    const record = test_connection.streams.lookup(1).live;
    // RFC 9113 §8.1.1: the stream carries as many bytes of DATA as its content-length states.
    record.content_length = constants.policy.window_initial + 100;
    test_connection.widen_stream_window(1, route_takes);
    try testing.expectEqual(100, (try increment_on(write_queued(), 1)).?);
    // A content-length the window already holds widens nothing.
    _ = try support.feed_request(3, "/", false);
    test_connection.streams.lookup(3).live.content_length = constants.policy.window_initial;
    test_connection.widen_stream_window(3, route_takes);
    try testing.expect(!test_connection.has_pending());
}

test "decision 179 as amended: widen_stream_window stops at window_grown_max" {
    try support.start_server();
    _ = try support.feed_request(1, "/", false);
    test_connection.widen_stream_window(1, std.math.maxInt(u64));
    const grown = constants.policy.window_grown_max - constants.policy.window_initial;
    try testing.expectEqual(grown, (try increment_on(write_queued(), 1)).?);
    try testing.expectEqual(constants.policy.window_grown_max, test_connection.streams.lookup(1).live.receive.size);
}

test "decision 179 as amended: widen_stream_window does nothing on a stream the peer ended or that is gone" {
    try support.start_server();
    // RFC 9113 §5.1: a request that ends with its head leaves the stream half closed (remote), so
    // the peer sends no DATA and no WINDOW_UPDATE may follow.
    _ = try support.feed_request(1, "/", true);
    test_connection.widen_stream_window(1, route_takes);
    test_connection.widen_stream_window(3, route_takes);
    try testing.expect(!test_connection.has_pending());
    try testing.expectEqual(constants.policy.window_initial, test_connection.streams.lookup(1).live.receive.size);
}

test "RFC 9113 §6.9.1: DATA past 2^31-1 bytes while no WINDOW_UPDATE is written is FLOW_CONTROL_ERROR" {
    try support.start_server();
    _ = try support.feed_request(1, "/", false);
    // The program resets the stream, so colibri discards its DATA and counts the connection window.
    try test_connection.reset_stream(1, constants.protocol.error_protocol_error);
    const bytes = try support.frame_bytes(test_input, constants.protocol.frame_type_data, 0, 1, &full_payload);
    // The program writes nothing colibri has queued, as when the peer reads nothing.
    const frames_under_max = constants.protocol.window_max / constants.limits.frame_size_max;
    for (0..frames_under_max - frames_per_update) |_| {
        try testing.expectEqual(bytes.len, (try test_connection.receive(bytes, 0)).consumed);
    }
    try testing.expectEqual(null, test_connection.failure);
    for (0..frames_per_update * 2) |_| _ = test_connection.receive(bytes, 0) catch break;
    try testing.expectEqual(constants.protocol.error_flow_control_error, test_connection.failure.?);
}
