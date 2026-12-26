//! The stream credit a caller holds and gives back (RFC 9113 §6.9.1). Part of design §8 step 39,
//! beside `connection_data.zig`.
//!
//! A stream that `write_request` opened with `hold_credit` gives back no stream credit for its data
//! as its DATA frames arrive. The caller gives the credit back with `release_stream` once it has
//! used the bytes, so the peer sends no more on that stream than the caller takes. The
//! connection's credit still goes back at each frame, so the other streams keep their windows.
//!
//! The program calls `release_stream`, not a frame the connection reads, so the reply queue can be
//! full. The credit then stays in the stream's `released` count, and `write_replies` queues the
//! WINDOW_UPDATE once the queue has space again.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");
const streams_table = @import("../stream/streams.zig");
const connection = @import("connection.zig");
const connection_send = @import("connection_send.zig");

const Connection = connection.Connection;
const Stream = streams_table.Stream;

/// Gives back `len` bytes of the stream credit `stream_id` holds. It does nothing on a stream the
/// table no longer holds, and queues no WINDOW_UPDATE on a stream the peer can send no more on
/// (RFC 9113 §5.1).
pub fn release_stream(target: *Connection, stream_id: u32, len: u32) void {
    if (!connection_send.names_stream(stream_id)) return;
    const record = switch (target.streams.lookup(stream_id)) {
        .live => |record| record,
        // RFC 9113 §5.1: the stream is closed, so no WINDOW_UPDATE may go out on it.
        .idle, .reset_and_dropped, .forgotten => return,
    };
    assert(record.hold_credit);
    assert(len <= record.receive.unreleased);
    // RFC 9113 §5.1: once the peer ended its side, or the stream closed, no DATA comes on it and
    // no WINDOW_UPDATE may follow. The count still moves, so the window stays whole.
    // The caller gives the credit back between two calls of `receive`, so it takes the instant
    // of the last one (decision 179).
    const timing = target.round_trip.timing(target.round_trip.received_at_ns);
    if (!receives_data(record)) {
        _ = record.receive.release(len, timing);
        return;
    }
    if (!has_stream_space(target)) {
        record.receive.release_later(len);
        target.stream_credit_waiting = true;
        return;
    }
    const increment = record.receive.release(len, timing) orelse return;
    push_update(target, record, increment);
}

/// Queues the WINDOW_UPDATE frames that `release_stream` kept back for want of space, as many as
/// the queue holds now. `write_replies` calls it once its first write has made space.
pub fn queue_waiting(target: *Connection) void {
    assert(target.stream_credit_waiting);
    // RFC 9113 §6.8: a connection that failed sends its GOAWAY last, so it sends no more credit.
    if (target.failure != null) {
        target.stream_credit_waiting = false;
        return;
    }
    var records = target.streams.iterator();
    // Bounded by the table's capacity, `concurrent_streams_max`.
    while (records.next()) |record| {
        if (!record.hold_credit or !receives_data(record)) continue;
        if (!record.receive.credit_due()) continue;
        if (!has_stream_space(target)) return;
        // The credit is due, so a release of no more bytes gives all of it back.
        const timing = target.round_trip.timing(target.round_trip.received_at_ns);
        push_update(target, record, record.receive.release(0, timing).?);
    }
    target.stream_credit_waiting = false;
}

/// Widens the receive window of `stream_id` to `len` bytes, up to `window_grown_max`, and queues
/// the growth for the peer in a WINDOW_UPDATE, so it sends that much at once (decision 179 as
/// amended). It does nothing on a stream the peer can send no more on (RFC 9113 §5.1), on one
/// already as wide, and while the reply queue is full: the window then grows as its credit comes
/// back.
pub fn widen_stream(target: *Connection, stream_id: u32, len: u64) void {
    if (!connection_send.names_stream(stream_id)) return;
    const record = switch (target.streams.lookup(stream_id)) {
        .live => |record| record,
        .idle, .reset_and_dropped, .forgotten => return,
    };
    // RFC 9113 §5.1: once the peer ended its side, no WINDOW_UPDATE may follow.
    if (!receives_data(record) or !has_stream_space(target)) return;
    // RFC 9113 §8.1.1: a message carries as many bytes of DATA as its content-length states, so a
    // window wider than that is never used.
    const wanted = if (record.content_length) |stated| @min(len, stated) else len;
    const growth = record.receive.widen(wanted);
    if (growth > 0) push_update(target, record, growth);
}

/// Whether the peer may still send DATA on the stream: it is open, or only colibri ended its side
/// (RFC 9113 §5.1).
fn receives_data(record: *const Stream) bool {
    return record.state == .open or record.state == .half_closed_local;
}

fn has_stream_space(target: *const Connection) bool {
    return target.replies.stream_reply_count < constants.limits.stream_replies_max;
}

fn push_update(target: *Connection, record: *const Stream, increment: u32) void {
    assert(record.id <= constants.protocol.stream_id_max);
    target.replies.push_stream_reply(.{
        .stream_id = @intCast(record.id),
        .kind = .window_update,
        .value = increment,
    });
}

const testing = std.testing;
const support = @import("connection_test_support.zig");
const window = @import("../window.zig");
const test_connection = &support.test_connection;
const feed_data = support.feed_data;
const updates_on = support.updates_on;
const write_queued = support.write_queued;

/// The largest DATA payload the peer sends colibri (RFC 9113 §4.2). Test-only.
const full_payload: [constants.limits.frame_size_max]u8 = @splat('x');

/// Opens stream 1 at a client with `hold_credit`, and reads the response's head. Test-only.
fn open_held_stream() !void {
    try open_held_stream_ending(true);
}

/// As `open_held_stream`, with the request's own side ended when `end_stream`, and left open for
/// its content otherwise. Test-only.
fn open_held_stream_ending(end_stream: bool) !void {
    try support.start_client();
    const request: connection.Connection.RequestHead = .{ .method = "POST", .scheme = "https", .path = "/", .authority = "a", .hold_credit = true };
    const sent = try test_connection.write_request(&support.test_output, &request, &.{}, &.{}, end_stream);
    try testing.expectEqual(1, sent.stream_id);
    _ = try support.feed_response(1, "200", false);
    hold_initial_window(1);
}

/// Puts the window of `stream_id` back at 65,535 bytes. A client's streams start at
/// `window_initial_client` (decision 179 as amended), and these tests count frames against the
/// smaller window. Test-only.
fn hold_initial_window(stream_id: u32) void {
    test_connection.streams.lookup(stream_id).live.receive = window.Receiver.init(constants.policy.window_initial);
}

/// Feeds the peer's whole stream window on stream 1 in full frames. Test-only.
fn fill_stream_window() !void {
    var left: usize = constants.protocol.initial_window_size_initial;
    // Bounded: each frame carries at least one byte of what is left.
    while (left > 0) {
        const len = @min(left, full_payload.len);
        _ = (try feed_data(1, full_payload[0..len], false)).?.data;
        left -= len;
    }
}

test "§6.9: a held stream queues no WINDOW_UPDATE for its whole window, and the connection's goes back" {
    try open_held_stream();
    try fill_stream_window();
    const queued = write_queued();
    try testing.expectEqual(0, try updates_on(queued, 1));
    // RFC 9113 §6.9.1: the connection's credit flows on, so the other streams keep their windows.
    try testing.expectEqual(0, test_connection.receive_window.unreleased);
    try testing.expectEqual(0, test_connection.streams.lookup(1).live.receive.window.available);
}

test "§6.9: a release gives the stream its credit back in one WINDOW_UPDATE" {
    try open_held_stream();
    try fill_stream_window();
    _ = write_queued();
    test_connection.release_stream(1, constants.protocol.initial_window_size_initial);
    try testing.expect(test_connection.window_update_due());
    try testing.expectEqual(1, try updates_on(write_queued(), 1));
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(constants.protocol.initial_window_size_initial, record.receive.window.available);
    try testing.expect(!test_connection.window_update_due());
}

test "§5.1: a release on a stream the peer ended, or one the table forgot, queues nothing" {
    try open_held_stream();
    _ = try feed_data(1, &full_payload, false);
    _ = try feed_data(1, &full_payload, true);
    _ = write_queued();
    test_connection.release_stream(1, 2 * full_payload.len);
    try testing.expectEqual(0, try updates_on(write_queued(), 1));
    test_connection.release_stream(1001, 1);
    try testing.expect(!test_connection.has_pending());
}

/// The stream that gives its credit back at each frame, beside the held stream 1. Test-only.
const plain_stream_id: u32 = 3;
/// Full frames that make one WINDOW_UPDATE due on a stream: two pass `window_update_threshold`.
/// Test-only.
const frames_per_update: usize = 2;

/// Holds two full frames of credit on stream 1, and fills the reply queue with stream 3's
/// WINDOW_UPDATE frames. Test-only.
fn fill_reply_queue() !void {
    try open_held_stream();
    _ = try feed_data(1, &full_payload, false);
    _ = try feed_data(1, &full_payload, false);
    const plain: connection.Connection.RequestHead = .{ .method = "GET", .scheme = "https", .path = "/", .authority = "a" };
    _ = try test_connection.write_request(&support.test_output, &plain, &.{}, &.{}, true);
    _ = try support.feed_response(plain_stream_id, "200", false);
    hold_initial_window(plain_stream_id);
    for (0..frames_per_update * constants.limits.stream_replies_max) |_| _ = try feed_data(plain_stream_id, &full_payload, false);
    try testing.expectEqual(constants.limits.stream_replies_max, test_connection.replies.stream_reply_count);
}

test "decision 179 as amended: widen_stream_window does nothing while the reply queue is full" {
    try fill_reply_queue();
    test_connection.widen_stream_window(plain_stream_id, constants.policy.window_grown_max);
    try testing.expectEqual(constants.policy.window_initial, test_connection.streams.lookup(plain_stream_id).live.receive.size);
    try testing.expectEqual(constants.limits.stream_replies_max, test_connection.replies.stream_reply_count);
}

test "a release while the reply queue is full keeps its credit until the queue empties" {
    try fill_reply_queue();
    test_connection.release_stream(1, 2 * full_payload.len);
    try testing.expect(test_connection.window_update_due());
    const queued = write_queued();
    try testing.expectEqual(1, try updates_on(queued, 1));
    try testing.expectEqual(constants.limits.stream_replies_max, try updates_on(queued, 3));
    try testing.expect(!test_connection.window_update_due());
    try testing.expect(!test_connection.has_pending());
}

test "§6.9.1: a held stream that is open both ways gets its credit back at a release" {
    try open_held_stream_ending(false);
    try testing.expectEqual(.open, test_connection.streams.lookup(1).live.state);
    try fill_stream_window();
    _ = write_queued();
    test_connection.release_stream(1, constants.protocol.initial_window_size_initial);
    try testing.expectEqual(1, try updates_on(write_queued(), 1));
}

/// The data and the padding of the padded DATA frame the peer sends. Test-only.
const padded_data_len: usize = 100;
const padding_len: u8 = 50;

test "§6.1: a held stream gets a DATA frame's padding back at once, and holds its data" {
    try open_held_stream();
    // RFC 9113 §6.1: the Pad Length byte, the data, then the padding.
    var payload: [1 + padded_data_len + padding_len]u8 = @splat(0);
    payload[0] = padding_len;
    const bytes = try support.frame_bytes(&support.test_input, constants.protocol.frame_type_data, constants.protocol.flag_padded, 1, &payload);
    const data = (try support.feed(bytes)).?.data;
    try testing.expectEqual(padded_data_len, data.payload.len);
    const record = test_connection.streams.lookup(1).live;
    try testing.expectEqual(padded_data_len, record.receive.unreleased);
    test_connection.release_stream(1, padded_data_len);
    try testing.expectEqual(0, record.receive.unreleased);
}

test "§6.8: a connection that failed queues none of the credit a full queue kept back" {
    try fill_reply_queue();
    test_connection.release_stream(1, 2 * full_payload.len);
    try testing.expectEqual(error.ConnectionFailed, test_connection.fail(constants.protocol.error_internal_error));
    try testing.expectEqual(0, try updates_on(write_queued(), 1));
    try testing.expect(!test_connection.window_update_due());
}

test "§6.9: credit a full queue kept back is still due once a reset empties the queue" {
    try fill_reply_queue();
    // The connection has no credit of its own to send: its window opened at the preface
    // (decision 179 as amended). The queue stays full of stream 3's.
    try testing.expectEqual(0, test_connection.replies.connection_increment);
    test_connection.release_stream(1, 2 * full_payload.len);
    // RFC 9113 §5.1: the caller's reset closes stream 3, and its WINDOW_UPDATE frames go.
    try test_connection.reset_stream(3, constants.protocol.error_cancel);
    try testing.expectEqual(0, test_connection.replies.stream_reply_count);
    try testing.expect(test_connection.window_update_due());
    try testing.expectEqual(1, try updates_on(write_queued(), 1));
    try testing.expect(!test_connection.window_update_due());
}
