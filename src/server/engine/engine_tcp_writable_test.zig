//! The tests of `writable` over h11 and h2 (`engine_state_tcp.zig`, decision 119): content a
//! response's connection had no space for is writable once a `send_stream` empties its output, or
//! once the peer's WINDOW_UPDATE opens its stream's window.
const std = @import("std");
const h2 = @import("h2");
const http = @import("http");
const support = @import("engine_tcp_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");
const server_constants = @import("../constants.zig");

const event = @import("../event.zig");

const testing = std.testing;
const engine = &support.engine;

const ok: http.Status = .ok;
const word: usize = 0x3a7e;
/// More content than a connection's output holds.
const long_content: [server_constants.limits.output_len + 1]u8 = @splat('c');

test "decision 119: h11 content past the output is writable once send_stream empties it" {
    try support.start(null, .{});
    support.flushing = false;
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.set_user_data(id, word);
    try engine.respond(id, .{ .status = ok, .end = false });
    const taken = try engine.write_body(id, .{ .bytes = &long_content, .end = true });
    try testing.expect(taken < long_content.len);
    support.collect();
    try testing.expectEqual(null, support.nth(.writable, 0));
    support.flush(handle);
    support.collect();
    const writable = support.nth(.writable, 0).?;
    try testing.expectEqual(word, writable.user_data);
    try testing.expect(try engine.write_body(id, .{ .bytes = long_content[taken..], .end = true }) > 0);
}

/// The client preface with a SETTINGS frame whose SETTINGS_INITIAL_WINDOW_SIZE (0x4) is
/// `small_window` (RFC 9113 §6.5.2), then the acknowledgment of the server's SETTINGS.
const small_window: u32 = 100;
const preface_small_window = h2.constants.protocol.client_preface ++ "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++
    "\x00\x04\x00\x00\x00\x64" ++ h2_support.settings_ack;

test "RFC 9113 §6.9.1: h2 content a stream's window holds is writable once a WINDOW_UPDATE opens it" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, preface_small_window);
    _ = support.give(handle, try h2_support.request_frame(1, "/", true));
    const id = support.id_of(handle, 1);
    try engine.set_user_data(id, word);
    try engine.respond(id, .{ .status = ok, .end = false });
    const content = long_content[0 .. small_window * 4];
    const taken = try engine.write_body(id, .{ .bytes = content, .end = true });
    try testing.expectEqual(small_window, taken);
    support.collect();
    try testing.expectEqual(null, support.nth(.writable, 0));
    // A PING is a read that opens no window: the stream still takes nothing (RFC 9113 §6.7).
    _ = support.give(handle, "\x00\x00\x08\x06\x00\x00\x00\x00\x00" ++ "\x00" ** h2.constants.protocol.ping_len);
    try testing.expectEqual(null, support.nth(.writable, 0));
    var update: [h2.constants.protocol.frame_header_len + h2.constants.protocol.window_update_len]u8 = undefined;
    var writer = h2.core.Writer.init(&update);
    try h2.frame.write_window_update(&writer, 1, small_window * 4);
    _ = support.give(handle, &update);
    support.collect();
    try testing.expectEqual(word, support.nth(.writable, 0).?.user_data);
    try testing.expectEqual(content.len - taken, try engine.write_body(id, .{ .bytes = content[taken..], .end = true }));
}

/// The client preface with a SETTINGS_INITIAL_WINDOW_SIZE of 0, so a stream's window opens only by
/// WINDOW_UPDATE (RFC 9113 §6.9.2), then the acknowledgment of the server's SETTINGS.
const preface_no_window = h2.constants.protocol.client_preface ++ "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++
    "\x00\x04\x00\x00\x00\x00" ++ h2_support.settings_ack;

/// The seconds the peer below opens its window for at most: past decision 110's default grace
/// period and window, 10 s each.
const seconds_max: u64 = 40;

/// A program writes each byte a peer's window opens, a byte a second, and the stream is cut at
/// the send rate (decision 110 as amended). The engine asks for each byte's `send` before it
/// reads the connection again, so the stream's send meter never waits on the output: whether the
/// program writes before it passes the peer's WINDOW_UPDATE, or after. `sending` says how the
/// program takes the bytes (`support.Sending`): a send from the output in place completes after
/// the engine's later calls of that instant, as a socket's completion comes in the next turn
/// (decision 176).
fn expect_cut_at_send_rate(writes_first: bool, sending: support.Sending) !void {
    try support.start(null, .{});
    support.sending = sending;
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, preface_no_window);
    _ = support.give(handle, try h2_support.request_frame(1, "/", true));
    const id = support.id_of(handle, 1);
    try engine.respond(id, .{ .status = ok, .end = false });
    var update: [h2.constants.protocol.frame_header_len + h2.constants.protocol.window_update_len]u8 = undefined;
    var writer = h2.core.Writer.init(&update);
    try h2.frame.write_window_update(&writer, 1, 1);
    var taken: usize = 0;
    for (1..seconds_max) |second| {
        support.instant_ns = support.now_ns + second * server_constants.nanoseconds_per_second;
        engine.on_instant(support.instant_ns);
        support.collect();
        if (support.nth(.cancelled, 0) != null) break;
        if (writes_first) taken += engine.write_body(id, .{ .bytes = long_content[taken..], .end = true }) catch 0;
        _ = support.give(handle, &update);
        if (!writes_first) taken += engine.write_body(id, .{ .bytes = long_content[taken..], .end = true }) catch 0;
        support.collect();
        support.complete_all(handle);
    }
    // The stream must have been cut within `seconds_max`.
    const cancelled = support.nth(.cancelled, 0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(event.CancelReason{ .timeout = .send_rate }, cancelled.reason.?);
    try testing.expect(taken > 0);
}

test "decision 110 as amended: a stream whose window opens an octet a second is cut at the send rate" {
    // Decision 176: the same holds for a program whose socket sends from the output in place,
    // and whose send is in flight across the engine's next calls. It begins a send at each
    // `send`, or once at the end of its calls of an instant. The late begin follows reads that
    // paused the meter, and its instant takes the window back (decision 110 as amended on
    // 2026-11-27).
    for ([_]support.Sending{ .copy, .at_send, .late }) |sending| {
        try expect_cut_at_send_rate(false, sending);
        try expect_cut_at_send_rate(true, sending);
    }
}
