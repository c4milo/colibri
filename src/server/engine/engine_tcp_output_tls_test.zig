//! The tests of a send that took every record in flight over TLS (decision 176 as amended,
//! design §8 step 80). The send takes records of the TLS session's buffer, and the connection's
//! output holds what it held. So the send frees no room, and the engine asks for no poll after
//! it. Split off `engine_tcp_output_test.zig` for length.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const support = @import("engine_tcp_test_support.zig");
const tcp_support = @import("../connection/connection_test_support.zig");

const testing = std.testing;
const engine = &support.engine;

const ok: http.Status = .ok;
/// A request h11 keeps the connection open after.
const get_kept = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
/// h11 content longer than a connection's output, by one byte.
const long_content: [@import("../constants.zig").limits.output_len + 1]u8 = @splat('c');

/// An h11 connection over TLS whose handshake completed and whose request is open, with every
/// record it owed before the request sent.
fn start_tls() !event.ConnectionHandle {
    try support.start(support.identity(), .{ .h2 = false });
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(handle));
    support.flushing = false;
    _ = try support.give_sealed(handle, get_kept);
    return handle;
}

/// Sends `taken`, every byte in flight, as a socket's send that ends now: the bytes join
/// what the transport carried, and `sent_stream` returns their count.
fn send_whole(handle: event.ConnectionHandle, taken: []const u8) void {
    const slot = handle.slot;
    @memcpy(support.sent[slot][support.sent_len[slot]..][0..taken.len], taken);
    support.sent_len[slot] += taken.len;
    engine.sent_stream(handle, taken.len, support.now_ns);
}

/// How many `send` events the engine reported.
fn sends() usize {
    var count: usize = 0;
    while (support.nth(.send, count) != null) count += 1;
    return count;
}

test "design §8 step 80: over TLS a send that took every byte in flight drops its records" {
    const handle = try start_tls();
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false });
    _ = try engine.write_body(id, .{ .bytes = "body", .end = true });
    support.check_deadline();
    const to_send = engine.output_stream(handle, support.now_ns);
    try testing.expect(to_send.len > 0);
    // INV-31: `output_stream` sealed the output, which moved the connection's deadline, and the
    // engine's deadline follows at once.
    support.check_deadline();
    send_whole(handle, to_send);
    try testing.expectEqual(0, engine.tcp[handle.slot].tls_session.?.sealed_len);
    try testing.expectEqual(0, engine.output_stream(handle, support.now_ns).len);
    try testing.expect(std.mem.startsWith(u8, try support.open_sent(handle.slot), "HTTP/1.1 200"));
}

test "design §8 step 80: over TLS a send that took every byte in flight frees no room, and asks for no poll" {
    const handle = try start_tls();
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false });
    _ = try engine.write_body(id, .{ .bytes = "body", .end = true });
    const to_send = engine.output_stream(handle, support.now_ns);
    // The poll that `output_stream` asked for reads the connection, whose response is done.
    support.collect();
    try testing.expect(support.nth(.done, 0) != null);
    const reported = support.seen_len;
    const room = engine.state.room[handle.slot];
    try testing.expectEqual(@as(?u64, support.instant_ns), engine.state.empty_read_ns[handle.slot]);
    send_whole(handle, to_send);
    // The send took records, and the output holds what it held. No response gets room from
    // it, and a `receive` with no bytes would read what the poll above read.
    try testing.expectEqual(0, engine.state.ready.len);
    try testing.expectEqual(room, engine.state.room[handle.slot]);
    try testing.expectEqual(@as(?u64, support.instant_ns), engine.state.empty_read_ns[handle.slot]);
    support.collect();
    try testing.expectEqual(reported, support.seen_len);
    // INV-31: the send emptied the session's buffer, and the engine's deadline follows.
    support.check_deadline();
}

test "design §8 step 80: over TLS the send of bytes past the session's buffer comes when a send begins" {
    const handle = try start_tls();
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false });
    const taken = try engine.write_body(id, .{ .bytes = &long_content, .end = true });
    try testing.expect(taken < long_content.len);
    support.collect();
    const before = sends();
    // The records of a full output are longer than the session's buffer, so `output_stream`
    // leaves bytes in the output. The engine reports their `send`, and the `writable` of the
    // room that the call freed, before the socket's send ends.
    const to_send = engine.output_stream(handle, support.now_ns);
    try testing.expect(engine.tcp[handle.slot].output_len > 0);
    support.collect();
    try testing.expectEqual(before + 1, sends());
    try testing.expect(support.nth(.writable, 0) != null);
    const reported = support.seen_len;
    // The send's end brings no event more, and the next `output_stream` seals the bytes left.
    send_whole(handle, to_send);
    try testing.expectEqual(0, engine.state.ready.len);
    support.collect();
    try testing.expectEqual(reported, support.seen_len);
    try testing.expect(engine.output_stream(handle, support.now_ns).len > 0);
    try testing.expectEqual(0, engine.tcp[handle.slot].output_len);
}

/// The sends a test's response takes at most.
const sends_max = 8;

test "decision 101: over TLS a coded response past the output leaves in sends that no send's end asks for" {
    try support.start(support.identity(), .{ .h2 = false });
    tcp_support.fill_incompressible();
    tcp_support.pool.init();
    support.config.codings = &tcp_support.codings;
    support.config.encoders = tcp_support.pool.encoders();
    try engine.init(&support.config, .{ .unix_seconds = tcp_support.now_seconds, .monotonic_ns = support.now_ns });
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(handle));
    support.flushing = false;
    _ = try support.give_sealed(handle, "GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\n\r\n");
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false, .codable = true });
    // The ring takes the whole content, which is more than the output holds.
    const content = tcp_support.incompressible[0..long_content.len];
    try testing.expectEqual(content.len, try engine.write_body(id, .{ .bytes = content, .end = true }));
    support.collect();
    var begun: usize = 0;
    var sends_before = sends();
    var to_send = engine.output_stream(handle, support.now_ns);
    // Bounded: each pass sends what one `output_stream` returned.
    for (0..sends_max) |_| {
        if (to_send.len == 0) break;
        begun += 1;
        // The engine reports the `send` of the queued bytes, before the send ends.
        support.collect();
        const told = sends() > sends_before;
        const reported = support.seen_len;
        send_whole(handle, to_send);
        try testing.expectEqual(0, engine.state.ready.len);
        support.collect();
        try testing.expectEqual(reported, support.seen_len);
        // A program begins a send again only for a `send` that it read. So the engine told it
        // of every byte that the next `output_stream` returns.
        sends_before = sends();
        to_send = engine.output_stream(handle, support.now_ns);
        try testing.expectEqual(told, to_send.len > 0);
    }
    try testing.expect(begun > 1 and to_send.len == 0);
    support.collect();
    try testing.expect(support.nth(.done, 0) != null);
}
