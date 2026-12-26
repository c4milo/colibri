//! The tests of a send that took every record in flight over TLS (decision 176 as amended,
//! design §8 step 80). The records lie at the front of the connection's output, where the
//! protocol wrote their plaintext (decision 182). A send that took them all is out, as a copy's
//! bytes were, so the engine asks for no poll after it. Split off `engine_tcp_output_test.zig`
//! for length. Its last test cuts a record at an h11 connection that reads no more.
const std = @import("std");
const http = @import("http");
const tls_provider = @import("tls_provider");
const event = @import("../event.zig");
const support = @import("engine_tcp_test_support.zig");
const tcp_support = @import("../connection/connection_test_support.zig");

const testing = std.testing;
const engine = &support.engine;

const ok: http.Status = .ok;
/// A request h11 keeps the connection open after.
const get_kept = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
/// A request h11 closes the connection after.
const get_closing = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
/// The calls of `receive` that one part of a record takes, at most: an event comes first.
const receives_max: usize = 8;
/// h11 content longer than a connection's output, by one byte.
const long_content: [@import("../constants.zig").limits.output_len + 1]u8 = @splat('c');

/// An h11 connection over TLS whose handshake completed and whose request is open, with every
/// record it had to send before the request already sent.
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
    try testing.expectEqual(0, engine.tcp[handle.slot].output_len);
    try testing.expectEqual(0, engine.output_stream(handle, support.now_ns).len);
    try testing.expect(std.mem.startsWith(u8, try support.open_sent(handle.slot), "HTTP/1.1 200"));
}

test "decision 182: over TLS a send that took every record in flight frees their space, and its poll reports nothing new" {
    const handle = try start_tls();
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false });
    _ = try engine.write_body(id, .{ .bytes = "body", .end = true });
    const to_send = engine.output_stream(handle, support.now_ns);
    // The poll that `output_stream` asked for reads the connection, whose response is done.
    support.collect();
    try testing.expect(support.nth(.done, 0) != null);
    const reported = support.seen_len;
    const space = engine.state.space[handle.slot];
    send_whole(handle, to_send);
    // The records lay in the output, so the send freed their space, as a cleartext send does. A TLS
    // connection reads again with no bytes, so the engine polls it, and the poll finds nothing.
    try testing.expectEqual(space +% 1, engine.state.space[handle.slot]);
    support.collect();
    try testing.expectEqual(reported, support.seen_len);
    // INV-31: the send emptied the output, and the engine's deadline follows.
    support.check_deadline();
}

test "decision 182: over TLS output_stream seals a full output whole, where its plaintext lay" {
    const handle = try start_tls();
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false });
    const taken = try engine.write_body(id, .{ .bytes = &long_content, .end = true });
    try testing.expect(taken < long_content.len);
    const connection = &engine.tcp[handle.slot];
    const to_send = engine.output_stream(handle, support.now_ns);
    // The output's space held only the plaintext whose records fit, so they all went out sealed,
    // at the front of the output.
    try testing.expectEqual(@intFromPtr(&connection.output), @intFromPtr(to_send.ptr));
    try testing.expectEqual(connection.output_len, to_send.len);
    try testing.expectEqual(connection.records_len, to_send.len);
    send_whole(handle, to_send);
    const opened = try support.open_sent(handle.slot);
    try testing.expect(std.mem.startsWith(u8, opened, "HTTP/1.1 200"));
    try testing.expect(opened.len > taken);
    try testing.expectEqual(0, engine.output_stream(handle, support.now_ns).len);
}

/// The sends a test's response takes at most.
const sends_max = 8;

test "decision 101: over TLS a coded response past the output leaves in sends, each one reported first" {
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
        send_whole(handle, to_send);
        // The send freed the output, so the ring's next bytes bring their `send`.
        support.collect();
        const has_sent = sends() > sends_before;
        // A program begins a send again only for a `send` that it read. So the engine told it
        // of every byte that the next `output_stream` returns.
        sends_before = sends();
        to_send = engine.output_stream(handle, support.now_ns);
        try testing.expectEqual(has_sent, to_send.len > 0);
    }
    try testing.expect(begun > 1 and to_send.len == 0);
    support.collect();
    try testing.expect(support.nth(.done, 0) != null);
}

/// Passes `bytes` to the connection `handle` names until the engine consumes them, and returns
/// how many it consumed. The events it reports before are not answered.
fn give_part(handle: event.ConnectionHandle, bytes: []u8) usize {
    for (0..receives_max) |_| {
        var received: event.ReceiveResult = undefined;
        engine.receive(.{ .stream = .{ .connection = handle, .bytes = bytes } }, support.now_ns, &received);
        if (received.consumed > 0) return received.consumed;
    }
    return 0;
}

test "RFC 9112 §9.6: a record cut at an h11 connection that closed is dropped, and the response leaves whole" {
    try support.start(support.identity(), .{ .h2 = false });
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(handle));
    support.flushing = false;
    _ = try support.give_sealed(handle, get_closing);
    const request = support.nth(.request, 0).?;
    try engine.respond(support.id_of(handle, request.number), .{ .status = ok, .end = true });
    // The client cannot know that the connection reads no more. It writes one more record,
    // which two reads of the socket carry.
    var record: [tcp_support.input_len]u8 = undefined;
    const header_len = tls_provider.constants.protocol.record_header_len;
    @memcpy(record[header_len..][0..get_closing.len], get_closing);
    const record_len = try tcp_support.client.provider().encrypt_record(&record, get_closing.len);
    const first_len = record_len / 2;
    try testing.expectEqual(first_len, give_part(handle, record[0..first_len]));
    try testing.expectEqual(record_len - first_len, give_part(handle, record[first_len..record_len]));
    support.flush(handle);
    support.flushing = true;
    support.collect();
    // RFC 9846 §6: the record layer did not fail, so the response and the close_notify leave.
    try testing.expect(!support.nth(.ended, 0).?.failed);
    try testing.expect(std.mem.startsWith(u8, try support.open_sent(handle.slot), "HTTP/1.1 200"));
}
