//! The tests of the WebSocket upgrade on a server's h11 connection (decision 191): a 101 opens a
//! tunnel, whose bytes arrive as body events and leave as the program wrote them, and the end of
//! the program's bytes closes the connection.
const std = @import("std");
const http = @import("http");
const support = @import("connection_test_support.zig");
const h2_support = @import("connection_h2_test_support.zig");

const testing = std.testing;
const connection = &support.connection;

const upgrade_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
const get_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\n\r\n";
const accept = [_]support.Field{.{ .name = "sec-websocket-accept", .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" }};
const switching: http.Status = .switching_protocols;
const ok: http.Status = .ok;
const not_found: http.Status = .not_found;
/// A day in nanoseconds: far past each deadline of decision 110.
const day_ns: u64 = seconds_per_day * support.server_constants.nanoseconds_per_second;
const seconds_per_day: u64 = 86_400;

/// The 101 that the server writes: the caller's line, then the two lines of the upgrade.
const switched = "HTTP/1.1 101 Switching Protocols\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
    "upgrade: websocket\r\nconnection: Upgrade\r\n\r\n";

/// A masked text frame that holds "Hello" (RFC 6455 §5.7).
const frame_hello = "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";
/// An unmasked text frame that holds "Hello" (RFC 6455 §5.7).
const frame_reply = "\x81\x05Hello";

/// Reads `request` whole and returns its head. Test-only.
fn read_head(request: []const u8) !support.Request {
    const received = try support.receive_copy(request);
    try testing.expectEqual(request.len, received.consumed);
    return received.event.?.request;
}

/// Expects `receive` to report nothing, with nothing to read. Test-only.
fn expect_nothing() !void {
    const received = try connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(0, received.consumed);
    try testing.expectEqual(null, received.event);
}

test "decision 191: a request's head says whether it asks the websocket upgrade" {
    try support.start_cleartext(.h11);
    const asked = try read_head(upgrade_request);
    try testing.expect(asked.websocket and asked.end);
    try connection.respond(1, .{ .status = ok, .end = true });
    try support.expect_done(1);
    // RFC 9110 §7.8: a server MAY ignore Upgrade, and the connection stays in HTTP/1.1.
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", support.drain());
    const plain = try read_head(get_request);
    try testing.expect(!plain.websocket);
    try testing.expectEqual(2, plain.id.number);
}

test "RFC 9110 §15.2.2: a 101 names the upgrade, and the bytes after it are the tunnel's" {
    try support.start_cleartext(.h11);
    _ = try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    try testing.expectEqualStrings(switched, support.drain());
    // The 101 ends no request: the tunnel is the request's content from here.
    try expect_nothing();
    // The peer's bytes arrive as they are, in the pieces that the transport read.
    const first = try support.receive_copy(frame_hello[0..3]);
    try testing.expectEqual(3, first.consumed);
    try testing.expectEqualSlices(u8, frame_hello[0..3], first.event.?.body.bytes);
    try testing.expect(!first.event.?.body.end);
    try testing.expectEqual(1, first.event.?.body.id.number);
    const rest = try support.receive_copy(frame_hello[3..]);
    try testing.expectEqualSlices(u8, frame_hello[3..], rest.event.?.body.bytes);
    // The program's bytes leave with no framing.
    try testing.expectEqual(frame_reply.len, try connection.write_body(1, .{ .bytes = frame_reply, .end = false }));
    try testing.expectEqualStrings(frame_reply, support.drain());
    try expect_nothing();
    try testing.expect(!connection.should_close());
}

test "RFC 9112 §9.6: the end of the program's bytes closes the tunnel's connection" {
    try support.start_cleartext(.h11);
    _ = try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    try testing.expectEqual(frame_reply.len, try connection.write_body(1, .{ .bytes = frame_reply, .end = true }));
    // The connection closes once its bytes are out, and not before.
    try testing.expect(!connection.should_close());
    try support.expect_done(1);
    try testing.expectEqualStrings(switched ++ frame_reply, support.drain());
    try testing.expect(connection.should_close());
    // It reads no byte of the peer after the end.
    const late = try support.receive_copy(frame_hello);
    try testing.expectEqual(null, late.event);
    try testing.expectError(error.ConnectionClosed, connection.write_body(1, .{ .bytes = frame_reply, .end = false }));
}

test "RFC 9112 §9.6: an empty trailer section ends the tunnel too, and a section with lines does not" {
    try support.start_cleartext(.h11);
    _ = try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    // RFC 9112 §7.1.2: only the chunked coding carries a trailer section.
    const lines = [_]support.Field{.{ .name = "checksum", .value = "1" }};
    try testing.expectError(error.TrailersRefused, connection.write_trailers(1, &lines));
    try testing.expect(!connection.should_close());
    try connection.write_trailers(1, &.{});
    try support.expect_done(1);
    try testing.expectEqualStrings(switched, support.drain());
    try testing.expect(connection.should_close());
}

test "RFC 9112 §9.6: a 101 that ends with its head opens the tunnel and closes it" {
    try support.start_cleartext(.h11);
    _ = try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = true });
    try support.expect_done(1);
    try testing.expectEqualStrings(switched, support.drain());
    try testing.expect(connection.should_close());
}

test "RFC 9110 §7.8: a 101 to a request that asked no upgrade is refused, and changes nothing" {
    try support.start_cleartext(.h11);
    _ = try read_head(get_request);
    try testing.expectError(error.StatusInvalid, connection.respond(1, .{ .status = switching, .headers = &accept, .end = false }));
    try testing.expectEqualStrings("", support.drain());
    try connection.respond(1, .{ .status = not_found, .end = true });
    try testing.expectEqualStrings("HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n", support.drain());
    // Decision 19: h2 carries no upgrade, so its request asks none and gets no 101.
    try h2_support.start();
    const head = try support.receive_copy(try h2_support.request_frame(1, "/chat", true));
    try testing.expect(!head.event.?.request.websocket);
    try testing.expectError(error.StatusInvalid, connection.respond(1, .{ .status = switching, .end = false }));
}

test "decision 110: no deadline runs on a tunnel that waits, and the send deadline holds its bytes" {
    try support.start_cleartext(.h11);
    _ = try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    _ = support.drain();
    try expect_nothing();
    // A WebSocket connection may wait for hours: neither the idle deadline nor a body deadline
    // runs on it. A program that wants one sends Pings on its own clock (RFC 6455 §5.5.2).
    try testing.expectEqual(null, connection.deadline_ns());
    connection.on_instant(support.now_ns + day_ns);
    try testing.expect(!connection.should_close());
    const late = try connection.receive(@constCast(frame_hello), support.now_ns + day_ns);
    try testing.expectEqualSlices(u8, frame_hello, late.event.?.body.bytes);
    // Bytes that the peer does not read are held to the send deadline, as a response's are.
    try testing.expectEqual(frame_reply.len, try connection.write_body(1, .{ .bytes = frame_reply, .end = false }));
    _ = try connection.receive(&.{}, support.now_ns + day_ns);
    try testing.expect(connection.deadline_ns() != null);
}

test "decision 110: the drain deadline of a shutdown cuts a tunnel that the program does not end" {
    try support.start_cleartext(.h11);
    _ = try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    _ = support.drain();
    connection.shutdown();
    _ = try connection.receive(&.{}, support.now_ns);
    // The tunnel stays open through the drain, so the program has that long to end it.
    try testing.expect(!connection.should_close());
    const drain_at_ns = connection.deadline_ns().?;
    connection.on_instant(drain_at_ns);
    try testing.expectEqual(.drain, connection.close_reason().?.timeout);
    try testing.expect(connection.should_close());
}
