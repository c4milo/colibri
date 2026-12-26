//! The tests of content that the caller writes where a connection's next bytes go (decision 195,
//! design §8 step 135): `place_body` gives the space of the output, `placed_body` counts the bytes
//! written there, and a response whose content the connection frames or codes gets no space.
const std = @import("std");
const http = @import("http");
const support = @import("connection_test_support.zig");
const h2_support = @import("connection_h2_test_support.zig");

const testing = std.testing;
const connection = &support.connection;

const upgrade_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
const get_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\n\r\n";
const head_request = "HEAD /chat HTTP/1.1\r\nHost: example.test\r\n\r\n";
const gzip_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: gzip\r\n\r\n";
/// A request in HTTP/1.0, whose response takes no chunk: the close ends its content (RFC 9112
/// §6.3 rule 8).
const old_request = "GET /chat HTTP/1.0\r\n\r\n";
const accept = [_]support.Field{.{ .name = "sec-websocket-accept", .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" }};
const length = [_]support.Field{.{ .name = "content-length", .value = "5" }};
const switching: http.Status = .switching_protocols;
const ok: http.Status = .ok;

/// The 101 that the server writes: the caller's line, then the two lines of the upgrade.
const switched = "HTTP/1.1 101 Switching Protocols\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
    "upgrade: websocket\r\nconnection: Upgrade\r\n\r\n";
const answered = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n";
/// An unmasked text frame that holds "Hello" (RFC 6455 §5.7).
const frame_reply = "\x81\x05Hello";

/// Reads `request` whole, which is the head of request 1. Test-only.
fn read_head(request: []const u8) !void {
    const received = try support.receive_copy(request);
    try testing.expectEqual(request.len, received.consumed);
    try testing.expectEqual(1, received.event.?.request.id.number);
}

/// Writes `bytes` into the space that `place_body` gives request 1, and counts them. Test-only.
fn place(bytes: []const u8) !void {
    const space = connection.place_body(1, bytes.len) orelse return error.TestUnexpectedResult;
    @memcpy(space[0..bytes.len], bytes);
    try connection.placed_body(1, bytes.len);
}

test "decision 195: a tunnel's bytes that the caller places leave as written, in the order of the calls" {
    try support.start_cleartext(.h11);
    try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    // The space is the output's, after the 101's head, which waits there.
    const space = connection.place_body(1, frame_reply.len).?;
    try testing.expectEqual(connection.output.len - switched.len, space.len);
    try testing.expectEqual(connection.output[switched.len..].ptr, space.ptr);
    @memcpy(space[0..frame_reply.len], frame_reply);
    try connection.placed_body(1, frame_reply.len);
    try testing.expectEqualStrings(switched ++ frame_reply, support.drain());
    // Bytes placed follow the bytes of `write_body`, and the reverse.
    try testing.expectEqual(3, try connection.write_body(1, .{ .bytes = "one", .end = false }));
    try place("two");
    try testing.expectEqual(5, try connection.write_body(1, .{ .bytes = "three", .end = false }));
    try testing.expectEqualStrings("onetwothree", support.drain());
    // A count of no bytes writes none.
    try place("");
    try testing.expectEqualStrings("", support.drain());
}

test "decision 195: a space with fewer bytes than the caller asks is none" {
    try support.start_cleartext(.h11);
    try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    const free = connection.output.len - switched.len;
    try testing.expectEqual(null, connection.place_body(1, free + 1));
    try testing.expectEqual(free, connection.place_body(1, free).?.len);
    // A full output has none, until a send takes its bytes.
    const space = connection.place_body(1, 1).?;
    @memset(space, 'x');
    try connection.placed_body(1, space.len);
    try testing.expectEqual(null, connection.place_body(1, 1));
    try testing.expectEqual(connection.output.len, support.drain().len);
    try testing.expectEqual(connection.output.len, connection.place_body(1, 1).?.len);
}

test "RFC 9112 §6.2: bytes placed count against the Content-Length that the head declared" {
    try support.start_cleartext(.h11);
    try read_head(get_request);
    try connection.respond(1, .{ .status = ok, .headers = &length, .end = false });
    const space = connection.place_body(1, 1).?;
    @memcpy(space[0..6], "hello!");
    try testing.expectError(error.ContentLengthMismatch, connection.placed_body(1, 6));
    // The refused count added no byte to the output.
    try testing.expectEqual(answered.len, connection.output_len);
    try place("hel");
    try place("lo");
    try testing.expectError(error.ContentLengthMismatch, place("!"));
    try testing.expectEqual(0, try connection.write_body(1, .{ .bytes = "", .end = true }));
    try testing.expectEqualStrings(answered ++ "hello", support.drain());
    try support.expect_done(1);
    // RFC 9112 §6: the content ended, so no space follows it.
    try testing.expectEqual(null, connection.place_body(1, 1));
}

test "RFC 9112 §6: a response has no space before its head, and none for another request" {
    try support.start_cleartext(.h11);
    try testing.expectEqual(null, connection.place_body(1, 1));
    try read_head(get_request);
    try testing.expectEqual(null, connection.place_body(1, 1));
    try connection.respond(1, .{ .status = ok, .headers = &length, .end = false });
    // RFC 9112 §9.3.2: h11 answers the request it read last, and no other.
    const other = 2;
    try testing.expectEqual(null, connection.place_body(other, 1));
    try testing.expectEqual(null, connection.place_body(0, 1));
    try testing.expectError(error.RequestUnknown, connection.placed_body(other, 1));
    try testing.expect(connection.place_body(1, 1) != null);
}

test "RFC 9112 §7.1: chunked content gets no space, since a size line goes before each chunk" {
    try support.start_cleartext(.h11);
    try read_head(get_request);
    try connection.respond(1, .{ .status = ok, .end = false });
    try testing.expectEqual(null, connection.place_body(1, 1));
    try testing.expectEqual(5, try connection.write_body(1, .{ .bytes = "hello", .end = true }));
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", support.drain());
}

test "RFC 9110 §9.3.2: a response to HEAD gets no space, since it has no content" {
    try support.start_cleartext(.h11);
    try read_head(head_request);
    try connection.respond(1, .{ .status = ok, .headers = &length, .end = false });
    try testing.expectEqual(null, connection.place_body(1, 1));
    try testing.expectEqualStrings(answered, support.drain());
}

test "decision 101: a coded response gets no space, since an encoder reads its content" {
    try support.start_coding(.h11);
    try read_head(gzip_request);
    try connection.respond(1, .{ .status = ok, .headers = &length, .end = false, .codable = true });
    try testing.expect(connection.coding.used > 0);
    try testing.expectEqual(null, connection.place_body(1, 1));
}

test "RFC 9112 §6.3 rule 8: content that the close ends gets space, and leaves after its head" {
    try support.start_cleartext(.h11);
    try read_head(old_request);
    try connection.respond(1, .{ .status = ok, .end = false });
    try place("hello");
    const sent = support.drain();
    try testing.expect(std.mem.startsWith(u8, sent, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, sent, "\r\n\r\nhello"));
}

test "RFC 9113 §6.1: a response over h2 gets no space, since a DATA frame carries its content" {
    try h2_support.start();
    const head = try support.receive_copy(try h2_support.request_frame(1, "/chat", true));
    try testing.expectEqual(1, head.event.?.request.id.number);
    try connection.respond(1, .{ .status = ok, .end = false });
    try testing.expectEqual(null, connection.place_body(1, 1));
    try testing.expectError(error.RequestUnknown, connection.placed_body(1, 1));
}

test "RFC 9112 §9.6: a tunnel that ended has no space, and counts no byte" {
    try support.start_cleartext(.h11);
    try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    try testing.expectEqual(0, try connection.write_body(1, .{ .bytes = "", .end = true }));
    try testing.expectEqual(null, connection.place_body(1, 1));
    try support.expect_done(1);
    try testing.expectEqualStrings(switched, support.drain());
    try testing.expect(connection.should_close());
    try testing.expectEqual(null, connection.place_body(1, 1));
    try testing.expectError(error.ConnectionClosed, connection.placed_body(1, 1));
}

test "decision 110: a tunnel that a deadline cut has no space, and counts no byte" {
    try support.start_cleartext(.h11);
    try read_head(upgrade_request);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    _ = support.drain();
    connection.shutdown();
    _ = try connection.receive(&.{}, support.now_ns);
    // The tunnel stays open through the drain.
    try testing.expect(connection.place_body(1, 1) != null);
    connection.on_instant(connection.deadline_ns().?);
    try testing.expect(connection.should_close());
    try testing.expectEqual(null, connection.place_body(1, 1));
    try testing.expectError(error.ConnectionClosed, connection.placed_body(1, 1));
}

test "decision 182: bytes placed over TLS leave in the records of a send" {
    try support.start_tls(&.{"http/1.1"}, &.{"http/1.1"});
    const received = try support.receive_sealed(upgrade_request);
    try testing.expectEqual(1, received.event.?.request.id.number);
    try connection.respond(1, .{ .status = switching, .headers = &accept, .end = false });
    try place(frame_reply);
    try testing.expectEqualStrings(switched ++ frame_reply, try support.open_sent());
    // The first bytes of a run follow the place of a record's header.
    try place(frame_reply);
    try place(frame_reply);
    try testing.expectEqualStrings(frame_reply ++ frame_reply, try support.open_sent());
}
