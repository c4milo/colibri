//! The tests of the websocket upgrade on an h11 connection, in each role (decision 191,
//! `connection_server.zig`, `connection_client.zig`). h11 judges which request a 101 answers and
//! what the 101 names. The handshake's other fields are the caller's (RFC 6455 §4).
const std = @import("std");
const http = @import("http");
const connection = @import("connection.zig");

const testing = std.testing;
const Connection = connection.Connection;
const Field = http.Field;

/// The connection and buffer the tests use, placed outside any stack frame.
var test_connection: Connection align(@alignOf(Connection)) = undefined;
var test_output: [test_output_len]u8 = undefined;
const test_output_len = 512;

const host: Field = .{ .name = "Host", .value = "h" };
const websocket: Field = .{ .name = "Upgrade", .value = "websocket" };
const option: Field = .{ .name = "Connection", .value = "Upgrade" };
const handshake: []const Field = &.{ host, websocket, option };

/// RFC 6455 §4.1's request, with the key of its example in §1.3.
const request = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
/// The field lines of RFC 6455 §4.2.2's 101 to it.
const accept = [_]Field{ websocket, option, .{ .name = "Sec-WebSocket-Accept", .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" } };
const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

/// A masked text frame of no bytes and an unmasked one (RFC 6455 §5.2): bytes of a tunnel.
const frame_masked = "\x81\x80\x00\x00\x00\x00";
const frame = "\x81\x00";

fn server() *Connection {
    test_connection.init(.{ .cpu_features = .none(), .role = .server });
    return &test_connection;
}

fn client() *Connection {
    test_connection.init(.{ .cpu_features = .none(), .role = .client });
    return &test_connection;
}

/// Reads one request head, and returns whether it asks the websocket upgrade.
fn asks(target: *Connection, input: []const u8) !bool {
    const received = try target.receive(input, &.{});
    try testing.expectEqual(input.len, received.consumed);
    return received.event.?.request.websocket;
}

test "decision 191: a 101 that names websocket answers the request that asked it, and opens the tunnel" {
    const target = server();
    try testing.expect(try asks(target, request));
    // The handshake's other fields are the caller's to read.
    try testing.expectEqualStrings("13", target.section.find("sec-websocket-version").?.value);
    // An interim response comes before the 101, as before any final response.
    _ = try target.write_response(&test_output, 100, "Continue", &.{});
    const written = try target.write_response(&test_output, 101, "Switching Protocols", &accept);
    try testing.expectEqualStrings(switching, test_output[0..written]);
    try testing.expectEqual(connection.Phase.tunnel, target.phase);
    try testing.expect(!target.should_close());
    // RFC 9110 §15.2.2: the bytes after the 101 are the new protocol's, in each direction.
    try testing.expectEqualStrings(frame_masked, (try target.receive(frame_masked, &.{})).event.?.tunnel);
    try testing.expectEqual(frame.len, try target.write_body(&test_output, frame));
    try testing.expectEqualStrings(frame, test_output[0..frame.len]);
    // A request head after the 101 is the tunnel's bytes, and one response answered the request.
    try testing.expectEqualStrings(request, (try target.receive(request, &.{})).event.?.tunnel);
    try testing.expectError(error.NoRequest, target.write_response(&test_output, 200, "", &.{}));
    try testing.expectError(error.NoRequest, target.write_response(&test_output, 101, "", &accept));
}

test "RFC 9110 §7.8: a 101 is refused when the request asked no upgrade, or the 101 does not name websocket" {
    var target = server();
    try testing.expect(try asks(target, request));
    const refused = [_][]const Field{
        &.{},
        &.{websocket},
        &.{option},
        &.{ .{ .name = "Upgrade", .value = "h2c" }, option },
        &.{ .{ .name = "Upgrade", .value = "websocket, h2c" }, option },
        &.{ websocket, .{ .name = "Connection", .value = "close" } },
    };
    for (refused) |fields| {
        try testing.expectError(error.UpgradeUnsupported, target.write_response(&test_output, 101, "", fields));
    }
    // RFC 9110 §8.6 and RFC 9112 §6.1: no Content-Length or Transfer-Encoding in a 1xx.
    try testing.expectError(error.FramingInvalid, target.write_response(&test_output, 101, "", &.{ websocket, option, .{ .name = "Content-Length", .value = "0" } }));
    try testing.expectError(error.OutputTooSmall, target.write_response(test_output[0..8], 101, "", &accept));
    // A refusal changes nothing: the request waits for its answer, and the 101 still answers it.
    try testing.expectEqual(connection.Phase.waiting, target.phase);
    try testing.expect(!target.answered and !target.writer.open());
    _ = try target.write_response(&test_output, 101, "", &accept);
    try testing.expectEqual(connection.Phase.tunnel, target.phase);
    const unasked = [_][]const u8{
        "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n\r\n",
        "HEAD / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        // RFC 9110 §7.8: a server MUST ignore an Upgrade received in an HTTP/1.0 request.
        "GET / HTTP/1.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        // RFC 9110 §7.8: with Expect, a 100 (Continue) comes before a 101, so h11 ignores the Upgrade.
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nExpect: 100-continue\r\n\r\n",
    };
    for (unasked) |input| {
        target = server();
        try testing.expect(!try asks(target, input));
        try testing.expectError(error.UpgradeUnsupported, target.write_response(&test_output, 101, "", &accept));
        _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "0" }});
    }
}

test "RFC 9931 §7.1: a request with content asks no upgrade, and its body is read as a body" {
    const target = server();
    const input = "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 2\r\n\r\nab";
    const head = try target.receive(input, &.{});
    try testing.expect(!head.event.?.request.websocket);
    try testing.expectError(error.UpgradeUnsupported, target.write_response(&test_output, 101, "", &accept));
    try testing.expectEqualStrings("ab", (try target.receive(input[head.consumed..], &.{})).event.?.data);
}

test "RFC 9931 §5: another answer to the upgrade keeps HTTP/1.1, and a frame sent early is a 400" {
    const target = server();
    const input = request ++ "GET /next HTTP/1.1\r\nHost: h\r\n\r\n";
    const first = try target.receive(input, &.{});
    try testing.expect(first.event.?.request.websocket);
    const written = try target.write_response(&test_output, 426, "Upgrade Required", &.{ .{ .name = "Sec-WebSocket-Version", .value = "13" }, .{ .name = "Content-Length", .value = "0" } });
    try testing.expectEqualStrings("HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n", test_output[0..written]);
    // The connection reads the next request, which asks no upgrade.
    try testing.expect(!target.should_close());
    const second = try target.receive(input[first.consumed..], &.{});
    try testing.expectEqualStrings("/next", second.event.?.request.line.target);
    try testing.expect(!second.event.?.request.websocket);
    _ = try target.write_response(&test_output, 204, "", &.{});
    // RFC 6455 §4.1 has a client wait for the answer. No method holds a frame's first byte.
    try testing.expectError(error.ConnectionFailed, target.receive(frame_masked, &.{}));
    try testing.expectEqual(error.MethodInvalid, target.failure.?);
    try testing.expectEqual(400, target.reply_status.?);
}

test "decision 191: a client's GET asks the websocket upgrade, and a 101 that names it opens the tunnel" {
    const target = client();
    const written = try target.write_request(&test_output, "GET", "/chat", handshake);
    try testing.expectEqualStrings("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", test_output[0..written]);
    // RFC 6455 §4.1: the client sends nothing more until the answer.
    try testing.expectError(error.NoBody, target.write_body(&test_output, frame_masked));
    try testing.expectError(error.PipelineBlocked, target.write_request(&test_output, "GET", "/", &.{host}));
    const input = switching ++ frame;
    const received = try target.receive(input, &.{});
    try testing.expectEqual(switching.len, received.consumed);
    const response = received.event.?.response;
    try testing.expectEqual(101, @intFromEnum(response.line.status));
    try testing.expect(response.body.length == .tunnel);
    // The handshake's other fields are the caller's to read.
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", target.section.find("sec-websocket-accept").?.value);
    try testing.expectEqual(connection.Phase.tunnel, target.phase);
    try testing.expectEqual(0, target.outstanding_len);
    try testing.expectEqualStrings(frame, (try target.receive(input[received.consumed..], &.{})).event.?.tunnel);
    try testing.expectEqual(frame_masked.len, try target.write_body(&test_output, frame_masked));
    try testing.expectError(error.BodyInProgress, target.write_request(&test_output, "GET", "/", &.{host}));
}

test "RFC 6455 §4.1: a 101 that does not name websocket, or that answers another request, fails the client" {
    const refused = [_][]const u8{
        "HTTP/1.1 101 Switching Protocols\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket, h2c\r\nConnection: Upgrade\r\n\r\n",
    };
    for (refused) |input| {
        const target = client();
        _ = try target.write_request(&test_output, "GET", "/", handshake);
        try testing.expectError(error.ConnectionFailed, target.receive(input, &.{}));
        try testing.expectEqual(error.UpgradeUnsupported, target.failure.?);
    }
    // RFC 9110 §7.8: a server MUST NOT switch to a protocol that the client did not indicate.
    const target = client();
    _ = try target.write_request(&test_output, "GET", "/", &.{host});
    try testing.expectError(error.ConnectionFailed, target.receive(switching, &.{}));
    try testing.expectEqual(error.UpgradeUnsupported, target.failure.?);
}

test "RFC 9931 §5: an answer other than 101 to a client's upgrade is a response to a GET" {
    const target = client();
    _ = try target.write_request(&test_output, "GET", "/", handshake);
    // An interim response does not answer the upgrade, so nothing is pipelined yet.
    const interim = try target.receive("HTTP/1.1 100 Continue\r\n\r\n", &.{});
    try testing.expectEqual(100, @intFromEnum(interim.event.?.interim.status));
    try testing.expectError(error.PipelineBlocked, target.write_request(&test_output, "GET", "/", &.{host}));
    const input = "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 2\r\n\r\nno";
    const head = try target.receive(input, &.{});
    try testing.expectEqual(426, @intFromEnum(head.event.?.response.line.status));
    try testing.expectEqualStrings("no", (try target.receive(input[head.consumed..], &.{})).event.?.data);
    try testing.expectEqual(Connection.Event.end, (try target.receive("", &.{})).event.?);
    try testing.expectEqual(connection.Phase.head, target.phase);
    _ = try target.write_request(&test_output, "GET", "/", &.{host});
}

test "decision 191: a request that names another protocol, method or content with Upgrade is not written" {
    const target = client();
    const refused = [_][]const Field{
        &.{ host, .{ .name = "Upgrade", .value = "h2c" }, option },
        &.{ host, .{ .name = "Upgrade", .value = "websocket, h2c" }, option },
        &.{ host, .{ .name = "Upgrade", .value = "" }, option },
        // RFC 9110 §7.8: a sender of Upgrade MUST also send the upgrade option.
        &.{ host, websocket },
        &.{ host, websocket, .{ .name = "Connection", .value = "close" } },
        // RFC 9931 §7.1: a GET with no content.
        &.{ host, websocket, option, .{ .name = "Content-Length", .value = "1" } },
        &.{ host, websocket, option, .{ .name = "Transfer-Encoding", .value = "chunked" } },
    };
    for (refused) |fields| {
        try testing.expectError(error.UpgradeUnsupported, target.write_request(&test_output, "GET", "/", fields));
    }
    // RFC 6455 §4.1: the method of the request MUST be GET.
    try testing.expectError(error.UpgradeUnsupported, target.write_request(&test_output, "POST", "/", handshake));
    try testing.expectEqual(0, target.outstanding_len);
    // `Content-Length: 0` declares no content.
    _ = try target.write_request(&test_output, "GET", "/", &.{ host, websocket, option, .{ .name = "Content-Length", .value = "0" } });
    try testing.expectEqual(1, target.outstanding_len);
}
