//! The tests of the limit on a silent server (decision 206, design §8 step 153): when its time
//! starts, which bytes start it again, and how the connection ends.
const std = @import("std");
const support = @import("connection_test_support.zig");

const testing = std.testing;
const connection = &support.connection;
const Exchange = support.Exchange;
const Protocol = @import("connection.zig").Protocol;

const limit_ns: u64 = 1_000_000_000;
/// An instant inside the limit of the calls at `support.now_ns`.
const later_ns = support.now_ns + limit_ns - 1;
const ok: u16 = 200;
const empty_length: []const support.Header = &.{.{ .name = "Content-Length", .value = "0" }};
const body_len: usize = 64;
var body: [body_len]u8 = undefined;

fn start(protocol: Protocol, silence_ns: ?u64) !void {
    try support.start_configured(.{
        .cpu_features = .none(),
        .authority = support.authority,
        .protocols = support.only(protocol),
        .silence_ns = silence_ns,
    });
}

fn get() Exchange {
    return .{ .request = .{ .method = "GET", .path = "/" } };
}

/// A GET whose response comes into `body` in pieces.
fn get_streamed() Exchange {
    return .{ .request = .{ .method = "GET", .path = "/", .streamed = .{ .response = true } }, .response = .{ .body = &body } };
}

fn post_streamed() Exchange {
    return .{ .request = .{ .method = "POST", .path = "/", .streamed = .{ .request = true } }, .response = .{ .body = &body } };
}

fn upgrade() Exchange {
    return .{ .request = .{ .method = "GET", .path = "/", .websocket = true, .streamed = .{ .request = true, .response = true } }, .response = .{ .body = &body } };
}

/// Starts h11 with the limit and writes the request of `exchange`.
fn start_h11(exchange: *Exchange) !@import("../event.zig").RequestId {
    try start(.h11, limit_ns);
    const id = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    return id;
}

/// Gives the connection `bytes` at `now_ns`, and returns once it took them.
fn read_at(bytes: []const u8, now_ns: u64) !void {
    @memcpy(support.to_client[0..bytes.len], bytes);
    var consumed: usize = 0;
    // Bounded: a call takes bytes, or reports one of the connection's few unreported events.
    for (0..support.events_max) |_| {
        if (consumed == bytes.len) return;
        consumed += connection.receive(support.to_client[consumed..bytes.len], now_ns).consumed;
    }
    return error.TestUnexpectedResult;
}

test "decision 206: a server that sends nothing loses the connection at the limit" {
    for ([_]Protocol{ .h11, .h2 }) |protocol| {
        try start(protocol, limit_ns);
        try testing.expectEqual(null, connection.deadline_ns());
        var exchange = get();
        _ = try connection.request(&exchange.request, &exchange.response);
        support.client_send();
        try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
        connection.on_instant(later_ns);
        try testing.expect(!connection.failed);
        connection.on_instant(support.now_ns + limit_ns);
        try testing.expect(connection.failed);
        try testing.expectEqual(null, connection.deadline_ns());
        support.to_client_len = 0;
        try support.client_receive();
        // The request went out, so the program cannot know whether the server did it.
        try testing.expectEqual(.closed, exchange.response.result);
        try testing.expectEqual(1, support.count(.closed));
    }
}

test "decision 206: with no limit, or with nothing to wait for, there is no deadline" {
    try start(.h11, null);
    var first = get();
    _ = try connection.request(&first.request, &first.response);
    support.client_send();
    try testing.expectEqual(null, connection.deadline_ns());

    try start(.h11, limit_ns);
    var second = get();
    _ = try connection.request(&second.request, &second.response);
    support.client_send();
    try support.peer_h11_read();
    try support.peer_h11_answer(ok, empty_length, "");
    try support.client_receive();
    try testing.expectEqual(null, connection.deadline_ns());
    // The time of the next request is its own, however long the connection was idle.
    var third = get();
    _ = try connection.request(&third.request, &third.response);
    try testing.expectEqual(null, connection.deadline_ns());
    _ = connection.send(&support.to_peer, 5 * limit_ns);
    try testing.expectEqual(6 * limit_ns, connection.deadline_ns());
}

test "decision 206: a byte of the server starts the time again, and a call with none does not" {
    try start(.h11, limit_ns);
    var exchange = get();
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    _ = connection.receive(&.{}, later_ns);
    try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
    // A part of a head counts too, which h11 leaves for the next call.
    var part = "HTTP/1.1 2".*;
    _ = connection.receive(&part, later_ns);
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a new request does not hide the silence, and content that goes out does" {
    try start(.h2, limit_ns);
    var first = get();
    _ = try connection.request(&first.request, &first.response);
    support.client_send();
    var second = get();
    _ = try connection.request(&second.request, &second.response);
    try testing.expect(connection.send(&support.to_peer, later_ns) > 0);
    try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
    var upload: Exchange = .{ .request = .{ .method = "POST", .path = "/", .body = "content" } };
    _ = try connection.request(&upload.request, &upload.response);
    try testing.expect(connection.send(&support.to_peer, later_ns) > 0);
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a request that waits for the program's next piece has no deadline" {
    var exchange = post_streamed();
    const id = try start_h11(&exchange);
    try testing.expectEqual(null, connection.deadline_ns());
    try connection.write_body(id, "piece", true);
    _ = connection.send(support.to_peer[support.to_peer_len..], later_ns);
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a piece of a response that the program holds stops the time" {
    var exchange = get_streamed();
    const id = try start_h11(&exchange);
    try read_at("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npiece", support.now_ns);
    try testing.expectEqual(null, connection.deadline_ns());
    connection.release_body(id);
    // No instant yet: the time runs from the next call that has one.
    try testing.expectEqual(null, connection.deadline_ns());
    _ = connection.receive(&.{}, later_ns);
    _ = connection.receive(&.{}, later_ns);
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a cancel that leaves nothing to wait for ends the time" {
    try start(.h2, limit_ns);
    var exchange = get();
    const id = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    connection.cancel(id, support.now_ns);
    try testing.expectEqual(null, connection.deadline_ns());
    connection.on_instant(support.now_ns + limit_ns);
    try testing.expect(!connection.failed);
    // The next request does not take over the time of the one that is over.
    var next = get();
    _ = try connection.request(&next.request, &next.response);
    try testing.expectEqual(null, connection.deadline_ns());
}

test "decision 206: a connection that ends does not wait without end for its server" {
    try start(.h11, limit_ns);
    var exchange = get();
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    connection.shutdown();
    connection.on_instant(support.now_ns + limit_ns);
    try testing.expect(connection.failed);
}

test "decision 206: an idle connection that ends gives its server the whole limit to take the last bytes" {
    try start(.h2, limit_ns);
    var exchange = get();
    const id = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    connection.cancel(id, support.now_ns);
    connection.shutdown();
    try testing.expectEqual(null, connection.deadline_ns());
    _ = connection.send(&support.to_peer, later_ns);
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
    connection.on_instant(later_ns + limit_ns);
    try testing.expect(connection.failed);
}

test "decision 206: the time of h11's drop ends the connection when it is the first" {
    const drop_ns = @import("../constants.zig").policy.drop_timeout_ns;
    try start(.h11, 2 * drop_ns);
    var exchange = get();
    const id = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    connection.cancel(id, support.now_ns);
    try testing.expectEqual(support.now_ns + drop_ns, connection.deadline_ns());
    connection.on_instant(support.now_ns + drop_ns);
    try testing.expect(connection.failed);
}

test "decision 206: a body that runs until the close is cut short when its server goes silent" {
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &body } };
    _ = try start_h11(&exchange);
    try read_at("HTTP/1.1 200 OK\r\n\r\nhalf", support.now_ns);
    connection.on_instant(support.now_ns + limit_ns);
    // The client closed the connection, so the close says nothing of the body (RFC 9112 §6.3 rule 8).
    try testing.expectEqual(.closed, exchange.response.result);
}

test "decision 206: an upgrade has the limit until its answer, and an open tunnel only for a piece to go out" {
    var exchange = upgrade();
    const id = try start_h11(&exchange);
    try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
    try read_at("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", support.now_ns);
    _ = connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(null, connection.deadline_ns());
    try connection.write_body(id, "frame", false);
    // The output takes no byte, so the server has to read first.
    try testing.expectEqual(0, connection.send(&.{}, later_ns));
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
    try testing.expect(connection.send(&support.to_peer, later_ns) > 0);
    try testing.expectEqual(null, connection.deadline_ns());
}

test "decision 206: a connection that drains stops the time while the program holds a piece" {
    var exchange = get_streamed();
    _ = try start_h11(&exchange);
    try read_at("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npiece", support.now_ns);
    connection.shutdown();
    _ = connection.receive(&.{}, support.now_ns);
    _ = connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(null, connection.deadline_ns());
}

test "decision 206: a cancel of the exchange whose piece the program held starts the time of the others" {
    try start(.h2, limit_ns);
    var held = get_streamed();
    const id = try connection.request(&held.request, &held.response);
    var other = get();
    _ = try connection.request(&other.request, &other.response);
    support.client_send();
    try support.peer_h2_read();
    try support.peer_h2_answer(1, ok, &.{}, "piece");
    try support.client_receive();
    try testing.expect(connection.slots.holding_body());
    try testing.expectEqual(null, connection.deadline_ns());
    const cancelled_ns = support.now_ns + 5 * limit_ns;
    connection.cancel(id, cancelled_ns);
    try testing.expectEqual(cancelled_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a request behind an upload that waits for the program has no deadline" {
    var upload = post_streamed();
    const id = try start_h11(&upload);
    try connection.write_body(id, "piece", false);
    support.client_send();
    var behind = get();
    _ = try connection.request(&behind.request, &behind.response);
    support.client_send();
    try testing.expectEqual(null, connection.deadline_ns());
}

test "decision 206: bytes that the caller gives again are no news of the server" {
    try start(.h2, limit_ns);
    var exchange = get();
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    // The connection's own events come first, and leave the bytes.
    _ = connection.receive(&.{}, support.now_ns);
    var part = [_]u8{ 0, 0, 5, 1 };
    try testing.expectEqual(0, connection.receive(part[0..3], support.now_ns).consumed);
    try testing.expectEqual(0, connection.receive(&.{}, later_ns).consumed);
    try testing.expectEqual(0, connection.receive(part[0..3], later_ns).consumed);
    try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
    try testing.expectEqual(0, connection.receive(&part, later_ns).consumed);
    try testing.expectEqual(later_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a failed connection waits no longer than the limit for its server to take the last bytes" {
    try start(.h2, limit_ns);
    var exchange = get();
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    // RFC 9113 §6.5: a SETTINGS frame on a stream is a connection error, which GOAWAY reports.
    var settings = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 1 };
    _ = connection.receive(&.{}, support.now_ns);
    _ = connection.receive(&settings, support.now_ns);
    try testing.expect(connection.stopped);
    try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
}

test "decision 206: a server that allows no stream has the limit too" {
    try start(.h2, limit_ns);
    _ = connection.receive(&.{}, support.now_ns);
    // RFC 9113 §6.5.2: SETTINGS_MAX_CONCURRENT_STREAMS of 0.
    var settings = [_]u8{ 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0 };
    _ = connection.receive(&settings, support.now_ns);
    try testing.expectEqual(null, connection.deadline_ns());
    var exchange = get();
    _ = try connection.request(&exchange.request, &exchange.response);
    _ = connection.send(&support.to_peer, support.now_ns);
    try testing.expectEqual(1, connection.slots.count(.queued));
    try testing.expectEqual(support.now_ns + limit_ns, connection.deadline_ns());
}
