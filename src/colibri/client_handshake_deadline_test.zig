//! The tests of the limits on the TLS handshake of a hosted client's TCP connection (decision 204,
//! design §8 step 150) and on a silent server (decision 206, step 153). The test is the host, as in `fake_host_test.zig`: it completes the connect and
//! the sends, and its peer never answers.
const std = @import("std");
const client = @import("client");
const host = @import("host.zig");
const client_module = @import("client.zig");
const fixture = @import("client_test_support.zig");

const testing = std.testing;

const operations_len = 16;
const turns_max = 64;
const TestClient = client_module.Client(.{ .tcp_connections = 1, .requests = 1, .quic = false, .reactor = .hosted });
var test_client: TestClient align(@alignOf(TestClient)) = undefined;

const Handler = struct {
    request: client.Request = .{ .method = "GET", .path = "/" },
    response: client.Response = .{},
    id: client.RequestId = undefined,
    finished: usize = 0,

    pub fn on_finished(handler: *Handler, _: *TestClient, _: client.Finished) void {
        handler.finished += 1;
    }
};

/// A host whose peer takes each connection and each byte, and never sends one. With `reads` false it
/// takes no byte either, so no send ends before the close.
const SilentHost = struct {
    now_ns: u64 = 0,
    /// What a turn of the host found.
    connects: usize = 0,
    closes: usize = 0,
    receive: ?host.OperationId = null,
    receive_buffer: []u8 = &.{},
    send: ?host.OperationId = null,
    reads: bool = true,
    wait: host.Wait = .now,

    fn turn(silent: *SilentHost) void {
        var operations: [operations_len]host.Operation = undefined;
        const turned = test_client.turn(silent.now_ns, &operations);
        silent.wait = turned.wait;
        for (operations[0..turned.operations]) |operation| {
            const result: host.Completion.Result = switch (operation.kind) {
                .connect => .connected,
                .send => |send| if (silent.reads) .{ .sent = @intCast(send.bytes.len) } else {
                    silent.send = operation.id;
                    continue;
                },
                .close => .closed,
                .receive => |receive| {
                    silent.receive = operation.id;
                    silent.receive_buffer = receive.buffer;
                    continue;
                },
                else => unreachable, // The client opens no other socket, and no connect waits.
            };
            if (operation.kind == .connect) silent.connects += 1;
            if (operation.kind == .close) {
                silent.closes += 1;
                // The close of a socket ends what is in flight on it (decision 159, rule 2).
                for ([_]?host.OperationId{ silent.receive, silent.send }) |in_flight| {
                    test_client.complete(&.{ .id = in_flight orelse continue, .result = .canceled }, silent.now_ns);
                }
                silent.receive = null;
                silent.send = null;
            }
            test_client.complete(&.{ .id = operation.id, .result = result }, silent.now_ns);
        }
    }

    /// Turns the client until it waits for something.
    fn settle(silent: *SilentHost) !void {
        for (0..turns_max) |_| {
            silent.turn();
            if (silent.wait != .now and test_client.pending.count() == 0) return;
        }
        return error.NotSettled;
    }

    /// The peer breaks its silence, and answers one request.
    fn answer(silent: *SilentHost) void {
        silent.receive_bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    }

    /// The peer sends `bytes`, and keeps the connection open.
    fn receive_bytes(silent: *SilentHost, bytes: []const u8) void {
        @memcpy(silent.receive_buffer[0..bytes.len], bytes);
        const id = silent.receive.?;
        silent.receive = null;
        test_client.complete(&.{ .id = id, .result = .{ .received = @intCast(bytes.len) } }, silent.now_ns);
    }

    /// Stops the client. A shutdown waits for each request and for a handshake with no limit, so the
    /// request of `handler` ends first, and then the peer closes.
    fn end(silent: *SilentHost, handler: *const Handler) !void {
        test_client.cancel(handler.id, silent.now_ns);
        test_client.shutdown();
        if (silent.receive) |id| test_client.complete(&.{ .id = id, .result = .{ .received = 0 } }, silent.now_ns);
        silent.receive = null;
        for (0..turns_max) |_| {
            if (test_client.stopped()) return test_client.deinit();
            silent.turn();
        }
        return error.NotStopped;
    }
};

fn start(handler: *Handler, over_tls: bool, timeouts: client.Timeouts) !void {
    var pool = fixture.pool_config(.{ .h2 = false, .h3 = false }, over_tls);
    pool.timeouts = timeouts;
    try test_client.init(&.{ .destination = fixture.loopback(1), .pool = pool, .now = .{ .unix_seconds = fixture.now_seconds, .monotonic_ns = 0 } }, handler);
    handler.id = try test_client.request(&handler.request, &handler.response);
}

test "decision 204: a peer that takes the connect and stays silent loses the connection at the limit" {
    const limit_ns = 3_000_000_000;
    var handler: Handler = .{};
    var silent: SilentHost = .{};
    try start(&handler, true, .{ .handshake_ns = limit_ns });
    try silent.settle();
    try testing.expectEqual(1, silent.connects);
    try testing.expectEqual(host.Wait{ .at_ns = limit_ns }, silent.wait);

    silent.now_ns = limit_ns - 1;
    try silent.settle();
    try testing.expectEqual(0, handler.finished);
    try testing.expectEqual(0, silent.closes);

    silent.now_ns = limit_ns;
    try silent.settle();
    // No byte of the request left, so the pool says that the program may send it again.
    try testing.expectEqual(1, handler.finished);
    try testing.expectEqual(client.Result.refused, handler.response.result);
    try testing.expect(handler.response.tcp_connected);
    try testing.expectEqual(null, handler.response.handshake_alert);
    try testing.expectEqual(1, silent.closes);
    try testing.expectEqual(host.Wait.none, silent.wait);

    // The slot is free, so the next request opens a new connection, with a limit of its own.
    handler.response = .{};
    handler.id = try test_client.request(&handler.request, &handler.response);
    try silent.settle();
    try testing.expectEqual(2, silent.connects);
    try testing.expectEqual(host.Wait{ .at_ns = 2 * limit_ns }, silent.wait);
    try silent.end(&handler);
}

test "decision 204: a request that the program cancelled leaves no silent connection behind" {
    var handler: Handler = .{};
    var silent: SilentHost = .{};
    try start(&handler, true, .{});
    try silent.settle();
    test_client.cancel(handler.id, 0);
    silent.now_ns = client.constants.policy.handshake_timeout_ns;
    try silent.settle();
    try testing.expectEqual(0, handler.finished);
    try testing.expectEqual(1, silent.closes);
    try silent.end(&handler);
}

test "decision 204: null sets no limit, and a connection without TLS has no handshake to limit" {
    for ([_]struct { bool, ?u64 }{ .{ true, null }, .{ false, 0 } }) |case| {
        var handler: Handler = .{};
        var silent: SilentHost = .{};
        try start(&handler, case[0], .{ .handshake_ns = case[1], .read_ns = null });
        try silent.settle();
        try testing.expectEqual(host.Wait.none, silent.wait);
        silent.now_ns = std.math.maxInt(u32);
        try silent.settle();
        try testing.expectEqual(0, handler.finished);
        try testing.expectEqual(0, silent.closes);
        try silent.end(&handler);
    }
}

test "decision 206: a silent server loses the connection at the limit, and a GET goes out once more" {
    const limit_ns = 3_000_000_000;
    for ([_]struct { []const u8, usize }{ .{ "POST", 1 }, .{ "GET", 2 } }) |case| {
        const method, const tries = case;
        var handler: Handler = .{ .request = .{ .method = method, .path = "/" } };
        var silent: SilentHost = .{};
        try start(&handler, false, .{ .read_ns = limit_ns });
        try silent.settle();
        for (1..tries + 1) |tried| {
            try testing.expectEqual(0, handler.finished);
            try testing.expectEqual(tried, silent.connects);
            try testing.expectEqual(host.Wait{ .at_ns = tried * limit_ns }, silent.wait);
            silent.now_ns = tried * limit_ns;
            try silent.settle();
            try testing.expectEqual(tried, silent.closes);
        }
        try testing.expectEqual(1, handler.finished);
        // The request went out, so the program cannot know whether the server did it.
        try testing.expectEqual(client.Result.closed, handler.response.result);
        try testing.expectEqual(host.Wait.none, silent.wait);
        try silent.end(&handler);
    }
}

test "decision 214: by default, a silent server loses the connection after 60 seconds" {
    var handler: Handler = .{ .request = .{ .method = "POST", .path = "/" } };
    var silent: SilentHost = .{};
    try start(&handler, false, .{});
    try silent.settle();
    try testing.expectEqual(host.Wait{ .at_ns = 60_000_000_000 }, silent.wait);
    silent.now_ns = 60_000_000_000;
    try silent.settle();
    try testing.expectEqual(client.Result.closed, handler.response.result);
    try testing.expectEqual(1, silent.closes);
    try silent.end(&handler);
}

test "decision 206: a server that takes no byte cannot hold the socket past the limit" {
    const limit_ns = 3_000_000_000;
    var handler: Handler = .{ .request = .{ .method = "POST", .path = "/", .body = "content" } };
    var silent: SilentHost = .{ .reads = false };
    try start(&handler, false, .{ .read_ns = limit_ns });
    try silent.settle();
    silent.now_ns = limit_ns;
    try silent.settle();
    try testing.expectEqual(1, handler.finished);
    // The send never ended, and the next request needs the slot of its socket.
    try testing.expectEqual(1, silent.closes);
    try testing.expectEqual(host.Wait.none, silent.wait);
    try silent.end(&handler);
}

test "decision 206: an answer that arrived before a late turn ends its request" {
    const limit_ns = 3_000_000_000;
    var handler: Handler = .{ .request = .{ .method = "POST", .path = "/" } };
    var silent: SilentHost = .{};
    try start(&handler, false, .{ .read_ns = limit_ns });
    try silent.settle();
    silent.now_ns = limit_ns;
    silent.answer();
    try silent.settle();
    try testing.expectEqual(client.Result.response, handler.response.result);
    try testing.expectEqual(0, silent.closes);
    try silent.end(&handler);
}

test "decision 206: the last bytes of a closed connection have the limit from the start of their send" {
    const limit_ns = 3_000_000_000;
    const second_ns = 1_000_000_000;
    var handler: Handler = .{ .request = .{ .method = "POST", .path = "/", .body = "content" } };
    var silent: SilentHost = .{};
    try start(&handler, false, .{ .read_ns = limit_ns });
    try silent.settle();
    silent.answer();
    try silent.settle();
    try testing.expectEqual(1, handler.finished);
    // The peer took the first request, and takes no byte of the second.
    silent.reads = false;
    silent.now_ns = second_ns;
    handler.response = .{};
    handler.id = try test_client.request(&handler.request, &handler.response);
    try silent.settle();
    silent.now_ns = 2 * second_ns;
    // The program gives up, and the drop of the answer runs out: the pool is done with the connection.
    test_client.cancel(handler.id, silent.now_ns);
    try silent.settle();
    silent.now_ns += client.constants.policy.drop_timeout_ns;
    try silent.settle();
    try testing.expectEqual(0, silent.closes);
    try testing.expectEqual(host.Wait{ .at_ns = second_ns + limit_ns }, silent.wait);
    silent.now_ns = second_ns + limit_ns;
    try silent.settle();
    try testing.expectEqual(1, silent.closes);
    try silent.end(&handler);
}

test "design §8 step 177: an alert ends the request at once when the server keeps the connection open" {
    // RFC 9846 §5.1 and §6: a fatal `handshake_failure`, with no encryption before the ServerHello.
    const alert = [_]u8{ 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
    var handler: Handler = .{};
    var silent: SilentHost = .{};
    try start(&handler, true, .{});
    try silent.settle();
    silent.receive_bytes(&alert);
    // `settle` turns the client only as often as the client asks.
    try silent.settle();
    try testing.expectEqual(1, handler.finished);
    try testing.expectEqual(client.Result.refused, handler.response.result);
    try testing.expectEqual(.handshake_failure, handler.response.handshake_alert.?.description);
    try testing.expectEqual(1, silent.closes);
    try testing.expectEqual(host.Wait.none, silent.wait);
    try silent.end(&handler);
}
