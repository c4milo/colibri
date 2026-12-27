//! Tests of a `.hosted` `colibri.Client` whose server closes the connection while the program holds a
//! piece of the response (decision 208). The test is the host: it answers each receive with the bytes
//! that are left, and then with the server's close. It opens no socket.
const std = @import("std");
const client = @import("client");
const server = @import("server");
const host = @import("host.zig");
const client_module = @import("client.zig");
const fixture = @import("client_test_support.zig");

const testing = std.testing;

/// The turns of a test at most, and the space each turn writes into.
const turns_max = 64;
const operations_len = 16;
const started: server.Timestamp = .{ .unix_seconds = fixture.now_seconds, .monotonic_ns = 0 };

/// A body that runs until the server's close (RFC 9112 §6.3 rule 8), and the space of one piece of it.
const body = "a body that takes several pieces of the response";
const piece_len = 16;
const head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";

/// A hosted client with one TCP connection, which the test places outside any stack frame. Test-only.
const TestClient = client_module.Client(.{ .tcp_connections = 1, .requests = fixture.requests_max, .quic = false, .reactor = .hosted });
var test_client: TestClient align(@alignOf(TestClient)) = undefined;

/// The program's side: it holds each piece until the test releases it. Test-only.
const Program = struct {
    piece: [piece_len]u8 = undefined,
    response: client.Response = .{},
    held: ?usize = null,
    taken: usize = 0,
    received: [body.len]u8 = undefined,
    received_len: usize = 0,
    result: client.Result = .pending,

    pub fn on_body(self: *Program, _: *TestClient, piece: client.Event.Piece) void {
        self.held = piece.len;
    }
    pub fn on_body_taken(self: *Program, _: *TestClient, _: client.RequestId) void {
        self.taken += 1;
    }
    pub fn on_finished(self: *Program, _: *TestClient, ended: client.Finished) void {
        self.result = ended.response.result;
    }

    fn release(self: *Program, id: client.RequestId) void {
        const len = self.held.?;
        self.held = null;
        @memcpy(self.received[self.received_len..][0..len], self.piece[0..len]);
        self.received_len += len;
        test_client.release_body(id);
    }
};

/// The host's side of the connection. Test-only.
const Peer = struct {
    /// The bytes that no receive has read, and whether the server closes after them. Without the close,
    /// a receive that finds no bytes stays in flight.
    input: []const u8,
    closes: bool,
    receive: ?host.OperationId = null,
    /// Whether a send stays in flight, and the one that does.
    holds_sends: bool = false,
    send: ?host.OperationId = null,

    /// Ends each operation of a turn at once, but for a receive with nothing to read.
    fn end(self: *Peer, operations: []const host.Operation) void {
        for (operations) |*operation| {
            const result: host.Completion.Result = switch (operation.kind) {
                .connect => .connected,
                .send => |send| if (self.holds_sends) {
                    self.send = operation.id;
                    continue;
                } else .{ .sent = @intCast(send.bytes.len) },
                .receive => |receive| if (self.input.len == 0 and !self.closes) {
                    self.receive = operation.id;
                    continue;
                } else .{ .received = self.read(receive.buffer) },
                .close => .closed,
                else => unreachable,
            };
            if (operation.kind == .close) self.cancel_receive();
            test_client.complete(&.{ .id = operation.id, .result = result }, 0);
        }
    }

    fn read(self: *Peer, buffer: []u8) u32 {
        const len = @min(buffer.len, self.input.len);
        @memcpy(buffer[0..len], self.input[0..len]);
        self.input = self.input[len..];
        return @intCast(len);
    }

    /// A close ends the socket's receive first (decision 159, rule 1).
    fn cancel_receive(self: *Peer) void {
        const id = self.receive orelse return;
        self.receive = null;
        test_client.complete(&.{ .id = id, .result = .canceled }, 0);
    }

    /// Runs turns until the client waits for an event of its host.
    fn settle(self: *Peer) !void {
        var operations: [operations_len]host.Operation = undefined;
        for (0..turns_max) |_| {
            const turned = test_client.turn(0, &operations);
            self.end(operations[0..turned.operations]);
            if (turned.operations == 0 and turned.wait != .now) return;
        }
        return error.Stuck;
    }

    fn stop(self: *Peer) !void {
        test_client.shutdown();
        try self.settle();
        try testing.expect(test_client.stopped());
        test_client.deinit();
    }
};

fn start(program: *Program, request: *const client.Request) !client.RequestId {
    const pool = fixture.pool_config(.{ .h2 = false, .h3 = false }, false);
    try test_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = pool, .now = started }, program);
    program.response = .{ .body = &program.piece };
    return test_client.request(request, &program.response);
}

test "decision 208: a close that arrives while the program holds a piece loses no byte" {
    var program: Program = .{};
    const id = try start(&program, &.{ .method = "GET", .path = "/", .streamed = .{ .response = true } });
    var peer: Peer = .{ .input = head ++ body, .closes = true };
    try peer.settle();
    // Bounded: each pass releases one piece.
    for (0..body.len) |_| {
        if (program.held == null) break;
        program.release(id);
        try peer.settle();
    }
    try testing.expectEqualStrings(body, program.received[0..program.received_len]);
    try testing.expectEqual(client.Result.response, program.result);
    try peer.stop();
}

test "decision 208: a cancel of a held piece reads the server's close" {
    var program: Program = .{};
    const id = try start(&program, &.{ .method = "GET", .path = "/", .streamed = .{ .response = true } });
    // The response has a length, so the connection goes on after it, until the server closes it.
    var peer: Peer = .{ .input = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n" ++ body[0..piece_len], .closes = true };
    try peer.settle();
    try testing.expect(program.held != null and test_client.sockets[0].live and !test_client.sockets[0].receiving);
    test_client.cancel(id, 0);
    try peer.settle();
    try testing.expect(!test_client.sockets[0].live);
    try peer.stop();
}

/// Starts an exchange that streams both bodies, and holds the piece that `first` brings while a send
/// stays in flight.
fn start_both(program: *Program, peer: *Peer, first: []const u8) !client.RequestId {
    const id = try start(program, &.{ .method = "POST", .path = "/", .streamed = .{ .request = true, .response = true } });
    peer.* = .{ .input = first, .closes = false };
    try peer.settle();
    try testing.expectEqual(piece_len, program.held.?);
    peer.holds_sends = true;
    try test_client.write_body(id, "piece", .more);
    try peer.settle();
    return id;
}

/// The send in flight fails, and the exchange whose body has more bytes ends `closed`.
fn expect_cut(program: *Program, peer: *Peer) !void {
    test_client.complete(&.{ .id = peer.send.?, .result = .{ .failed = .reset } }, 0);
    try peer.settle();
    try testing.expect(program.received_len < body.len);
    try testing.expectEqual(client.Result.closed, program.result);
    try peer.stop();
}

test "decision 208: a send that fails while the rest of a body waits in the client ends the exchange `closed`" {
    var program: Program = .{};
    var peer: Peer = undefined;
    const id = try start_both(&program, &peer, head ++ body);
    program.release(id);
    try expect_cut(&program, &peer);
}

test "decision 208: a send that fails while the rest of a body waits at the server ends the exchange `closed`" {
    var program: Program = .{};
    var peer: Peer = undefined;
    const id = try start_both(&program, &peer, head ++ body[0..piece_len]);
    program.release(id);
    try expect_cut(&program, &peer);
}

test "decision 208: a send that fails after a receive in one batch ends the exchange `closed`" {
    var program: Program = .{};
    var peer: Peer = undefined;
    const id = try start_both(&program, &peer, head ++ body[0..piece_len]);
    program.release(id);
    try peer.settle();
    // The receive brings more of the body, and the send fails before the next turn reads it.
    const receive = peer.receive.?;
    peer.receive = null;
    peer.input = body[piece_len..];
    test_client.complete(&.{ .id = receive, .result = .{ .received = peer.read(test_client.sockets[0].receive_target()) } }, 0);
    try expect_cut(&program, &peer);
}

test "RFC 9112 §8: a receive that fails cuts a body that runs until the close" {
    var program: Program = .{};
    const id = try start(&program, &.{ .method = "GET", .path = "/", .streamed = .{ .response = true } });
    var peer: Peer = .{ .input = head ++ body[0..piece_len], .closes = false };
    try peer.settle();
    program.release(id);
    try peer.settle();
    const receive = peer.receive.?;
    peer.receive = null;
    test_client.complete(&.{ .id = receive, .result = .{ .failed = .reset } }, 0);
    try peer.settle();
    try testing.expectEqual(client.Result.closed, program.result);
    try peer.stop();
}

test "decision 208: an empty last piece is reported with no event of the socket" {
    var program: Program = .{};
    const id = try start(&program, &.{ .method = "POST", .path = "/", .streamed = .{ .request = true, .request_len = body.len } });
    var peer: Peer = .{ .input = "", .closes = false };
    try test_client.write_body(id, body, .more);
    try peer.settle();
    try testing.expectEqual(1, program.taken);
    try test_client.write_body(id, "", .last);
    try peer.settle();
    try testing.expectEqual(2, program.taken);
    test_client.cancel(id, 0);
    peer.closes = true;
    peer.cancel_receive();
    try peer.stop();
}
