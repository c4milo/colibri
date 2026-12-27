//! The tests of a request whose two bodies go in pieces through a `colibri.Client` (decision 208, design
//! §8 step 160): the program sends a message, reads its echo, and keeps the exchange open. The client and
//! its server run on one Rotor reactor. Decision 150 ruling 7 lets these tests bind loopback.
const std = @import("std");
const rotor = @import("rotor");
const client = @import("client");
const server = @import("server");
const testdata = @import("testdata");
const constants = @import("constants.zig");
const host = @import("host.zig");
const server_module = @import("server.zig");
const client_loop = @import("client_loop.zig");
const client_module = @import("client.zig");
const support = @import("test_support.zig");
const client_support = @import("client_test_support.zig");

const testing = std.testing;
const Reactor = rotor.Reactor(rotor.Loop);
/// The exchange that stays open, and one beside it.
const requests = 2;
const Server = server_module.Server(.{ .tcp_connections = 1, .quic_connections = 1, .reactor = .attached });
const Client = client_module.Client(.{ .tcp_connections = 1, .requests = requests, .reactor = .attached });

const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + Client.operations_max } };
const object_shares = 200;
/// The wait of each tick, far below the server's limits, and the time that one step of a test takes at
/// most.
const wait_ns_max = rotor.constants.ns_per_s;
const test_waits = 4;
const test_ns_max = test_waits * wait_ns_max;
/// More ticks than an object takes to end the work of its last event.
const settle_ticks = 16;

var memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
var test_server: Server align(@alignOf(Server)) = undefined;
var test_client: Client align(@alignOf(Client)) = undefined;
var tls_buffer: [server.Config.tls_buffer_len(1)]u8 = undefined;
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};
var call: Call align(@alignOf(Call)) = .{};

const response_buffer_bytes = 4096;
const routes = .{
    .error_handler = on_error,
    .routes = .{ .{ .post, "/echo", Echo }, .{ .get, "/", answer }, .{ .get, "/long", answer_long } },
};
const Router = server.Router(void, routes, .{ .requests = requests, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = message.len, .request_header_bytes = 0 });

/// Sends each piece of the request's body back at once, and ends the response at the body's end.
const Echo = struct {
    pub const State = struct { body_ended: bool = false };

    pub fn on_request(_: *void, _: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
        try response.header("content-type", "application/octet-stream");
        try response.body().flush();
    }

    pub fn on_data(_: *void, _: *server.RequestContext, state: *State, body: *server.RequestBodyStream, response: *server.Response) !void {
        // Bounded: each pass takes one piece of the bytes that arrived.
        for (0..message.len) |_| {
            const piece = body.next() orelse break;
            try response.body().writeAll(piece);
        }
        try response.body().flush();
        state.body_ended = body.ended();
    }

    pub fn next(_: *void, _: *server.RequestContext, state: *State, response: *server.Response) !void {
        if (state.body_ended) try response.end();
    }
};

fn answer(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.end();
}

/// Answers with more pieces than one turn handles, and closes the connection after them (RFC 9112 §9.6).
fn answer_long(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("connection", "close");
    try response.body().writeAll(&long_body);
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// One message, and the space of a piece of the response, which is smaller. So the echo of a message
/// takes several pieces, and the rest of it waits in the client's socket while the program holds one.
const message = "a message that is longer than one piece of the response";
const piece_len = 16;
const messages = 3;
/// The pieces of the long answer: one turn handles half of them.
const long_turns = 2;
const long_pieces = long_turns * constants.limits.events_per_half_turn_max;
const long_body: [piece_len * long_pieces]u8 = @splat('a');

/// The program's side of the exchange. With `hold` set it keeps each piece until `release`.
const Call = struct {
    const request: client.Request = .{ .method = "POST", .path = "/echo", .streamed = .{ .request = true, .response = true } };
    id: client.RequestId = undefined,
    asked: *const client.Request = &request,
    response: client.Response = .{},
    piece: [piece_len]u8 = undefined,
    hold: bool = false,
    held: ?usize = null,
    connections: usize = 0,
    headers: usize = 0,
    taken: usize = 0,
    received: [long_body.len]u8 = undefined,
    received_len: usize = 0,
    finished: usize = 0,
    result: client.Result = .pending,

    fn start(self: *Call) !void {
        self.response = .{ .body = &self.piece };
        self.id = try test_client.request(self.asked, &self.response);
    }

    fn release(self: *Call) void {
        const len = self.held.?;
        self.held = null;
        @memcpy(self.received[self.received_len..][0..len], self.piece[0..len]);
        self.received_len += len;
        test_client.release_body(self.id);
    }

    pub fn on_connected(self: *Call, _: *Client, _: client.Connected) void {
        self.connections += 1;
    }

    pub fn on_headers(self: *Call, _: *Client, id: client.RequestId) void {
        testing.expect(id == self.id and self.response.status == .ok) catch @panic("headers");
        self.headers += 1;
    }

    pub fn on_body(self: *Call, _: *Client, piece: client.Event.Piece) void {
        testing.expect(piece.id == self.id and self.headers == 1 and self.held == null) catch @panic("body");
        self.held = piece.len;
        if (!self.hold) self.release();
    }

    pub fn on_body_taken(self: *Call, _: *Client, id: client.RequestId) void {
        testing.expect(id == self.id) catch @panic("body_taken");
        self.taken += 1;
    }

    pub fn on_finished(self: *Call, _: *Client, ended: client.Finished) void {
        self.finished += 1;
        self.result = ended.response.result;
    }

    fn holds_piece(self: *const Call) bool {
        return self.held != null;
    }
    fn has_finished(self: *const Call) bool {
        return self.finished == 1;
    }
    /// Whether the echo of each message that the client took arrived whole.
    fn echoed(self: *const Call) bool {
        return self.taken > 0 and self.received_len == self.taken * message.len;
    }
};

const h11_alone: client.Protocols = .{ .h2 = false, .h3 = false };
const h2_alone: client.Protocols = .{ .h11 = false, .h3 = false };
const h3_alone: client.Protocols = .{ .prefer = .quic, .h11 = false, .h2 = false };

/// Starts a server and a client that speaks `protocols`, over TLS when `secure` is set, and the exchange.
fn start(protocols: client.Protocols, secure: bool) !void {
    return start_asked(protocols, secure, &Call.request);
}

fn start_asked(protocols: client.Protocols, secure: bool, asked: *const client.Request) !void {
    call = .{ .asked = asked };
    router = .{};
    try reactor.init(&memory, &reactor_options);
    errdefer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(object_shares);
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    try test_server.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .identity = if (secure) .{ .chain = testdata.chain_pem, .key = testdata.key_pem } else null,
        .unix_seconds = testdata.now_seconds,
        .crypto = support.crypto(),
        .engine = .{ .cpu_features = .none(), .tls_buffer = if (secure) &tls_buffer else &.{} },
    }, &router, &context);
    try test_client.init(&.{ .loop = reactor.shared(), .group = group, .destination = client_support.loopback(test_server.port()), .pool = client_support.pool_config(protocols, secure), .unix_seconds = testdata.now_seconds }, &call);
    try call.start();
}

/// Stops the client and then the server, after each exchange has ended.
fn stop() !void {
    try stop_object(&test_client);
    try stop_object(&test_server);
    reactor.deinit();
}

fn stop_object(object: anytype) !void {
    object.shutdown();
    const start_ns = reactor.now_ns();
    while (!object.stopped()) {
        if (reactor.now_ns() - start_ns > test_ns_max) return error.Stuck;
        try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    }
    object.deinit();
}

fn tick_until(done: fn (*const Call) bool) !void {
    const start_ns = reactor.now_ns();
    while (reactor.now_ns() - start_ns < test_ns_max) {
        if (done(&call)) return;
        try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    }
    return error.Stuck;
}

/// Ticks until only a call or an event of a socket brings the next turn.
fn settle() !void {
    for (0..settle_ticks) |_| try testing.expectEqual(0, try reactor.tick(&events, 0));
}

/// Sends each message between two ticks, once the echo of the one before has arrived.
fn exchange_messages(protocols: client.Protocols, secure: bool) !void {
    try start(protocols, secure);
    for (0..messages) |index| {
        try settle();
        const end: client.PieceEnd = if (index + 1 == messages) .last else .more;
        try test_client.write_body(call.id, message, end);
        try testing.expect(test_client.host.has_turn_left());
        call.taken = 0;
        call.received_len = 0;
        try tick_until(Call.echoed);
        try testing.expectEqualStrings(message, call.received[0..call.received_len]);
    }
    try tick_until(Call.has_finished);
    try testing.expectEqual(client.Result.response, call.result);
    try stop();
}

test "decision 208: a program and a server send messages in turn on one open exchange over h11" {
    try exchange_messages(h11_alone, false);
}

test "decision 208: a program and a server send messages in turn on one open exchange over h2" {
    try exchange_messages(h2_alone, false);
    try exchange_messages(h2_alone, true);
}

test "decision 208: a program and a server send messages in turn on one open exchange over h3" {
    try exchange_messages(h3_alone, true);
}

/// Releases each piece between two ticks, long after its event.
fn release_late(protocols: client.Protocols, secure: bool) !void {
    try start(protocols, secure);
    call.hold = true;
    try test_client.write_body(call.id, message, .last);
    // Bounded: a piece holds a byte at least.
    for (0..message.len) |_| {
        try tick_until(Call.holds_piece);
        try settle();
        // The client reports no other piece until the program gives this one back.
        try testing.expectEqual(0, call.finished);
        call.release();
        try testing.expect(test_client.host.has_turn_left());
        if (call.received_len == message.len) break;
    }
    try testing.expectEqualStrings(message, call.received[0..call.received_len]);
    try tick_until(Call.has_finished);
    try testing.expectEqual(client.Result.response, call.result);
    try stop();
}

test "decision 208: a piece that the program releases between two ticks brings the next one" {
    try release_late(h11_alone, false);
    try release_late(h2_alone, false);
    try release_late(h2_alone, true);
    try release_late(h3_alone, true);
}

test "decision 208: a close behind more pieces than one turn handles loses no byte" {
    for ([_]bool{ false, true }) |secure| {
        try start_asked(h11_alone, secure, &.{ .method = "GET", .path = "/long", .streamed = .{ .response = true } });
        try tick_until(Call.has_finished);
        try testing.expectEqual(client.Result.response, call.result);
        try testing.expectEqualStrings(&long_body, call.received[0..call.received_len]);
        try stop();
    }
}

/// Cancels the exchange while the program holds a piece, and makes another request.
fn cancel_held(protocols: client.Protocols) !void {
    try start(protocols, false);
    call.hold = true;
    try test_client.write_body(call.id, message, .last);
    try tick_until(Call.holds_piece);
    // The echo's other bytes wait in the socket, and no completion follows the cancel.
    try settle();
    try testing.expect(test_client.sockets[0].unread().len > 0);
    test_client.cancel(call.id);
    // The client reads the rest of the echo and drops it, with no other call.
    try settle();
    try testing.expectEqual(0, test_client.sockets[0].unread().len);
    var response: client.Response = .{};
    _ = try test_client.request(&.{ .method = "GET", .path = "/" }, &response);
    try tick_until(Call.has_finished);
    try testing.expectEqual(client.Result.response, call.result);
    try testing.expectEqual(.ok, response.status);
    try testing.expectEqual(1, call.connections);
    try stop();
}

test "decision 208: a cancel while the program holds a piece keeps the connection" {
    try cancel_held(h11_alone);
    try cancel_held(h2_alone);
}

test "decision 208: a client that shuts down waits for its open exchange, until the program cancels it" {
    try start(h2_alone, false);
    try test_client.write_body(call.id, message, .more);
    try tick_until(Call.echoed);
    test_client.shutdown();
    try settle();
    try testing.expect(!test_client.stopped());
    test_client.cancel(call.id);
    try stop();
    try testing.expectEqual(0, call.finished);
}

test "decision 208: write_body reports what the pool refuses" {
    try start(h2_alone, false);
    try test_client.write_body(call.id, message, .last);
    try testing.expectError(error.PieceHeld, test_client.write_body(call.id, message, .last));
    try tick_until(Call.has_finished);
    try testing.expectError(error.UnknownRequest, test_client.write_body(call.id, message, .last));
    // The exchange ended, so the call names no piece.
    test_client.release_body(call.id);
    try stop();
}

/// A client that another loop drives, and a handler that counts its calls.
const HostedClient = client_module.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1, .reactor = .hosted });
var hosted_client: HostedClient align(@alignOf(HostedClient)) = undefined;
const Counted = struct {
    calls: usize = 0,
    pub fn on_finished(_: *Counted, _: *HostedClient, _: client.Finished) void {}
    pub fn on_headers(self: *Counted, _: *HostedClient, _: client.RequestId) void {
        self.calls += 1;
    }
    pub fn on_body(self: *Counted, _: *HostedClient, _: client.Event.Piece) void {
        self.calls += 1;
    }
    pub fn on_body_taken(self: *Counted, _: *HostedClient, _: client.RequestId) void {
        self.calls += 1;
    }
};

test "decision 208: each call of the program's handler makes the host turn again at once" {
    var counted: Counted = .{};
    try hosted_client.init(&.{ .destination = client_support.loopback(client_support.https_port), .pool = client_support.pool_config(h2_alone, false), .now = .{ .unix_seconds = testdata.now_seconds, .monotonic_ns = 0 } }, &counted);
    const id: client.RequestId = @enumFromInt(1);
    const reported = [_]client.Event{ .{ .headers = id }, .{ .body = .{ .id = id, .len = 1 } }, .{ .body_taken = id } };
    for (reported, 1..) |event, calls| {
        hosted_client.handler_ran = false;
        client_loop.handle(&hosted_client, event, 0);
        try testing.expectEqual(calls, counted.calls);
        // Decision 183: the program reads what its handler changed before the loop waits.
        try testing.expectEqual(host.Wait.now, client_loop.wait(&hosted_client, false));
    }
}
