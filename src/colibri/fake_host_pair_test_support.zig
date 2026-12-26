//! The fake host of a `.hosted` `colibri.Client` and a `.hosted` `colibri.Server` (decision 159,
//! design §8 step 44h), which `fake_host_pair_test.zig`, `fake_host_wait_test.zig` and
//! `fake_host_wake_test.zig` share. The test is the host of both objects. It copies the bytes of each send to the receive of the other
//! object, and each datagram to the other object's receive of datagrams. It moves its clock only
//! when neither object has work. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const client = @import("client");
const testdata = @import("testdata");
const constants = @import("constants.zig");
const host = @import("host.zig");
const server_module = @import("server.zig");
const client_module = @import("client.zig");
const client_loop = @import("client_loop.zig");
const support = @import("test_support.zig");
const server_support = @import("server_test_support.zig");
const fixture = @import("client_test_support.zig");

/// The rounds a test runs at most, and the space each turn writes into.
const rounds_max = 512;
const operations_len = 32;
/// The bytes on their way to one object at most: what one send carries, and what one receive
/// leaves behind.
const pipe_len = constants.limits.socket_output_len + constants.limits.socket_input_len;

/// RFC 9110 §15.3.1: 200 (OK), and §15.6.1: 500 (Internal Server Error).
pub const ok: client.Status = .ok;
const internal_server_error: server.Status = .internal_server_error;
/// The body that a POST sends, which the route `/echo` answers with.
pub const note = "a note for the server";

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .post, "/echo", fixture.echo },
        .{ .get, "/stop", stop_server },
        .{ .get, "/query", Query },
    },
};
const Router = server.Router(void, routes, .{ .requests = fixture.requests_max, .response_buffer_bytes = fixture.response_buffer_bytes, .request_body_bytes = fixture.request_body_bytes, .request_header_bytes = fixture.request_header_bytes });

/// The address of the client that `greet` answered last (decision 200).
pub var greeted: ?server.Address align(@alignOf(?server.Address)) = null;

fn greet(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", "text/plain");
    greeted = ctx.client_address();
    try response.body().writeAll(fixture.greeting);
    try response.end();
}

/// The handle of the request that `Query` holds, which it sets before it waits.
pub var waiting: server.RequestHandle align(@alignOf(server.RequestHandle)) = .none;
/// The text that `Query` answers with once the program has it, or null.
pub var row: ?[]const u8 align(@alignOf(?[]const u8)) = null;
/// The calls of `Query.next`.
pub var next_calls: u32 = 0;

/// Holds its response until the program has a row, and answers with its text (decision 199). Its
/// timer of one minute holds the response.
const Query = struct {
    pub const State = struct {};

    pub fn on_request(_: *void, ctx: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
        waiting = ctx.handle();
        response.set_timer(query_limit_ns);
    }

    pub fn next(_: *void, _: *server.RequestContext, _: *State, response: *server.Response) !void {
        next_calls += 1;
        try response.body().writeAll(row orelse return);
        try response.end();
    }
};
const query_limit_ns: u64 = query_limit_seconds * second_ns;
const query_limit_seconds = 60;

/// Answers a GET of `/stop`, and asks the server to stop from inside its turn (decision 183).
fn stop_server(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    pair_server.shutdown();
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}

/// A hosted server and a hosted client, each with one TCP socket and QUIC, which the tests place
/// outside any stack frame. Test-only.
const PairServer = server_module.Server(.{ .tcp_connections = 1, .quic_connections = 1, .reactor = .hosted });
const PairClient = client_module.Client(.{ .tcp_connections = 1, .requests = fixture.requests_max, .reactor = .hosted });
pub var pair_server: PairServer align(@alignOf(PairServer)) = undefined;
pub var pair_client: PairClient align(@alignOf(PairClient)) = undefined;
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};
pub var pair: Pair align(@alignOf(Pair)) = .{};
pub var handler: Handler align(@alignOf(Handler)) = .{};
/// The source of the server, and the source of the client.
var counters: [sides]support.Counter align(@alignOf(support.Counter)) = @splat(.{});

pub const Side = enum(u1) { client, server };
const sides = @typeInfo(Side).@"enum".fields.len;

/// The address that each side reads the datagrams of the other from. The server reads the
/// client's from 127.0.0.1 and a port that the test chose, and the client reads the server's from
/// its destination.
const client_port: u16 = 50_000;

pub fn address_of(side: Side) server.Address {
    var address = fixture.loopback_ipv4[0];
    address.port = if (side == .client) client_port else fixture.https_port;
    return address;
}

fn peer_of(side: Side) Side {
    return if (side == .client) .server else .client;
}

/// The bytes on their way to one object over the TCP connection.
const Pipe = struct {
    bytes: [pipe_len]u8 = undefined,
    len: usize = 0,
    /// The receive that the reader has in flight.
    receive: ?host.Operation = null,
    /// The writer closed its socket, so the reader reads 0 bytes after the last one.
    ended: bool = false,
};

/// The fake host of the two objects: one TCP connection and one UDP path between them.
const Pair = struct {
    now_ns: u64 = 0,
    /// The bytes on their way to each side, by the side that reads them.
    pipes: [sides]Pipe = @splat(.{}),
    /// The server's accept in flight, and each side's receive of datagrams in flight.
    accept: ?host.OperationId = null,
    datagram_receives: [sides]?host.OperationId = @splat(null),
    /// The host's own memory for one datagram, which it lends for one `complete`.
    datagram: [constants.limits.udp_datagram_len_max]u8 = undefined,
    /// Whether the host names the client's address when it completes an accept.
    names_client: bool = true,
    /// A completion came in this round.
    completed: bool = false,
    /// What each object's turn of the last round asked for, by side.
    waits: [sides]host.Wait = @splat(.none),

    /// Gives `side` one completion at the host's instant.
    fn complete(host_pair: *Pair, side: Side, completion: host.Completion) void {
        host_pair.completed = true;
        switch (side) {
            .client => pair_client.complete(&completion, host_pair.now_ns),
            .server => pair_server.complete(&completion, host_pair.now_ns),
        }
    }

    /// Does one operation that a turn of `side` wrote.
    fn perform(host_pair: *Pair, side: Side, operation: host.Operation) void {
        const index = @intFromEnum(side);
        switch (operation.kind) {
            .accept => host_pair.accept = operation.id,
            .connect => host_pair.connect(operation.id),
            .receive => host_pair.pipes[index].receive = operation,
            .send => |written| host_pair.send(side, operation.id, written.bytes),
            .shutdown_send => host_pair.shutdown_send(side, operation.id),
            .close => host_pair.close(side, operation.id),
            .cancel => |named| host_pair.cancel(side, named.target),
            .receive_datagram => host_pair.datagram_receives[index] = operation.id,
            .send_datagram => |written| {
                // The host of each object sends no segments (`Features`).
                assert(written.segment_bytes == 0);
                host_pair.carry(side, operation.id, written.bytes, written.ecn);
            },
        }
    }

    /// Joins the client's connect and the server's accept. With no accept in flight the listener
    /// takes no connection.
    fn connect(host_pair: *Pair, id: host.OperationId) void {
        const accept = host_pair.accept orelse return host_pair.complete(.client, .{ .id = id, .result = .{ .failed = .refused } });
        host_pair.accept = null;
        host_pair.pipes = @splat(.{});
        host_pair.complete(.server, .{ .id = accept, .result = if (host_pair.names_client) .{ .accepted_from = address_of(.client) } else .accepted });
        host_pair.complete(.client, .{ .id = id, .result = .connected });
    }

    /// Copies the bytes of a send into the pipe to its peer, as many as fit.
    fn send(host_pair: *Pair, side: Side, id: host.OperationId, bytes: []const u8) void {
        const pipe = &host_pair.pipes[@intFromEnum(peer_of(side))];
        const count = @min(bytes.len, pipe.bytes.len - pipe.len);
        assert(count > 0);
        @memcpy(pipe.bytes[pipe.len..][0..count], bytes[0..count]);
        pipe.len += count;
        host_pair.complete(side, .{ .id = id, .result = .{ .sent = @intCast(count) } });
    }

    /// Closes the write side of the socket of `side`: its peer reads the end of the bytes, and its
    /// own receive goes on (RFC 9112 §9.6).
    fn shutdown_send(host_pair: *Pair, side: Side, id: host.OperationId) void {
        host_pair.pipes[@intFromEnum(peer_of(side))].ended = true;
        host_pair.complete(side, .{ .id = id, .result = .shut_down });
    }

    /// Closes the socket of `side`. The close ends the socket's receive first (decision 159, rule
    /// 1), and its peer then reads the end of the bytes.
    fn close(host_pair: *Pair, side: Side, id: host.OperationId) void {
        const own = &host_pair.pipes[@intFromEnum(side)];
        if (own.receive) |receive| {
            own.receive = null;
            host_pair.complete(side, .{ .id = receive.id, .result = .canceled });
        }
        host_pair.pipes[@intFromEnum(peer_of(side))].ended = true;
        host_pair.complete(side, .{ .id = id, .result = .closed });
    }

    /// Ends the accept or the receive of datagrams that `target` names. A target that already
    /// ended names nothing, and the host does nothing.
    fn cancel(host_pair: *Pair, side: Side, target: host.OperationId) void {
        if (side == .server) {
            if (host_pair.accept) |accept| {
                if (accept == target) {
                    host_pair.accept = null;
                    return host_pair.complete(side, .{ .id = target, .result = .canceled });
                }
            }
        }
        const receive = host_pair.datagram_receives[@intFromEnum(side)] orelse return;
        if (receive != target) return;
        host_pair.datagram_receives[@intFromEnum(side)] = null;
        host_pair.complete(side, .{ .id = target, .result = .canceled });
    }

    /// Carries one datagram to the peer of `side`, which reads it during `complete` alone. A peer
    /// with no receive in flight loses it.
    fn carry(host_pair: *Pair, side: Side, id: host.OperationId, bytes: []const u8, ecn: server.Ecn) void {
        const peer = peer_of(side);
        if (host_pair.datagram_receives[@intFromEnum(peer)]) |receive| {
            const datagram = host_pair.datagram[0..bytes.len];
            @memcpy(datagram, bytes);
            host_pair.complete(peer, .{ .id = receive, .more = true, .result = .{ .datagram = .{ .bytes = datagram, .from = address_of(side), .ecn = ecn } } });
        }
        host_pair.complete(side, .{ .id = id, .result = .{ .datagram_sent = @intCast(bytes.len) } });
    }

    /// Gives the receive of `side` the bytes on their way to it, or their end.
    fn deliver(host_pair: *Pair, side: Side) void {
        const pipe = &host_pair.pipes[@intFromEnum(side)];
        const receive = pipe.receive orelse return;
        if (pipe.len == 0 and !pipe.ended) return;
        const buffer = receive.kind.receive.buffer;
        const count = @min(pipe.len, buffer.len);
        @memcpy(buffer[0..count], pipe.bytes[0..count]);
        @memmove(pipe.bytes[0 .. pipe.len - count], pipe.bytes[count..pipe.len]);
        pipe.len -= count;
        pipe.receive = null;
        // A read of 0 bytes means that the peer closed its side.
        host_pair.complete(side, .{ .id = receive.id, .result = .{ .received = @intCast(count) } });
    }

    /// One round: a turn of each object that has not stopped, each operation that the turn wrote,
    /// and the bytes on their way. When no completion came and neither object has work, the
    /// clock moves to the earliest instant that a turn named (decision 159, rule 5).
    pub fn round(host_pair: *Pair) !void {
        var operations: [operations_len]host.Operation = undefined;
        host_pair.completed = false;
        host_pair.waits = @splat(.none);
        if (!pair_server.stopped()) {
            const turned = pair_server.turn(host_pair.now_ns, &operations);
            for (operations[0..turned.operations]) |operation| host_pair.perform(.server, operation);
            host_pair.waits[@intFromEnum(Side.server)] = turned.wait;
        }
        if (!pair_client.stopped()) {
            const turned = pair_client.turn(host_pair.now_ns, &operations);
            for (operations[0..turned.operations]) |operation| host_pair.perform(.client, operation);
            host_pair.waits[@intFromEnum(Side.client)] = turned.wait;
        }
        host_pair.deliver(.server);
        host_pair.deliver(.client);
        if (host_pair.completed) return;
        const at_ns = earliest(&host_pair.waits) orelse return;
        host_pair.now_ns = @max(host_pair.now_ns, at_ns);
    }

    /// Runs rounds until neither object has work, and stays at that round's instant. The next turn
    /// then has no deadline due, and reads the engine's events only if something asked for it.
    pub fn settle(host_pair: *Pair) !void {
        for (0..rounds_max) |_| {
            const now_ns = host_pair.now_ns;
            try host_pair.round();
            if (host_pair.completed) continue;
            host_pair.now_ns = now_ns;
            return;
        }
        return error.RoundsExhausted;
    }

    /// Runs rounds until `ended()` holds.
    pub fn run_until(host_pair: *Pair, comptime ended: fn () bool) !void {
        for (0..rounds_max) |_| {
            if (ended()) return;
            try host_pair.round();
        }
        return error.RoundsExhausted;
    }
};

/// The earliest instant that `waits` names, or null when one asks for a turn at once or none
/// names an instant.
fn earliest(waits: []const host.Wait) ?u64 {
    var at_ns: ?u64 = null;
    for (waits) |wait| {
        switch (wait) {
            .now => return null,
            .none => {},
            .at_ns => |named| at_ns = @min(at_ns orelse named, named),
        }
    }
    return at_ns;
}

/// The program's handler: it counts each exchange that ended, keeps the protocol of the
/// connection, and cancels `dropped` from `on_finished` when the test names one.
const Handler = struct {
    exchanges: [fixture.requests_max]fixture.Exchange = @splat(.{}),
    requested: u32 = 0,
    finished: u32 = 0,
    connected: ?client.Protocol = null,
    dropped: ?client.RequestId = null,

    /// Hands the client one request, with `body` as its whole body.
    pub fn request(program: *Handler, method: []const u8, path: []const u8, body: []const u8) !client.RequestId {
        const exchange = &program.exchanges[program.requested];
        exchange.request = .{ .method = method, .path = path, .body = body };
        exchange.response = .{ .body = &exchange.body };
        const id = try pair_client.request(&exchange.request, &exchange.response);
        program.requested += 1;
        return id;
    }

    pub fn on_finished(program: *Handler, running: *PairClient, _: client.Finished) void {
        assert(running == &pair_client);
        program.finished += 1;
        const dropped = program.dropped orelse return;
        program.dropped = null;
        running.cancel(dropped, pair.now_ns);
    }

    pub fn on_connected(program: *Handler, _: *PairClient, connected: client.Connected) void {
        program.connected = connected.protocol;
    }
};

/// The instant of each `init`: the test identity's Unix seconds, and the host's instant, which a
/// first turn does not repeat.
pub const started: server.Timestamp = .{ .unix_seconds = fixture.now_seconds, .monotonic_ns = started_ns };
const started_ns: u64 = 7_000_000_000;
pub const second_ns: u64 = 1_000_000_000;

/// Starts the server over TLS with the test identity, and the client of `protocols`, at
/// `started`. The host opened the listener, the server's UDP socket and the client's UDP socket
/// of IPv4.
pub fn start(protocols: client.Protocols) !void {
    counters = @splat(.{});
    router = .{};
    waiting = .none;
    row = null;
    next_calls = 0;
    greeted = null;
    pair = .{ .now_ns = started.monotonic_ns };
    handler = .{};
    try pair_server.init(&.{
        .identity = .{ .chain = testdata.chain_pem, .key = testdata.key_pem },
        .engine = .{ .cpu_features = .none(), .tls_buffer = &server_support.tls_buffer },
        .crypto = counters[@intFromEnum(Side.server)].crypto(),
        .now = started,
        .sockets = .{ .datagram = .{} },
    }, &router, &context);
    // Decision 175: the client's draws come from the context in its pool's TLS values.
    var pool = fixture.pool_config(protocols, true);
    pool.tls.?.crypto = counters[@intFromEnum(Side.client)].crypto();
    try pair_client.init(&.{
        .destination = fixture.loopback(fixture.https_port),
        .pool = pool,
        .now = started,
        .datagram = .{ .ipv4 = .{} },
    }, &handler);
}

/// Stops the client and then the server, as a host does: each `shutdown`, then rounds until
/// `stopped()` holds, then `deinit`.
pub fn stop() !void {
    pair_client.shutdown();
    try pair.run_until(client_stopped);
    pair_client.deinit();
    pair_server.shutdown();
    try pair.run_until(server_stopped);
    pair_server.deinit();
}

fn client_stopped() bool {
    return pair_client.stopped();
}

fn server_stopped() bool {
    return pair_server.stopped();
}

pub fn each_exchange_ended() bool {
    return handler.finished == handler.requested;
}

pub fn one_exchange_ended() bool {
    return handler.finished == 1;
}

pub fn connection_taken() bool {
    return handler.connected != null;
}
