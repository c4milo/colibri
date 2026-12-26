//! Example: a program hosts a `colibri.Server` and a `colibri.Client` on its own loop. Each
//! object is `.hosted` (decision 159): it does no I/O and reads no clock. Each turn, an object
//! writes the operations that it needs into the program's storage, and the program gives back one
//! completion for each.
//!
//! The program here is the host of both objects at once. It joins them over `link.zig`, in
//! memory: a connect of the client meets the accept of the server, and the bytes of each send go
//! to the receive of the other object. A real program does the same operations on its own sockets
//! and its own loop, such as libxev, `std.Io` or Rotor. docs/usage.md shows how.
//!
//! The run goes in this order:
//! 1. The program starts the server with the test identity and the router, and the client with
//!    the server's destination and a pool over TLS. Both hold the program's one `stdx.crypto`
//!    context: its CPU features, and the operating system's entropy (decision 175).
//! 2. The program hands the client two GETs, and turns both objects until each exchange ended.
//!    ALPN selects h2. The host names the client's address when it completes the accept, and the
//!    route reads it (decision 200).
//! 3. A third GET asks for `/report`, whose route waits for something of the program, such as a
//!    row of a database. The route keeps the request's `server.RequestHandle` and sets a timer,
//!    which holds the response. The program puts the row where the route reads it and calls
//!    `wake`, and the route's `next` answers (decision 199).
//! 4. The program changes the server's ticket key between two calls. The tickets that the server
//!    already sent still resume, because the server keeps the key before it.
//! 5. The program calls `shutdown` on the client and turns it until `stopped()`, then does the
//!    same for the server, and calls each `deinit`.
//!
//! The rules of the host (decision 159): it calls `turn` and `complete` on one thread, never from
//! inside the handler, and calls `turn` again at the instant that its `Wait` names.
//!
//! Run it with `zig build example-colibri_hosted`, or every example with `zig build examples`.
const std = @import("std");
const assert = std.debug.assert;
const colibri = @import("colibri");
const server = colibri.server;
const client = colibri.client;
const tls = colibri.tls;
const stdx = @import("stdx");
const platform = stdx.platform;
const identity = @import("identity");
const link_module = @import("harness").link;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Side = link_module.Side;
const sides = std.enums.values(Side).len;

/// A server of one TCP connection and no QUIC, and a client of one TCP connection and three
/// requests. The host opened no UDP socket, so neither speaks h3.
const Server = colibri.Server(.{ .tcp_connections = 1, .quic_connections = 0, .reactor = .hosted });
const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = requests_max, .reactor = .hosted });
var hosted_server: Server align(@alignOf(Server)) = undefined;
/// Space for the TLS session of the server's one TCP connection (decision 167).
var tls_buffer: [server.Config.tls_buffer_len(1)]u8 = undefined;
var hosted_client: Client align(@alignOf(Client)) = undefined;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .get, "/report", Report },
    },
};
const Router = server.Router(void, routes, .{ .requests = requests_max, .response_buffer_bytes = 256, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = undefined;
var router_context: void = {};

/// The link between the two objects, and the host's state.
var link: link_module.Link align(@alignOf(link_module.Link)) = undefined;
var hosted: Host align(@alignOf(Host)) = .{};
var exchanges: Exchanges align(@alignOf(Exchanges)) = .{};

/// A random source over the operating system's entropy, which every TLS session of the program
/// draws from (decision 175). Each draw calls `io.randomSecure`, which is thread-safe, keeps no
/// state that a fork copies, and has no weaker fallback. A draw that fails halts the program, so
/// no session runs on bytes the system did not give.
const SecureRandom = struct {
    io: std.Io,

    fn fill(pointer: *anyopaque, bytes: []u8) void {
        const self: *SecureRandom = @ptrCast(@alignCast(pointer));
        self.io.randomSecure(bytes) catch |err| std.debug.panic("no entropy: {t}", .{err});
    }

    fn random(self: *SecureRandom) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

/// The origin the client names, the root it trusts for it, and the server's address, which no
/// socket uses.
const origin = "localhost";
const anchors = [_]tls.Anchor{.{ .subject = identity.root_name, .spki = identity.root_spki }};
const loopback = [_]u8{ 127, 0, 0, 1 };
const server_addresses = [_]client.Address{.init(&loopback, 0)};
/// The address of the client's socket, which accept(2) gives a real host.
const client_address = server.Address.init(&loopback, client_port);
const client_port: u16 = 50_000;
/// The port of an "https" origin (RFC 9110 §4.2.2).
const https_port: u16 = 443;

const greeting = "hello from a hosted colibri\n";
const row = "a row of the program's database\n";
/// The bodies of the responses, in the order of the requests.
const bodies_expected = [requests_max][]const u8{ greeting, greeting, row };
/// RFC 9110 §15.3.1: 200 (OK), and §15.6.1: 500 (Internal Server Error).
const ok: client.Status = .ok;
const internal_server_error: server.Status = .internal_server_error;

/// The requests of the run, which all run at once.
const requests_max = 3;
/// The longest `/report` waits for its row, in nanoseconds: 5 s.
const report_wait_ns: u64 = 5_000_000_000;

/// The turns of the run, at most, and the space of each turn.
const rounds_max = 4096;
/// The longest the program waits on the loop, in nanoseconds: 100 ms. In memory each byte arrives
/// within a round, so a turn that names a later instant waits for a deadline and for no byte, and
/// the run stalled. The program then fails with `error.Stalled`, and does not ask Rotor for a wait
/// longer than one tick takes (https://github.com/c4milo/colibri/issues/158).
const wait_ns_max: u64 = 100_000_000;
const operations_len = Server.operations_max + Server.sockets_max + Client.operations_max + Client.sockets_max;

pub fn main(init: std.process.Init) !void {
    try link.init();
    defer link.deinit();
    // The random source of every TLS session: the operating system's entropy.
    var secure: SecureRandom = .{ .io = init.io };
    // The CPU features the program detects once, for the codecs (decision 169) and for TLS.
    const cpu_features: platform.CpuFeatures = .detect();
    // PSTATE.DIT on this thread, where the core has FEAT_DIT. stdx then states the thread's
    // timing to chapulin. Elsewhere the call changes nothing.
    _ = platform.set_data_independent_timing(cpu_features, true);
    // The program's one context, which the server and the client's TLS value hold (decision 175).
    const crypto = stdx.crypto.init(cpu_features, secure.random());
    router.init();
    try hosted_server.init(&.{
        .identity = .{ .chain = identity.chain_pem, .key = identity.key_pem },
        .crypto = crypto,
        .now = .{ .unix_seconds = identity.now_seconds, .monotonic_ns = link.now_ns(.server) },
        .engine = .{ .tls_buffer = &tls_buffer, .cpu_features = cpu_features },
    }, &router, &router_context);
    try hosted_client.init(&.{
        .destination = .{ .addresses = &server_addresses, .port = https_port },
        .pool = .{
            .cpu_features = cpu_features,
            .authority = origin,
            .protocols = .{ .h3 = false },
            .tls = .{ .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = origin } }, .crypto = crypto },
        },
        .now = .{ .unix_seconds = identity.now_seconds, .monotonic_ns = link.now_ns(.client) },
    }, &exchanges);
    for (&exchanges.requests, &exchanges.responses, &exchanges.bodies) |*request, *response, *body| {
        response.* = .{ .body = body };
        _ = try hosted_client.request(request, response);
    }
    try run_until(report_waits);
    // The row came, so the program wakes the request that waits for it.
    report.row = row;
    if (!hosted_server.wake(report.waiting)) return error.RequestEnded;
    try run_until(each_exchange_ended);
    if (exchanges.protocol != .h2) return error.ProtocolWrong;
    const greeted_client = greeted orelse return error.AddressMissing;
    if (!greeted_client.eql(&client_address)) return error.AddressWrong;
    for (&exchanges.responses, bodies_expected) |*response, body| {
        if (response.result != .response or response.status != ok) return error.ResponseWrong;
        if (!std.mem.eql(u8, body, response.body_received())) return error.ResponseWrong;
    }
    // A server that runs for weeks changes its ticket key between two calls (decision 161 as
    // amended). The tickets sealed under the current key still resume until the next change.
    var next_ticket_key: [tls.constants.protocol.server_key_len]u8 = undefined;
    crypto.random.bytes(&next_ticket_key);
    hosted_server.set_ticket_key(&next_ticket_key);
    std.crypto.secureZero(u8, &next_ticket_key);
    hosted_client.shutdown();
    try run_until(client_stopped);
    hosted_client.deinit();
    hosted_server.shutdown();
    try run_until(server_stopped);
    hosted_server.deinit();
    std.debug.print("colibri_hosted: three GETs over h2 between a hosted client and a hosted server, one of which waited\n", .{});
}

/// What the program keeps for its exchanges, and what its handler records.
const Exchanges = struct {
    requests: [requests_max]client.Request = .{
        .{ .method = "GET", .path = "/greeting" },
        .{ .method = "GET", .path = "/greeting" },
        .{ .method = "GET", .path = "/report" },
    },
    responses: [requests_max]client.Response = undefined,
    bodies: [requests_max][64]u8 = undefined,
    finished: u32 = 0,
    protocol: ?client.Protocol = null,

    /// `turn` calls it for each exchange that ended.
    pub fn on_finished(self: *Exchanges, _: *Client, _: client.Finished) void {
        self.finished += 1;
    }

    pub fn on_connected(self: *Exchanges, _: *Client, connected: client.Connected) void {
        self.protocol = connected.protocol;
    }
};

fn each_exchange_ended() bool {
    return exchanges.finished == exchanges.responses.len;
}

fn report_waits() bool {
    return report.waiting != server.RequestHandle.none;
}

fn client_stopped() bool {
    return hosted_client.stopped();
}

fn server_stopped() bool {
    return hosted_server.stopped();
}

/// Turns both objects until `ended()` holds. A round's turns can make it hold with no completion
/// left to come, so the program checks it again before it waits on the loop
/// (https://github.com/c4milo/colibri/issues/158).
fn run_until(comptime ended: fn () bool) !void {
    for (0..rounds_max) |_| {
        if (ended()) return;
        const waits = try hosted.round() orelse continue;
        if (ended()) return;
        try hosted.wait(&waits);
    }
    return error.RoundsExhausted;
}

/// One side's TCP socket: the receive and the send in flight, and whether the peer closed.
const Socket = struct {
    receive: ?colibri.Operation = null,
    send: ?colibri.Operation = null,
    ended: bool = false,
};

/// The program's host of both objects.
const Host = struct {
    sockets: [sides]Socket = @splat(.{}),
    /// The server's accept in flight.
    accept: ?colibri.OperationId = null,
    /// A completion came in this round.
    completed: bool = false,

    /// One round: a turn of each object that has not stopped, each operation that the turn
    /// wrote, then the bytes on the link. Returns what each turn waits for, or null when a
    /// completion came or bytes wait on the link, so the next round starts at once.
    fn round(self: *Host) !?[sides]colibri.Wait {
        var operations: [operations_len]colibri.Operation = undefined;
        var waits: [sides]colibri.Wait = @splat(.none);
        self.completed = false;
        if (!hosted_server.stopped()) {
            const turned = hosted_server.turn(link.now_ns(.server), &operations);
            for (operations[0..turned.operations]) |operation| try self.perform(.server, operation);
            waits[@intFromEnum(Side.server)] = turned.wait;
        }
        if (!hosted_client.stopped()) {
            const turned = hosted_client.turn(link.now_ns(.client), &operations);
            for (operations[0..turned.operations]) |operation| try self.perform(.client, operation);
            waits[@intFromEnum(Side.client)] = turned.wait;
        }
        for (std.enums.values(Side)) |side| try self.deliver(side);
        if (self.completed or link.pending()) return null;
        return waits;
    }

    /// Gives `side` one completion at the instant of its loop.
    fn complete(self: *Host, side: Side, completion: colibri.Completion) void {
        self.completed = true;
        switch (side) {
            .client => hosted_client.complete(&completion, link.now_ns(.client)),
            .server => hosted_server.complete(&completion, link.now_ns(.server)),
        }
    }

    /// Does one operation that a turn of `side` wrote.
    fn perform(self: *Host, side: Side, operation: colibri.Operation) !void {
        const socket = &self.sockets[@intFromEnum(side)];
        switch (operation.kind) {
            .accept => self.accept = operation.id,
            .connect => self.connect(operation.id),
            .receive => socket.receive = operation,
            .send => {
                socket.send = operation;
                try self.send(side);
            },
            .shutdown_send => self.shutdown_send(side, operation.id),
            .close => self.close(side, operation.id),
            .cancel => |named| self.cancel(side, named.target),
            // The host opened no UDP socket, so no object writes a datagram.
            .receive_datagram, .send_datagram => unreachable,
        }
    }

    /// Joins the client's connect and the server's accept.
    fn connect(self: *Host, id: colibri.OperationId) void {
        const accept = self.accept orelse return self.complete(.client, .{ .id = id, .result = .{ .failed = .refused } });
        self.accept = null;
        self.sockets = @splat(.{});
        self.complete(.server, .{ .id = accept, .result = .{ .accepted_from = client_address } });
        self.complete(.client, .{ .id = id, .result = .connected });
    }

    /// Puts the bytes of the send of `side` on the link, as many as the peer's queue takes. A
    /// send that finds no space waits for the next round.
    fn send(self: *Host, side: Side) !void {
        const socket = &self.sockets[@intFromEnum(side)];
        const operation = socket.send orelse return;
        const bytes = operation.kind.send.bytes;
        const space = link_module.queue_len_max - link.queue_lens[@intFromEnum(side.other())];
        const count = @min(bytes.len, space);
        if (count == 0) return;
        try link.send(side, bytes[0..count]);
        socket.send = null;
        self.complete(side, .{ .id = operation.id, .result = .{ .sent = @intCast(count) } });
    }

    /// Closes the write side of the socket of `side`: its peer reads the end of the bytes, and
    /// its own receive goes on (RFC 9112 §9.6).
    fn shutdown_send(self: *Host, side: Side, id: colibri.OperationId) void {
        self.sockets[@intFromEnum(side.other())].ended = true;
        self.complete(side, .{ .id = id, .result = .shut_down });
    }

    /// Closes the socket of `side`: its receive, and a send that waits for space on the link, end
    /// first (decision 159, rule 1). Its peer then reads the end of the bytes.
    fn close(self: *Host, side: Side, id: colibri.OperationId) void {
        const socket = &self.sockets[@intFromEnum(side)];
        if (socket.receive) |receive| {
            socket.receive = null;
            self.complete(side, .{ .id = receive.id, .result = .canceled });
        }
        if (socket.send) |held| {
            socket.send = null;
            self.complete(side, .{ .id = held.id, .result = .canceled });
        }
        self.sockets[@intFromEnum(side.other())].ended = true;
        self.complete(side, .{ .id = id, .result = .closed });
    }

    /// Ends the server's accept, which `shutdown` cancels. A target that ended names nothing.
    fn cancel(self: *Host, side: Side, target: colibri.OperationId) void {
        const accept = self.accept orelse return;
        if (side != .server or accept != target) return;
        self.accept = null;
        self.complete(.server, .{ .id = target, .result = .canceled });
    }

    /// Gives the receive of `side` the bytes on the link, or their end, and retries its send.
    fn deliver(self: *Host, side: Side) !void {
        try self.send(side);
        const socket = &self.sockets[@intFromEnum(side)];
        const receive = socket.receive orelse return;
        const input = try link.receive(side);
        if (input.len == 0 and !socket.ended) return;
        const buffer = receive.kind.receive.buffer;
        const count = @min(input.len, buffer.len);
        @memcpy(buffer[0..count], input[0..count]);
        link.consume(side, count);
        socket.receive = null;
        // A read of 0 bytes means that the peer closed its side.
        self.complete(side, .{ .id = receive.id, .result = .{ .received = @intCast(count) } });
    }

    /// Waits on the loop until the earliest instant that a turn named. Both loops run on this
    /// thread, so the time passes for both objects.
    fn wait(self: *Host, waits: []const colibri.Wait) !void {
        _ = self;
        var wait_ns: ?u64 = null;
        for (waits, std.enums.values(Side)) |named, side| {
            switch (named) {
                .now => return,
                .none => {},
                .at_ns => |at_ns| wait_ns = @min(wait_ns orelse std.math.maxInt(u64), at_ns -| link.now_ns(side)),
            }
        }
        // Each object waits for a completion that only the other object can cause. A wait past
        // `wait_ns_max` waits for a deadline alone.
        const soonest_ns = wait_ns orelse return error.Stalled;
        if (soonest_ns > wait_ns_max) return error.Stalled;
        try link.wait(.server, soonest_ns);
    }
};

/// What the program and the route of `/report` share: the request that waits, and its row.
const Shared = struct {
    waiting: server.RequestHandle = .none,
    row: ?[]const u8 = null,
};
var report: Shared align(@alignOf(Shared)) = .{};

/// Answers a GET of `/report` once the program has the row.
const Report = struct {
    pub const State = struct {};

    pub fn on_request(_: *void, ctx: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
        report.waiting = ctx.handle();
        // The timer holds the response, and bounds the wait.
        response.set_timer(report_wait_ns);
    }

    /// Runs once the head was read, and again after each `wake`.
    pub fn next(_: *void, _: *server.RequestContext, _: *State, response: *server.Response) !void {
        const found = report.row orelse return;
        try response.body().writeAll(found);
        try response.end();
    }

    /// The row did not come in time.
    pub fn on_timer(_: *void, _: *server.RequestContext, _: *State, response: *server.Response) !void {
        response.status = .gateway_timeout;
        try response.end();
    }
};

/// The address of the client that `/greeting` answered last.
var greeted: ?server.Address align(@alignOf(?server.Address)) = null;

/// Answers a GET of `/greeting`.
fn greet(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    greeted = ctx.client_address();
    try response.header("content-type", "text/plain");
    try response.body().writeAll(greeting);
    try response.end();
}

/// Answers 500 when a route's function fails.
fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}
