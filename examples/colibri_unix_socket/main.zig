//! Example: HTTP/2 over Unix sockets. The program listens on two sockets of its own, `orders` and
//! `billing`, and one `colibri.Server` serves the connections of both (decision 209). A route reads
//! which socket its client connected to, so a client cannot say that it is another one.
//!
//! The run goes in this order:
//! 1. The program makes a reactor, and listens on a Unix socket for each service.
//! 2. The server joins the reactor with `.host = null`, so it binds no address of its own.
//! 3. A client for each service connects with `unix_path`, and sends a GET.
//! 4. The program accepts each connection, and gives it to the server with `add_connection` and the
//!    index of its listener.
//! 5. The route answers with the name of the service that the listener belongs to.
//! 6. The clients shut down. `has_connection` tells the program when the server closed each socket, so a
//!    program that allows each listener one connection knows when to accept the next.
//! 7. The program calls `shutdown` on the server, ticks until `stopped()` holds, and calls `deinit`.
//!
//! Run it with `zig build example-colibri_unix_socket`, or every example with `zig build examples`.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const colibri = @import("colibri");
const server = colibri.server;
const client = colibri.client;
const stdx = @import("stdx");
const platform = stdx.platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The program's listeners. The index of a name is the number of its connections.
const services = [_][]const u8{ "orders", "billing" };

const Server = colibri.Server(.{ .tcp_connections = services.len, .quic_connections = 0, .reactor = .attached });
const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1, .reactor = .attached });
var socket_server: Server align(@alignOf(Server)) = undefined;
var clients: [services.len]Client align(@alignOf(Client)) = undefined;

/// The program's reactor. Its loop holds every operation of the objects and an accept for each
/// listener.
const Reactor = rotor.Reactor(rotor.Loop);
const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + services.len * (Client.operations_max + 1) } };
var reactor_memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
const shares = 1000;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/name", name },
    },
};
const Router = server.Router(void, routes, .{ .requests = services.len, .response_buffer_bytes = 256, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = undefined;
var router_context: void = {};

/// RFC 9110 §15.3.1: 200 (OK), and §15.6.1: 500 (Internal Server Error).
const ok: client.Status = .ok;
const internal_server_error: server.Status = .internal_server_error;

const backlog = 4;
/// The longest wait of one tick, and the time that the run may take.
const tick_wait_ns_max = 100 * std.time.ns_per_ms;
const run_ns_max = 10 * std.time.ns_per_s;

/// The Unix socket of each service. A path has a random part, so two runs do not share one.
const Listeners = struct {
    paths: [services.len][path_bytes_max]u8 = undefined,
    path_lens: [services.len]usize = undefined,
    sockets: [services.len]rotor.Descriptor = undefined,

    const path_bytes_max = 64;

    fn open(self: *Listeners, io: std.Io) !void {
        var random: [8]u8 = undefined;
        io.random(&random);
        for (services, 0..) |service, index| {
            const text = try std.fmt.bufPrint(&self.paths[index], "/tmp/colibri-{x}-{s}.sock", .{ &random, service });
            self.path_lens[index] = text.len;
            const address: rotor.UnixAddress = try .init(text);
            self.sockets[index] = try rotor.sync.listen_unix(&address, .{ .backlog = backlog });
        }
    }

    fn path(self: *const Listeners, index: usize) []const u8 {
        return self.paths[index][0..self.path_lens[index]];
    }

    fn close(self: *const Listeners, io: std.Io) !void {
        for (self.sockets, 0..) |socket, index| {
            rotor.sync.close_now(socket);
            try std.Io.Dir.deleteFileAbsolute(io, self.path(index));
        }
    }
};
var listeners: Listeners align(@alignOf(Listeners)) = .{};

/// What the program keeps for each client's request. The client calls `on_finished` when it ends.
const Exchange = struct {
    request: client.Request = .{ .method = "GET", .path = "/name" },
    response: client.Response = .{},
    body: [64]u8 = undefined,
    finished: bool = false,

    pub fn on_finished(self: *Exchange, _: *Client, _: client.Finished) void {
        self.finished = true;
    }
};
/// The connection of each service, for `has_connection`.
var connections: [services.len]?colibri.AddedConnection align(@alignOf(?colibri.AddedConnection)) = @splat(null);
var exchanges: [services.len]Exchange align(@alignOf(Exchange)) = @splat(.{});

pub fn main(init: std.process.Init) !void {
    try reactor.init(&reactor_memory, &reactor_options);
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(shares);
    // The clock of a reactor has no reading before its first tick, and each `init` needs one.
    _ = try reactor.tick(&events, 0);
    try listeners.open(init.io);

    const cpu_features: platform.CpuFeatures = .detect();
    // Cleartext judges no date, so the example names a fixed second in place of a reading of the
    // system's clock.
    const unix_seconds = 1_800_000_000;
    router.init();
    try socket_server.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .host = null,
        .unix_seconds = unix_seconds,
        .engine = .{ .cpu_features = cpu_features },
    }, &router, &router_context);
    for (&clients, &exchanges, 0..) |*socket_client, *exchange, index| {
        try socket_client.init(&.{
            .loop = reactor.shared(),
            .group = group,
            .unix_path = listeners.path(index),
            .pool = .{ .cpu_features = cpu_features, .authority = "localhost", .protocols = .{ .h11 = false, .h3 = false } },
            .unix_seconds = unix_seconds,
        }, exchange);
        exchange.response.body = &exchange.body;
        _ = try socket_client.request(&exchange.request, &exchange.response);
        const submitted = reactor.submit(&.{rotor.Operation.accept(index, listeners.sockets[index])}, &.{});
        // The reactor's options count one accept for each listener.
        assert(submitted == 1);
    }

    const start_ns = reactor.now_ns();
    while (!all_finished()) try tick(start_ns);
    for (&clients) |*socket_client| socket_client.shutdown();
    while (!all_left()) try tick(start_ns);
    socket_server.shutdown();
    while (!all_stopped()) try tick(start_ns);
    for (&clients) |*socket_client| socket_client.deinit();
    socket_server.deinit();
    try listeners.close(init.io);

    for (&exchanges, services) |*exchange, service| {
        if (exchange.response.result != .response or exchange.response.status != ok) return error.ResponseWrong;
        if (!std.mem.eql(u8, service, exchange.response.body_received())) return error.ResponseWrong;
    }
    std.debug.print("colibri_unix_socket: {d} services answered over h2, each on a Unix socket of its own\n", .{services.len});
}

/// One tick of the program's reactor. Only the events of the program's accepts come back from it.
fn tick(start_ns: u64) !void {
    if (reactor.now_ns() - start_ns > run_ns_max) return error.RunTooLong;
    const count = try reactor.tick(&events, tick_wait_ns_max);
    for (events[0..count]) |event| {
        const socket: rotor.Descriptor = @intCast(try event.outcome());
        // On an error the socket stays the program's, which closes it.
        errdefer rotor.sync.close_now(socket);
        connections[event.user_data] = try socket_server.add_connection(socket, event.user_data);
    }
}

fn all_finished() bool {
    for (&exchanges) |*exchange| if (!exchange.finished) return false;
    return true;
}

/// Whether the server closed the socket of each client that left.
fn all_left() bool {
    for (connections) |added| if (socket_server.has_connection(added.?)) return false;
    return true;
}

fn all_stopped() bool {
    for (&clients) |*socket_client| if (!socket_client.stopped()) return false;
    return socket_server.stopped();
}

/// Answers with the service whose socket the request came through.
fn name(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const index = ctx.connection_user_data() orelse return error.NoService;
    const service = services[@intCast(index)];
    try response.header("content-type", "text/plain");
    try response.body().writeAll(service);
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}
