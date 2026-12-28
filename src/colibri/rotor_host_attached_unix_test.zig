//! The tests of Unix sockets on `.attached` (decision 209, design §8 step 163): a program accepts on two
//! listeners of its own and gives each connection to the server, and a client connects to a path.
const std = @import("std");
const rotor = @import("rotor");
const client = @import("client");
const server = @import("server");
const testdata = @import("testdata");
const server_module = @import("server.zig");
const client_module = @import("client.zig");
const support = @import("test_support.zig");
const client_support = @import("client_test_support.zig");
const AddedConnection = @import("rotor_host_attached_added.zig").AddedConnection;

const testing = std.testing;
const Reactor = rotor.Reactor(rotor.Loop);

const listeners = 2;
const Server = server_module.Server(.{ .tcp_connections = listeners, .quic_connections = 0, .reactor = .attached });
const Client = client_module.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1, .reactor = .attached });
/// The operations of the objects, and an accept of the program's for each listener.
const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + listeners * Client.operations_max + listeners } };
const shares = 100;
const ticks_max = 1_000;
/// The wait of a tick, so a test that never ends fails in 10 s.
const tick_wait_ms_max = 10;
const tick_wait_ns_max = tick_wait_ms_max * rotor.constants.ns_per_ms;
const backlog = 4;
/// The program's number for the connection of the first listener. The second has the next one.
const first_number: u64 = 0;

var memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
var test_server: Server align(@alignOf(Server)) = undefined;
var test_clients: [listeners]Client align(@alignOf(Client)) = undefined;
var handlers: [listeners]Handler align(@alignOf(Handler)) = undefined;
var tls_buffer: [server.Config.tls_buffer_len(listeners)]u8 = undefined;

/// What the route read of each request.
const App = struct {
    numbers: [listeners]?u64 = @splat(null),
    calls: usize = 0,
    has_address: bool = false,
};
var app: App align(@alignOf(App)) = .{};

const response_buffer_bytes = 64;
const Router = server.Router(App, .{
    .error_handler = on_error,
    .routes = .{.{ .get, "/", answer }},
}, .{ .requests = listeners, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = .{};

fn answer(seen: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    seen.numbers[seen.calls % listeners] = ctx.connection_user_data();
    seen.calls += 1;
    if (ctx.client_address() != null) seen.has_address = true;
    try response.end();
}

fn on_error(_: *App, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// One exchange of a client, and how it ended.
const Handler = struct {
    request: client.Request = .{ .method = "GET", .path = "/" },
    response: client.Response = .{},
    answered: bool = false,
    failed: bool = false,

    pub fn on_finished(self: *Handler, _: *Client, finished: client.Finished) void {
        self.answered = finished.response.result == .response and finished.response.status == .ok;
        self.failed = !self.answered;
    }
};

/// The program's listeners, in a folder of the test's own, and the sockets that they took.
const Listeners = struct {
    folder: testing.TmpDir,
    paths: [listeners][path_bytes_max]u8,
    lens: [listeners]usize,
    descriptors: [listeners]rotor.Descriptor,
    taken: [listeners]?rotor.Descriptor,

    const path_bytes_max = 64;

    fn open(self: *Listeners) !void {
        self.folder = testing.tmpDir(.{});
        self.taken = @splat(null);
        for (0..listeners) |index| {
            const text = try std.fmt.bufPrint(&self.paths[index], ".zig-cache/tmp/{s}/{d}", .{ &self.folder.sub_path, index });
            self.lens[index] = text.len;
            const address = try rotor.UnixAddress.init(text);
            self.descriptors[index] = try rotor.sync.listen_unix(&address, .{ .backlog = backlog });
        }
    }

    fn path(self: *const Listeners, index: usize) []const u8 {
        return self.paths[index][0..self.lens[index]];
    }

    fn accept(self: *Listeners, index: usize) !void {
        try testing.expectEqual(1, reactor.submit(&.{rotor.Operation.accept(index, self.descriptors[index])}, &.{}));
    }

    fn close(self: *Listeners) void {
        for (self.descriptors) |descriptor| rotor.sync.close_now(descriptor);
        self.folder.cleanup();
    }

    /// Ticks the reactor until listener `index` took a socket, and returns it.
    fn take(self: *Listeners, index: usize) !rotor.Descriptor {
        for (0..ticks_max) |_| {
            if (self.taken[index]) |descriptor| {
                self.taken[index] = null;
                return descriptor;
            }
            try self.tick();
        }
        return error.Stuck;
    }

    /// Ticks the reactor once. The program's own accepts name no record, so their events come back to it.
    fn tick(self: *Listeners) !void {
        const count = try reactor.tick(&events, tick_wait_ns_max);
        for (events[0..count]) |event| self.taken[event.user_data] = @intCast(try event.outcome());
    }
};
var held: Listeners align(@alignOf(Listeners)) = undefined;

const plain_engine: server.Config = .{ .cpu_features = .none() };
const plain_pool: client.Config = .{ .cpu_features = .none(), .authority = "localhost", .protocols = .{ .h11 = false, .h3 = false } };

fn start() !rotor.SchedulingGroup {
    app = .{};
    router = .{};
    handlers = @splat(.{});
    try reactor.init(&memory, &reactor_options);
    errdefer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(shares);
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    try held.open();
    return group;
}

fn end() void {
    held.close();
    reactor.deinit();
}

fn start_server(group: rotor.SchedulingGroup, secure: bool) !void {
    var engine = plain_engine;
    if (secure) engine.tls_buffer = &tls_buffer;
    try test_server.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .host = null,
        .identity = if (secure) .{ .chain = testdata.chain_pem, .key = testdata.key_pem } else null,
        .unix_seconds = testdata.now_seconds,
        .crypto = support.crypto(),
        .engine = engine,
    }, &router, &app);
}

fn start_client(group: rotor.SchedulingGroup, index: usize, pool: client.Config, path: []const u8) !void {
    try test_clients[index].init(&.{ .loop = reactor.shared(), .group = group, .unix_path = path, .pool = pool, .unix_seconds = testdata.now_seconds }, &handlers[index]);
    _ = try test_clients[index].request(&handlers[index].request, &handlers[index].response);
}

fn tick_until_finished(index: usize) !void {
    for (0..ticks_max) |_| {
        if (handlers[index].answered or handlers[index].failed) return;
        try held.tick();
    }
    return error.Stuck;
}

fn stop(object: anytype) !void {
    object.shutdown();
    for (0..ticks_max) |_| {
        if (object.stopped()) return object.deinit();
        try held.tick();
    }
    return error.Stuck;
}

/// Starts client `index`, and gives the server the socket that its listener takes.
fn serve_one(group: rotor.SchedulingGroup, index: usize, pool: client.Config) !AddedConnection {
    try held.accept(index);
    try start_client(group, index, pool, held.path(index));
    const added = try test_server.add_connection(try held.take(index), first_number + index);
    try tick_until_finished(index);
    try testing.expect(handlers[index].answered);
    return added;
}

test "decision 209: a route reads the number of the listener that took its connection" {
    const group = try start();
    defer end();
    try start_server(group, false);
    const first = try serve_one(group, 0, plain_pool);
    const second = try serve_one(group, 1, plain_pool);
    try testing.expectEqualSlices(?u64, &.{ first_number, first_number + 1 }, &app.numbers);
    // A Unix socket has no IP address (decision 200).
    try testing.expect(!app.has_address);
    try testing.expect(test_server.has_connection(first) and test_server.has_connection(second));

    // Every place is taken, so the program keeps the socket and closes it.
    const refused = try rotor.sync.open_unix_socket();
    defer rotor.sync.close_now(refused);
    try testing.expectError(error.ConnectionsFull, test_server.add_connection(refused, 0));

    // The first client leaves, and its place goes to a new connection with a number of its own.
    try stop(&test_clients[0]);
    for (0..ticks_max) |_| {
        if (!test_server.has_connection(first)) break;
        try held.tick();
    } else return error.Stuck;
    handlers[0] = .{};
    const third = try serve_one(group, 0, plain_pool);
    try testing.expectEqual(first.index, third.index);
    try testing.expect(test_server.has_connection(third) and !test_server.has_connection(first));
    try stop(&test_clients[0]);
    try stop(&test_clients[1]);
    test_server.shutdown();
    try testing.expectError(error.ShutDown, test_server.add_connection(refused, 0));
    try stop(&test_server);
}

test "decision 209: a connection that the program adds runs TLS when the server has an identity" {
    const group = try start();
    defer end();
    try start_server(group, true);
    var pool = client_support.pool_config(.{ .h11 = false }, true);
    pool.timeouts.connect_ns = rotor.constants.ns_per_s;
    _ = try serve_one(group, 0, pool);
    try testing.expectEqual(first_number, app.numbers[0]);
    try stop(&test_clients[0]);
    try stop(&test_server);
}

test "decision 209: a server that also listens keeps the slot of its accept" {
    const group = try start();
    defer end();
    try test_server.init(&.{ .loop = reactor.shared(), .group = group, .unix_seconds = testdata.now_seconds, .crypto = support.crypto(), .engine = plain_engine }, &router, &app);
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    // The accept in flight has the first place, so the program's connection gets the second.
    const added = try serve_one(group, 1, plain_pool);
    try testing.expectEqual(1, added.index);
    try test_clients[0].init(&.{ .loop = reactor.shared(), .group = group, .destination = client_support.loopback(test_server.port()), .pool = plain_pool, .unix_seconds = testdata.now_seconds }, &handlers[0]);
    _ = try test_clients[0].request(&handlers[0].request, &handlers[0].response);
    try tick_until_finished(0);
    try testing.expect(handlers[0].answered);
    // A connection of the server's own listener has no number.
    try testing.expectEqualSlices(?u64, &.{ first_number + 1, null }, &app.numbers);
    try stop(&test_clients[0]);
    try stop(&test_clients[1]);
    try stop(&test_server);
}

test "decision 209: a client ends its request when no server has the path, and refuses a bad path" {
    const group = try start();
    defer end();
    var pool = plain_pool;
    pool.timeouts.connect_ns = rotor.constants.ns_per_s;
    try start_client(group, 0, pool, ".zig-cache/tmp/no-such-socket");
    try tick_until_finished(0);
    try testing.expect(handlers[0].failed);
    try stop(&test_clients[0]);
    for ([_][]const u8{ "", "a\x00b", &@as([rotor.constants.unix_path_bytes_max + 1]u8, @splat('p')) }) |path| {
        try testing.expectError(error.UnixPathInvalid, start_client(group, 0, pool, path));
    }
}
