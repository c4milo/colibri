//! The tests of `.attached` on real sockets (decision 205, design §8 step 151): a server and a client run
//! on one Rotor reactor beside other work of the program. Decision 150 ruling 7 lets them bind loopback.
const std = @import("std");
const rotor = @import("rotor");
const client = @import("client");
const server = @import("server");
const testdata = @import("testdata");
const constants = @import("constants.zig");
const client_loop = @import("client_loop.zig");
const client_tcp = @import("client_tcp.zig");
const server_module = @import("server.zig");
const client_module = @import("client.zig");
const support = @import("test_support.zig");
const client_support = @import("client_test_support.zig");

const testing = std.testing;
const Reactor = rotor.Reactor(rotor.Loop);

/// More connections than one turn steps, so each side takes several turns to serve them all.
const connections_left = 8;
const connections = constants.limits.sockets_per_turn_max + connections_left;
const Server = server_module.Server(.{ .tcp_connections = connections, .quic_connections = 0, .reactor = .attached });
const Client = client_module.Client(.{ .quic = false, .tcp_connections = connections, .requests = connections, .reactor = .attached });

/// The operations of both objects, and one of the test's own.
const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + Client.operations_max + 1 } };

/// The shares of the objects' group, and of the other work's, which gets four times theirs.
const object_shares = 200;
const other_shares = 800;
/// The wait of each tick, long after any answer on loopback, and below the time a test takes at most.
const wait_ns_max = rotor.constants.ns_per_s;
/// A short time beside `wait_ns_max`: how long an idle tick waits, and how soon a silent peer ends.
const short_ns = short_ms * rotor.constants.ns_per_ms;
const short_ms = 50;
const test_waits_max = 4;
/// More ticks than an object takes to end its work.
const settle_ticks = 16;
const test_ns_max = test_waits_max * rotor.constants.ns_per_s;

/// The tests' reactor and objects, outside any stack frame. One test runs at a time. Test-only.
var memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
var test_server: Server align(@alignOf(Server)) = undefined;
var test_client: Client align(@alignOf(Client)) = undefined;
var tls_buffer: [server.Config.tls_buffer_len(1)]u8 = undefined;
var handler: Handler align(@alignOf(Handler)) = .{};
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};

const response_buffer_bytes = 64;
const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/", answer },
        .{ .get, "/forward", forward },
        .{ .get, "/wait", Wait },
    },
};
const Router = server.Router(void, routes, .{ .requests = connections, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });

fn answer(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.end();
}

/// Makes a request of the client, which runs on the same reactor. No event of the client's comes
/// first, so only the call brings its turn.
fn forward(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try handler.request("/");
    try response.end();
}

/// Holds its response until the program wakes it.
const Wait = struct {
    pub const State = struct {};
    var waiting: server.RequestHandle align(@alignOf(server.RequestHandle)) = .none;
    var ready: bool align(@alignOf(bool)) = false;
    /// The longest the router waits with no wake: long after the test ends.
    const wait_ns = wait_seconds * rotor.constants.ns_per_s;
    const wait_seconds = 60;

    pub fn on_request(_: *void, ctx: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
        waiting = ctx.handle();
        response.set_timer(wait_ns);
    }

    pub fn next(_: *void, _: *server.RequestContext, _: *State, response: *server.Response) !void {
        if (ready) try response.end();
    }

    fn holds(_: void) bool {
        return waiting != server.RequestHandle.none;
    }

    fn wake() !void {
        ready = true;
        try testing.expect(test_server.wake(waiting));
    }
};

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// The program's side of the client: the exchanges, and how each one ended.
const Handler = struct {
    requests: [connections]client.Request = undefined,
    responses: [connections]client.Response = undefined,
    requested: usize = 0,
    answered: usize = 0,
    failed: usize = 0,

    fn request(self: *Handler, path: []const u8) !void {
        const index = self.requested % connections;
        self.requests[index] = .{ .method = "GET", .path = path };
        self.responses[index] = .{};
        _ = try test_client.request(&self.requests[index], &self.responses[index]);
        self.requested += 1;
    }

    pub fn on_finished(self: *Handler, _: *Client, finished: client.Finished) void {
        const response = finished.response;
        if (response.result == .response and response.status == .ok) self.answered += 1 else self.failed += 1;
    }

    fn ended(self: *const Handler) bool {
        return self.answered + self.failed == self.requested;
    }
};

const plain_pool: client.Config = .{ .cpu_features = .none(), .authority = "localhost", .protocols = .{ .h3 = false, .h2 = false } };
const plain_engine: server.Config = .{ .cpu_features = .none() };

/// Makes the reactor and its group, and ticks it once, so its clock has a reading.
fn start_reactor() !rotor.SchedulingGroup {
    handler = .{};
    router = .{};
    Wait.waiting = .none;
    Wait.ready = false;
    try reactor.init(&memory, &reactor_options);
    errdefer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(object_shares);
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    return group;
}

fn start_server(group: rotor.SchedulingGroup, engine: server.Config) !void {
    try test_server.init(&.{ .loop = reactor.shared(), .group = group, .unix_seconds = testdata.now_seconds, .crypto = support.crypto(), .engine = engine }, &router, &context);
}

fn start_client(group: rotor.SchedulingGroup, pool: client.Config, port: u16) !void {
    try test_client.init(&.{ .loop = reactor.shared(), .group = group, .destination = client_support.loopback(port), .pool = pool, .unix_seconds = testdata.now_seconds }, &handler);
}

/// Ticks the reactor until `done(context)` holds. No event of an object comes back to the program.
fn tick_until(done_context: anytype, comptime done: fn (@TypeOf(done_context)) bool) !void {
    const start_ns = reactor.now_ns();
    while (reactor.now_ns() - start_ns < test_ns_max) {
        if (done(done_context)) return;
        try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    }
    return error.Stuck;
}

fn tick_until_ended() !void {
    try tick_until(@as(*const Handler, &handler), Handler.ended);
}

/// Ticks until neither side asks for a turn at once, so only a call or an event brings the next one.
fn settle() !void {
    for (0..settle_ticks) |_| try testing.expectEqual(0, try reactor.tick(&events, 0));
}

/// Ticks until the route `/wait` holds a request.
fn tick_until_it_waits() !void {
    try tick_until({}, Wait.holds);
    try settle();
}

/// Stops `object`, a pointer to a server or a client, and ends it, after which the reactor holds
/// nothing of it.
fn stop(object: anytype) !void {
    try settle();
    object.shutdown();
    try tick_until(object, stopped_of(@TypeOf(object)));
    // A call on a stopped object queues a turn, which names its memory.
    object.shutdown();
    try testing.expect(!object.stopped());
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    try testing.expect(object.stopped());
    object.deinit();
}

fn stopped_of(comptime Pointer: type) fn (Pointer) bool {
    return struct {
        fn stopped(object: Pointer) bool {
            return object.stopped();
        }
    }.stopped;
}

test "decision 205: a server and a client serve more connections than a turn steps, on one reactor" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    // The second round comes from calls between two ticks, on connections that are idle.
    for (0..2) |_| {
        try settle();
        for (0..connections) |_| try handler.request("/");
        try tick_until_ended();
    }
    try testing.expectEqual(2 * connections, handler.answered);
    // Each connection of the pool is open, so each side had more sockets than a turn steps.
    for (&test_client.sockets, &test_server.sockets) |*ours, *theirs| try testing.expect(ours.live and theirs.live);
    try stop(&test_client);
    try stop(&test_server);
    // Each object left the reactor, and a second pair joins it.
    try testing.expectEqual(0, reactor.tasks_queued());
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    try handler.request("/");
    try tick_until_ended();
    try testing.expectEqual(2 * connections + 1, handler.answered);
    try stop(&test_server);
    try stop(&test_client);
}

test "decision 205: a route of one object makes a request of another on the same reactor" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    try handler.request("/forward");
    try tick_until_ended();
    try testing.expectEqual(2, handler.requested);
    try testing.expectEqual(2, handler.answered);
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: an attached server and client speak h2 over TLS" {
    const group = try start_reactor();
    defer reactor.deinit();
    try test_server.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .identity = .{ .chain = testdata.chain_pem, .key = testdata.key_pem },
        .unix_seconds = testdata.now_seconds,
        .crypto = support.crypto(),
        .engine = .{ .cpu_features = .none(), .tls_buffer = &tls_buffer },
    }, &router, &context);
    var pool = client_support.pool_config(.{ .h3 = false, .h11 = false }, true);
    pool.timeouts.connect_ns = rotor.constants.ns_per_s;
    try start_client(group, pool, test_server.port());
    try handler.request("/");
    try tick_until_ended();
    try testing.expectEqual(1, handler.answered);
    try stop(&test_client);
    try stop(&test_server);
    try testing.expect(std.mem.allEqual(u8, &test_server.identity.key.private_key, 0));
}

test "decision 205: a deadline of the object ends the wait of a tick" {
    const group = try start_reactor();
    defer reactor.deinit();
    var engine = plain_engine;
    engine.timeouts.first_request_ns = short_ns;
    try start_server(group, engine);
    // A peer that connects and sends nothing, so no event of a socket comes before the deadline.
    const address = rotor.Address.ipv4(.{ 127, 0, 0, 1 }, test_server.port());
    const peer = try rotor.sync.open_socket(.ipv4);
    defer rotor.sync.close_now(peer);
    const connect_data = 7;
    try testing.expectEqual(1, reactor.submit(&.{rotor.Operation.connect(connect_data, peer, &address)}, &.{}));
    const start_ns = reactor.now_ns();
    // The program's own operation names no record, so its event comes back to the program.
    var connected: u32 = 0;
    while (reactor.now_ns() - start_ns < test_ns_max) {
        const count = try reactor.tick(&events, wait_ns_max);
        for (events[0..count]) |event| try testing.expectEqual(connect_data, event.user_data);
        connected += count;
        if (connected == 1 and !test_server.sockets[0].live and reactor.now_ns() - start_ns >= short_ns) break;
    } else return error.Stuck;
    // The tick's own wait is a second, and the deadline is far under it.
    try testing.expect(reactor.now_ns() - start_ns < wait_ns_max / 2);
    try stop(&test_server);
}

test "decision 205: a server that shuts down closes its listener while a request waits" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    try handler.request("/wait");
    try tick_until_it_waits();
    const listener = test_server.host.descriptor_of(Server.listener);
    test_server.shutdown();
    try settle();
    // getsockname(2) fails with EBADF, which Rotor reports as unexpected.
    try testing.expectError(error.Unexpected, rotor.sync.local_address(listener));
    try Wait.wake();
    try tick_until_ended();
    try testing.expectEqual(1, handler.answered);
    try stop(&test_client);
    try stop(&test_server);
}

/// Work of the program that always has more to do: a task that schedules itself again. As many of
/// them as a tick starts leave no unit of its budget unused.
const Busy = struct {
    task: rotor.Task = .init(Busy, "task", on_run),
    group: rotor.SchedulingGroup,

    var runs: usize align(@alignOf(usize)) = 0;
    var ended: bool align(@alignOf(bool)) = false;

    fn on_run(self: *Busy) void {
        runs += 1;
        if (!ended) reactor.schedule_in(self.group, &self.task) catch unreachable;
    }
};

test "decision 205: the objects go on while other work of the reactor never ends" {
    const group = try start_reactor();
    defer reactor.deinit();
    Busy.runs = 0;
    Busy.ended = false;
    const other = try reactor.reserve_scheduling_group(other_shares);
    var busy: [rotor.constants.tasks_per_tick_max]Busy = @splat(.{ .group = other });
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    for (&busy) |*work| try reactor.schedule_in(other, &work.task);
    // The first round opens the connections, and in the second one each request finds an idle one.
    for (0..connections) |_| try handler.request("/");
    try tick_until_ended();
    try settle();
    for (0..connections) |_| try handler.request("/");
    const runs_before = Busy.runs;
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    // The client's turn wrote a send for each socket that it stepped, and the group has to send a unit for
    // each. So the whole next tick goes to the other work, although the server has a turn queued.
    try testing.expectEqual(busy.len - 1, Busy.runs - runs_before);
    test_server.host.ask_turn();
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    try testing.expectEqual(2 * busy.len - 1, Busy.runs - runs_before);
    try testing.expect(test_server.host.has_turn_left());
    try tick_until_ended();
    try testing.expectEqual(2 * connections, handler.answered);
    // A turn that steps sockets with nothing to do starts no operation. It leaves the sockets past its
    // bound, so it pays the most all the same, and the whole next tick goes to the other work.
    try settle();
    test_client.pending = .initFull();
    test_client.host.ask_turn();
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    const runs_after_turn = Busy.runs;
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    try testing.expect(test_client.host.has_turn_left());
    try testing.expectEqual(busy.len, Busy.runs - runs_after_turn);
    Busy.ended = true;
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: a wake between two ticks answers a request that waits" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    try handler.request("/wait");
    try tick_until_it_waits();
    try testing.expect(!handler.ended());
    try Wait.wake();
    try tick_until_ended();
    try testing.expectEqual(1, handler.answered);
    // The handle names no open request now, so the call leaves nothing for a turn.
    try settle();
    try testing.expect(!test_server.wake(Wait.waiting));
    try testing.expect(!test_server.host.has_turn_left());
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: objects with nothing to do let the program's tick wait" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    // The connection of the first request stays open, so each side has a deadline far away.
    try handler.request("/");
    try tick_until_ended();
    // The turn that called the handler ran inside the program's tick, so it asks for no other one.
    try testing.expect(test_client.host.wait != .now);
    try settle();
    const start_ns = reactor.now_ns();
    try testing.expectEqual(0, try reactor.tick(&events, short_ns));
    try testing.expect(reactor.now_ns() - start_ns >= short_ns);
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: a read of the pool's events past the turn's last one waits for the next turn" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    for (0..connections) |_| try handler.request("/");
    // The first event asks for a connection, and the turn has no other one left.
    test_client.undrained = false;
    test_client.events_left = 1;
    client_loop.drain(&test_client, reactor.now_ns());
    try testing.expect(test_client.sockets[0].live);
    try testing.expect(test_client.undrained);
    // The next turn starts with a full count of events, whatever the last one left.
    test_client.events_left = 0;
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    try testing.expect(!test_client.undrained);
    try tick_until_ended();
    try testing.expectEqual(connections, handler.answered);
    // A step with no event left leaves its socket to the next turn.
    try settle();
    test_client.events_left = 0;
    client_tcp.step(&test_client, 0, reactor.now_ns());
    try testing.expect(test_client.pending.isSet(0));
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: a cancel between two ticks counts from the reactor's instant" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_server(group, plain_engine);
    try start_client(group, plain_pool, test_server.port());
    var response: client.Response = .{};
    const request: client.Request = .{ .method = "GET", .path = "/wait" };
    const id = try test_client.request(&request, &response);
    try tick_until_it_waits();
    // The last ticks gave the client no turn, so its last instant is an earlier one.
    try testing.expect(test_client.latest_ns < reactor.now_ns());
    try testing.expect(!test_client.host.has_turn_left());
    test_client.cancel(id);
    // The end of the request can leave bytes to send, so the next tick takes a turn.
    try testing.expect(test_client.host.has_turn_left());
    try testing.expectEqual(reactor.now_ns(), test_client.latest_ns);
    // The canceled request ends with no call of the handler, and the next one gets its answer.
    try handler.request("/");
    try tick_until_ended();
    try testing.expectEqual(1, handler.answered);
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: a new destination between two ticks brings a turn, which can open to it" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start_client(group, plain_pool, client_support.https_port);
    try settle();
    try testing.expect(!test_client.host.has_turn_left());
    const destination = client_support.loopback(client_support.https_port);
    test_client.set_destination(&destination);
    try testing.expect(test_client.host.has_turn_left());
    try stop(&test_client);
}

test "decision 205: init refuses a reactor whose clock has no reading" {
    try reactor.init(&memory, &reactor_options);
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(object_shares);
    try testing.expectError(error.LoopNotTicked, start_server(group, plain_engine));
    try testing.expectError(error.LoopNotTicked, start_client(group, plain_pool, client_support.https_port));
}

/// A poller that bounds no wait, which takes a place on the reactor.
const Idle = struct {
    poller: rotor.Poller = .init(Idle, "poller", on_poll),

    fn on_poll(_: *Idle) rotor.WaitLimit {
        return .none;
    }
};

test "decision 205: init on a reactor with no place for a poller keeps no socket and no key" {
    const group = try start_reactor();
    defer reactor.deinit();
    var idle: [rotor.constants.pollers_max]Idle = @splat(.{});
    for (&idle) |*held| try reactor.add_poller(&held.poller);
    try testing.expectError(error.PollersFull, start_client(group, plain_pool, client_support.https_port));
    try testing.expectError(error.PollersFull, test_server.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .identity = .{ .chain = testdata.chain_pem, .key = testdata.key_pem },
        .unix_seconds = testdata.now_seconds,
        .crypto = support.crypto(),
        .engine = .{ .cpu_features = .none(), .tls_buffer = &tls_buffer },
    }, &router, &context));
    try testing.expect(!test_server.host.open(Server.listener));
    try testing.expect(std.mem.allEqual(u8, &test_server.identity.key.private_key, 0));
    for (&idle) |*held| reactor.remove_poller(&held.poller);
}
