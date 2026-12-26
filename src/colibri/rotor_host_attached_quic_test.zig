//! The tests of `.attached` over QUIC (decision 205, design §8 step 152): a `colibri.Server` that serves
//! h3 alone and a `colibri.Client` run on one Rotor reactor, on the thread of the test. Decision 150
//! ruling 7 lets these tests bind loopback.
const std = @import("std");
const builtin = @import("builtin");
const rotor = @import("rotor");
const client = @import("client");
const server = @import("server");
const testdata = @import("testdata");
const constants = @import("constants.zig");
const server_module = @import("server.zig");
const client_module = @import("client.zig");
const support = @import("test_support.zig");
const client_support = @import("client_test_support.zig");

const testing = std.testing;
const Reactor = rotor.Reactor(rotor.Loop);

/// More requests than one half of a turn has events for.
const requests = client.constants.limits.connection_requests_max;
const Server = server_module.Server(.{ .tcp_connections = 0, .quic_connections = 1, .reactor = .attached });
const Client = client_module.Client(.{ .tcp_connections = 1, .requests = requests, .connection_requests = requests, .reactor = .attached });

/// A server that answers over TCP and over QUIC on one port.
const BothServer = server_module.Server(.{ .tcp_connections = 1, .quic_connections = 1, .reactor = .attached });

const h3_alone: client.Protocols = .{ .prefer = .quic, .h2 = false, .h11 = false };
const h2_alone: client.Protocols = .{ .h3 = false, .h11 = false };

const reactor_options: Reactor.Options = .{ .loop = .{ .operations = BothServer.operations_max + Client.operations_max } };
/// The shares of the server's group, of the client's, and of the other work's.
const server_shares = 200;
const client_shares = 800;
const other_shares = 800;
/// The shares of a group that waits for many ticks once it is in debt.
const starved_shares = 1;
const wait_ns_max = rotor.constants.ns_per_s;
const test_waits = 8;
const test_ns_max = test_waits * wait_ns_max;
/// More ticks than an object takes to end the work of its last event.
const settle_ticks = 16;

var memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
var test_server: Server align(@alignOf(Server)) = undefined;
var both_server: BothServer align(@alignOf(BothServer)) = undefined;
var tls_buffer: [server.Config.tls_buffer_len(1)]u8 = undefined;
var test_client: Client align(@alignOf(Client)) = undefined;
var handler: Handler align(@alignOf(Handler)) = .{};
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};

const routes = .{ .error_handler = on_error, .routes = .{.{ .get, "/", answer }} };
const response_buffer_bytes = 64;
const Router = server.Router(void, routes, .{ .requests = requests, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });

/// The routes that ran, and those that ran outside a task: in the event of a datagram.
var answers: usize align(@alignOf(usize)) = 0;
var answers_outside_turn: usize align(@alignOf(usize)) = 0;

fn answer(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    answers += 1;
    if (reactor.task_budget_left() == 0) answers_outside_turn += 1;
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// The program's side of the client: the exchanges, and how each one ended.
const Handler = struct {
    const request: client.Request = .{ .method = "GET", .path = "/" };
    responses: [requests]client.Response = @splat(.{}),
    requested: usize = 0,
    answered: usize = 0,
    failed: usize = 0,

    fn send(self: *Handler, count: usize) !void {
        for (0..count) |_| {
            const response = &self.responses[self.requested % requests];
            response.* = .{};
            _ = try test_client.request(&request, response);
            self.requested += 1;
        }
    }

    pub fn on_finished(self: *Handler, _: *Client, finished: client.Finished) void {
        const response = finished.response;
        if (response.result == .response and response.status == .ok) self.answered += 1 else self.failed += 1;
    }
};

fn tick_until_answered() !void {
    const start_ns = reactor.now_ns();
    while (reactor.now_ns() - start_ns < test_ns_max) {
        if (handler.answered + handler.failed == handler.requested) break;
        try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    } else return error.Stuck;
    try testing.expectEqual(handler.requested, handler.answered);
    for (0..settle_ticks) |_| try testing.expectEqual(0, try reactor.tick(&events, 0));
}

/// Ticks until datagrams wait at the server and no more of them come: the client may send its requests
/// in several datagrams, and each host decides how many of them one tick brings.
fn tick_until_all_wait() !void {
    const start_ns = reactor.now_ns();
    var waiting: usize = 0;
    var ticks_same: usize = 0;
    while (waiting == 0 or ticks_same < settle_ticks) {
        if (reactor.now_ns() - start_ns > test_ns_max) return error.Stuck;
        try testing.expectEqual(0, try reactor.tick(&events, 0));
        ticks_same = if (test_server.host.waiting.len == waiting) ticks_same + 1 else 0;
        waiting = test_server.host.waiting.len;
    }
}

fn stop(object: anytype) !void {
    object.shutdown();
    const start_ns = reactor.now_ns();
    while (reactor.now_ns() - start_ns < test_ns_max) {
        if (object.stopped()) return object.deinit();
        try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    }
    return error.Stuck;
}

/// Makes the reactor, and ticks it once, so its clock has a reading.
fn start_reactor() !void {
    try reactor.init(&memory, &reactor_options);
    errdefer reactor.deinit();
    try testing.expectEqual(0, try reactor.tick(&events, 0));
}

fn start_server(object: anytype, group: rotor.SchedulingGroup) !void {
    router = .{};
    answers = 0;
    answers_outside_turn = 0;
    try object.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .identity = .{ .chain = testdata.chain_pem, .key = testdata.key_pem },
        .unix_seconds = testdata.now_seconds,
        .crypto = support.crypto(),
        .engine = .{ .cpu_features = .none(), .tls_buffer = &tls_buffer },
    }, &router, &context);
}

/// Starts a client that speaks `protocols` with the server on `port`.
fn start_client(group: rotor.SchedulingGroup, protocols: client.Protocols, port: u16) !void {
    handler = .{};
    const pool = client_support.pool_config(protocols, true);
    try test_client.init(&.{ .loop = reactor.shared(), .group = group, .destination = client_support.loopback(port), .pool = pool, .unix_seconds = testdata.now_seconds }, &handler);
}

/// Starts a server for h3 alone and a client that speaks nothing else, in a group each.
fn start_pair(server_group: rotor.SchedulingGroup, client_group: rotor.SchedulingGroup) !void {
    try start_server(&test_server, server_group);
    try start_client(client_group, h3_alone, test_server.port());
}

/// Work of the program that costs its group as much as a task can.
const Costly = struct {
    task: rotor.Task = .init(Costly, "task", on_run),

    fn on_run(_: *Costly) void {
        reactor.charge_task(rotor.constants.task_charge_max - 1);
    }
};

/// Work of the program that always has more to do.
const Busy = struct {
    task: rotor.Task = .init(Busy, "task", on_run),
    group: rotor.SchedulingGroup,
    var ended: bool align(@alignOf(bool)) = false;

    fn on_run(self: *Busy) void {
        if (!ended) reactor.schedule_in(self.group, &self.task) catch unreachable;
    }

    /// Starts as many as a tick runs, each in `group`.
    fn start_all(works: *[rotor.constants.tasks_per_tick_max]Busy, group: rotor.SchedulingGroup) !void {
        ended = false;
        works.* = @splat(.{ .group = group });
        for (works) |*work| try reactor.schedule_in(group, &work.task);
    }
};

test "decision 205: a server for h3 alone answers a client on the same reactor, and a second pair joins it" {
    try start_reactor();
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(server_shares);
    for (0..2) |_| {
        try start_pair(group, group);
        try testing.expect(test_server.port() != 0);
        try testing.expect(test_server.host.open(Server.datagram) and !test_server.host.open(Server.listener));
        try handler.send(1);
        try tick_until_answered();
        try handler.send(requests);
        try tick_until_answered();
        try testing.expectEqual(requests + 1, answers);
        try testing.expectEqual(0, answers_outside_turn);
        try stop(&test_client);
        const udp_socket = test_server.host.descriptor_of(Server.datagram);
        try stop(&test_server);
        // getsockname(2) on a closed descriptor fails with EBADF, which Rotor reports as unexpected.
        try testing.expectError(error.Unexpected, rotor.sync.local_address(udp_socket));
        // The reactor holds none of the server's buffers, so the group takes them again.
        const datagrams = &test_server.host.udp;
        try reactor.provide_datagram_buffers(datagrams.buffer_group, datagrams.group_memory(), 1, constants.limits.udp_receive_buffer_len, .{});
        reactor.release_buffers(datagrams.buffer_group);
    }
}

test "decision 205: datagrams wait for a turn, which handles a part of their requests" {
    try start_reactor();
    defer reactor.deinit();
    const server_group = try reactor.reserve_scheduling_group(server_shares);
    const client_group = try reactor.reserve_scheduling_group(client_shares);
    const other = try reactor.reserve_scheduling_group(other_shares);
    try start_pair(server_group, client_group);
    try handler.send(1);
    try tick_until_answered();
    var busy: [rotor.constants.tasks_per_tick_max]Busy = undefined;
    try Busy.start_all(&busy, other);
    // The server's group is in debt, so it waits while the other work runs.
    reactor.set_scheduling_group_shares(server_group, starved_shares);
    var costly: [4]Costly = @splat(.{});
    for (&costly) |*work| try reactor.schedule_in(server_group, &work.task);
    while (reactor.is_scheduled(&costly[costly.len - 1].task)) try testing.expectEqual(0, try reactor.tick(&events, 0));
    const answers_before = answers;
    try handler.send(requests);
    try tick_until_all_wait();
    try testing.expectEqual(answers_before, answers);
    // The requests bring more events than a turn handles, and the engine keeps the rest.
    _ = test_server.host.take_datagrams(constants.limits.events_per_half_turn_max);
    try testing.expectEqual(0, test_server.events_left);
    try testing.expect(test_server.undrained);
    try testing.expect(answers - answers_before <= constants.limits.events_per_half_turn_max);
    try testing.expect(answers > answers_before);
    reactor.set_scheduling_group_shares(server_group, server_shares);
    try tick_until_answered();
    Busy.ended = true;
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: a client's turn reads a part of the responses that its datagrams bring" {
    try start_reactor();
    defer reactor.deinit();
    const server_group = try reactor.reserve_scheduling_group(client_shares);
    const client_group = try reactor.reserve_scheduling_group(starved_shares);
    const other = try reactor.reserve_scheduling_group(other_shares);
    try start_pair(server_group, client_group);
    try handler.send(1);
    try tick_until_answered();
    var busy: [rotor.constants.tasks_per_tick_max]Busy = undefined;
    try Busy.start_all(&busy, other);
    // The client's turn sends the requests, and the task behind it puts the group in debt.
    try handler.send(requests);
    var costly: Costly = .{};
    try reactor.schedule_in(client_group, &costly.task);
    const start_ns = reactor.now_ns();
    // The server lets the client open the last stream once it has received from it again (RFC 9000 §4.6).
    while (answers < handler.requested - 1) {
        if (reactor.now_ns() - start_ns > test_ns_max) return error.Stuck;
        try testing.expectEqual(0, try reactor.tick(&events, 0));
    }
    for (0..settle_ticks) |_| try testing.expectEqual(0, try reactor.tick(&events, 0));
    try testing.expectEqual(1, handler.answered);
    // One datagram holds more responses than these events, and each response is one event.
    const events_max = 5;
    try testing.expectEqual(1, test_client.host.take_datagrams(events_max));
    try testing.expectEqual(0, test_client.events_left);
    try testing.expectEqual(1 + events_max, handler.answered);
    Busy.ended = true;
    try tick_until_answered();
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: a server on one port answers over TCP and over QUIC" {
    try start_reactor();
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(server_shares);
    try start_server(&both_server, group);
    for ([_]client.Protocols{ h3_alone, h2_alone }) |protocols| {
        try start_client(group, protocols, both_server.port());
        try handler.send(1);
        try tick_until_answered();
        try stop(&test_client);
    }
    try testing.expectEqual(2, answers);
    try stop(&both_server);
}

test "decision 205: a turn takes a part of the datagrams, and asks for a turn that takes the rest" {
    // Linux reads the datagrams of one send into one buffer, and other systems read one in each buffer.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try start_reactor();
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(server_shares);
    try start_server(&test_server, group);
    const peer = try rotor.sync.open_datagram(.ipv4, null, .{});
    defer rotor.sync.close_now(peer);
    // No QUIC packet is this short, so the server drops each one (RFC 9000 §5.2).
    const left = 7;
    const datagrams: [constants.limits.datagrams_per_turn_max + left]u8 = @splat(0);
    const to: rotor.datagram.Outbound = .{ .peer = .ipv4(.{ 127, 0, 0, 1 }, test_server.port()), .local = undefined, .segment_bytes = 1, .ecn = .not_ect, .flags = .{ .peer = true } };
    try testing.expectEqual(1, reactor.submit(&.{rotor.Operation.send_to(0, peer, &datagrams, &to)}, &.{}));
    var left_after_turn: usize = 0;
    for (0..settle_ticks) |_| {
        _ = try reactor.tick(&events, 0);
        if (test_server.host.waiting.len > 0) left_after_turn = test_server.host.waiting.len;
    }
    try testing.expectEqual(left, left_after_turn);
    try testing.expectEqual(0, test_server.host.waiting.len);
    try stop(&test_server);
}

test "decision 205: a full reactor loses the datagrams of a send, and QUIC sends them again" {
    try start_reactor();
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(server_shares);
    try start_pair(group, group);
    try handler.send(1);
    try tick_until_answered();
    // Timers of the program take every place that is left.
    var timers: [reactor_options.loop.operations]rotor.Handle = undefined;
    var timers_len: usize = 0;
    while (reactor.submit(&.{rotor.Operation.timer(0, test_ns_max, 0)}, timers[timers_len..][0..1]) == 1) timers_len += 1;
    try handler.send(1);
    for (0..settle_ticks) |_| try testing.expectEqual(0, try reactor.tick(&events, 0));
    try testing.expectEqual(1, answers);
    for (timers[0..timers_len]) |timer| reactor.cancel(timer);
    var ended: usize = 0;
    for (0..settle_ticks) |_| ended += try reactor.tick(&events, 0);
    try testing.expectEqual(timers_len, ended);
    try tick_until_answered();
    // Each send, the refused one too, gave its record back.
    try testing.expectEqual(0, test_client.host.udp.outbound_used.count());
    try stop(&test_client);
    try stop(&test_server);
}

test "decision 205: init on a reactor with no buffer group left keeps no socket and no poller" {
    try start_reactor();
    defer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(server_shares);
    for (0..rotor.constants.buffer_groups_max) |_| _ = try reactor.reserve_buffer_group();
    try testing.expectError(error.BufferGroupsFull, start_pair(group, group));
    try testing.expect(!test_server.host.open(Server.datagram));
    try testing.expectError(error.BufferGroupsFull, start_client(group, h3_alone, client_support.https_port));
    try testing.expect(!test_client.host.open(Client.datagram_ipv4) and !test_client.host.open(Client.datagram_ipv6));
    // A client that opens no UDP socket needs no buffer group.
    try start_client(group, h2_alone, client_support.https_port);
    try stop(&test_client);
}
