//! The tests of `Response.handshake_alert` for an alert that the server sends (RFC 9846 §6), and of
//! `Response.tcp_connected`. Each test runs a pool over TCP and TLS. `pool_tls_test.zig` has the test
//! of an alert that the client sends.
const std = @import("std");
const tls_provider = @import("tls_provider");
const support = @import("../connection/connection_test_support.zig");
const tls_support = @import("../connection/connection_tls_test_support.zig");
const pool_links = @import("pool_links.zig");
const pool_module = @import("pool.zig");
const pool_support = @import("pool_test_support.zig");

const testing = std.testing;
const Exchange = support.Exchange;

/// The pool under test and its configuration, outside any stack frame. Test-only.
const Pool = pool_module.ConnectionPool(.{ .quic = false });
var pool: Pool align(@alignOf(Pool)) = undefined;
/// The most TCP connections of a test's pool.
const slots_max: u16 = 2;
var pool_memory: [Pool.memory_bytes(.{ .tcp_connections = slots_max })]u8 align(Pool.memory_alignment) = undefined;
var config: pool_module.Config align(@alignOf(pool_module.Config)) = undefined;

const https_port: u16 = 443;
/// An IPv4 host, its four bytes alike. No test opens a socket to it. Test-only.
const ipv4_len: usize = 4;
const host_octet: u8 = 0x7f;
const host: [ipv4_len]u8 = @splat(host_octet);
const addresses = [_]pool_module.Address{pool_module.Address.init(&host, 0)};

/// A server's fatal handshake_failure in a plaintext record (RFC 9846 §5.1, §6.2). A server sends it
/// when it has no key exchange in common with the client (§4.2.1).
const handshake_failure_record = "\x15\x03\x03\x00\x02\x02\x28";

/// A fatal alert with a description that no RFC names, in a plaintext record (RFC 9846 §5.1, §6).
const unnamed_description: u8 = 200;
const unnamed_alert_record = "\x15\x03\x03\x00\x02\x02\xc8";

/// What the server does at one `send` event, or for `refuses_connect`, at the `open` event.
const Server = enum { answers, alerts, closes, alerts_and_closes, sends_unnamed_alert, refuses_connect };

fn get() Exchange {
    return .{ .request = .{ .method = "GET", .path = "/" }, .response = .{} };
}

/// Prepares a pool of `tcp_connections` slots, whose client connects to localhost.
fn prepare(tcp_connections: u16) !void {
    try tls_support.prepare_server(&support.protocols_h2, false);
    config = .{ .cpu_features = .none(), .tls = tls_support.client_values("localhost"), .protocols = .{ .h3 = false }, .authority = support.authority, .tcp_connections = tcp_connections };
    try pool.init(pool_memory[0..Pool.memory_bytes(.{ .tcp_connections = tcp_connections })], &config, &.{ .addresses = &addresses, .port = https_port }, null);
}

/// Runs `exchange` until it ends, against a server that does one of `steps` at each `send` event.
fn run(exchange: *Exchange, steps: []const Server) !void {
    return run_refusing(exchange, steps, null);
}

/// `run`, with the connect of the `open` event at `refused_at` refused, counted from 0. Null refuses none.
fn run_refusing(exchange: *Exchange, steps: []const Server, refused_at: ?usize) !void {
    try tls_support.start_server();
    _ = try pool.request(&exchange.request, &exchange.response);
    var served: usize = 0;
    var opened: usize = 0;
    var connection = pool_support.connection_of(&pool, .tcp);
    // Bounded: each pass consumes bytes, reports an event, or ends the test.
    for (0..support.buffer_len + support.events_max) |_| {
        const received_event = receive_from_server(connection);
        if (served > 0 and steps[served - 1] == .alerts_and_closes) pool.transport_closed(connection);
        // A connection that is over takes no byte, and the pool reports the rest of its events without one.
        const reported = received_event orelse pool.receive(.none, support.now_ns).event;
        switch (reported orelse continue) {
            .open => |open| {
                connection = open.connection;
                try start_connection(if (opened == refused_at) .refuses_connect else steps[0], connection);
                opened += 1;
            },
            .send => |sender| {
                support.to_peer_len += pool.send_stream(sender, support.to_peer[support.to_peer_len..], support.now_ns);
                if (served == steps.len) continue;
                try serve(steps[served], sender);
                served += 1;
            },
            .finished => return,
            else => {},
        }
    }
    return error.TestUnexpectedResult;
}

/// Gives the pool the bytes that the server sent on `connection`, drops the ones it took, and returns
/// the event it reported.
fn receive_from_server(connection: pool_module.ConnectionHandle) ?pool_module.Event {
    const input: pool_module.Input = if (support.to_client_len > 0) .{ .stream = .{ .connection = connection, .bytes = support.to_client[0..support.to_client_len] } } else .none;
    const received = pool.receive(input, support.now_ns);
    @memmove(support.to_client[0 .. support.to_client_len - received.consumed], support.to_client[received.consumed..support.to_client_len]);
    support.to_client_len -= received.consumed;
    return received.event;
}

/// Starts the connection that the pool asked for, or reports a connect that `server` refuses.
fn start_connection(server: Server, connection: pool_module.ConnectionHandle) !void {
    if (server == .refuses_connect) return pool.transport_closed(connection);
    try pool.start_tcp(connection, support.now_seconds, null);
}

fn answer(record: []const u8) void {
    @memcpy(support.to_client[0..record.len], record);
    support.to_client_len = record.len;
}

fn serve(server: Server, connection: pool_module.ConnectionHandle) !void {
    switch (server) {
        .answers => try testing.expectEqual(false, tls_support.server_flight().?),
        .refuses_connect => unreachable,
        .alerts, .alerts_and_closes => answer(handshake_failure_record),
        .sends_unnamed_alert => answer(unnamed_alert_record),
        .closes => pool.transport_closed(connection),
    }
}

test "RFC 9846 §6.2: a request gets the alert that the server sent in the handshake, also when the server then closes" {
    for ([_]Server{ .alerts, .alerts_and_closes }) |server| {
        var exchange = get();
        try prepare(1);
        try run(&exchange, &.{server});
        try testing.expectEqual(.refused, exchange.response.result);
        const alert = exchange.response.handshake_alert.?;
        try testing.expectEqual(tls_provider.AlertReport.Origin.peer, alert.origin);
        try testing.expectEqual(tls_provider.Alert.handshake_failure, alert.description);
        try testing.expect(exchange.response.tcp_connected);
    }
}

test "RFC 9846 §6: a request gets a server's alert whose description has no name" {
    var exchange = get();
    try prepare(1);
    try run(&exchange, &.{.sends_unnamed_alert});
    try testing.expectEqual(.refused, exchange.response.result);
    const alert = exchange.response.handshake_alert.?;
    try testing.expectEqual(.peer, alert.origin);
    try testing.expectEqual(unnamed_description, @intFromEnum(alert.description));
    try testing.expectEqual(null, std.enums.tagName(tls_provider.Alert, alert.description));
}

test "a server that closes with no alert, or refuses the connect, gives the request none, also after a request that had one" {
    for ([_]Server{ .closes, .refuses_connect }) |server| {
        var exchange = get();
        try prepare(1);
        try run(&exchange, &.{.alerts});
        try testing.expect(exchange.response.handshake_alert != null);
        // The slot still holds the alert, but its attempt is over, so no later request gets it.
        try testing.expect(pool.tcp[0].handshake_alert != null);
        try testing.expectEqual(null, pool_links.attempt_alert(&pool));
        try testing.expectEqual(false, pool_links.attempt_connected(&pool));
        var later = get();
        try run(&later, &.{server});
        try testing.expectEqual(.refused, later.response.result);
        try testing.expectEqual(null, later.response.handshake_alert);
        // A server that closes accepted the connection first.
        try testing.expectEqual(server == .closes, later.response.tcp_connected);
    }
}

test "a request sent again reports the connect of its last attempt" {
    var exchange = get();
    try prepare(1);
    // The first connection takes the request and closes. The pool sends the GET again, and the
    // connect that follows is refused.
    try run_refusing(&exchange, &.{ .answers, .closes }, 1);
    try testing.expectEqual(.closed, exchange.response.result);
    try testing.expectEqual(false, exchange.response.tcp_connected);
}

test "tcp_connected is true when one of two connects succeeded" {
    for (0..slots_max) |refused_at| {
        var exchange = get();
        try prepare(slots_max);
        try run_refusing(&exchange, &.{.closes}, refused_at);
        try testing.expectEqual(.refused, exchange.response.result);
        try testing.expect(exchange.response.tcp_connected);
    }
}

test "a request whose connection closed gets the alert that ended the next connection's handshake" {
    var exchange = get();
    try prepare(1);
    try run(&exchange, &.{ .answers, .closes, .alerts });
    try testing.expectEqual(.closed, exchange.response.result);
    try testing.expectEqual(.handshake_failure, exchange.response.handshake_alert.?.description);
}

test "a request gets the alert of its second connection when the first ended with no alert" {
    var exchange = get();
    try prepare(slots_max);
    try run(&exchange, &.{ .closes, .alerts });
    try testing.expectEqual(.refused, exchange.response.result);
    try testing.expectEqual(null, pool.tcp[0].handshake_alert);
    try testing.expectEqual(.handshake_failure, exchange.response.handshake_alert.?.description);
}

test "a connection that starts again holds no alert of its last handshake" {
    support.connection.handshake_alert = .{ .description = .handshake_failure, .origin = .peer };
    try support.start_cleartext(.h2);
    try testing.expectEqual(null, support.connection.handshake_alert);
}
