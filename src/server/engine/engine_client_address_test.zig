//! The tests of a client's address (`engine_client_address.zig`, decision 200, design §8 step 145):
//! what `accept` got over TCP, and the last validated address over QUIC, as the engine and a
//! route's context give it.
const std = @import("std");
const quic = @import("quic");
const support = @import("engine_tcp_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");
const quic_support = @import("../quic/quic_test_support.zig");
const event = @import("../event.zig");
const Response = @import("../response/response.zig").Response;
const RequestContext = @import("../request_context.zig").RequestContext;
const Router = @import("../router/router.zig").Router;

const testing = std.testing;
const PeerAddress = quic.PeerAddress;
const engine = &support.engine;
const quic_engine = &quic_support.engine_support.engine;

/// Two IPv4 clients and an IPv6 one, each address its bytes alike, the last through an interface.
const first_client = PeerAddress.init(&@as([ipv4_len]u8, @splat(first_byte)), first_port);
const second_client = PeerAddress.init(&@as([ipv4_len]u8, @splat(second_byte)), second_port);
const ipv6_client: PeerAddress = address: {
    var held = PeerAddress.init(&@as([ipv6_len]u8, @splat(first_byte)), first_port);
    held.scope_id = interface;
    break :address held;
};
const ipv4_len = 4;
const ipv6_len = 16;
const first_byte: u8 = 0x0a;
const second_byte: u8 = 0x0b;
const first_port: u16 = 50_001;
const second_port: u16 = 50_002;
const interface: u32 = 3;
/// 0 is a number like each other one, such as the index of the first listener.
const first_user_data: u64 = 0;
const h11_get = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
/// The stream id of an h2 client's first request (RFC 9113 §5.1.1).
const first_stream: u32 = 1;

/// The address the route read last, and how often it ran.
const App = struct {
    calls: usize = 0,
    client: ?PeerAddress = null,
    user_data: ?u64 = null,
};

fn show(app: *App, ctx: *RequestContext, _: *const event.Request, response: *Response) !void {
    app.calls += 1;
    app.client = ctx.client_address();
    app.user_data = ctx.connection_user_data();
    try response.end();
}

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, _: *Response) void {}

const requests = 2;
const response_buffer_bytes = 256;
const TestRouter = Router(App, .{
    .error_handler = on_error,
    .routes = .{.{ .get, "/", show }},
}, .{ .requests = requests, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });

var router: TestRouter align(@alignOf(TestRouter)) = .{};
var seen_app: App align(@alignOf(App)) = .{};

fn take(reported: event.Event) void {
    _ = router.handle(&seen_app, engine, &reported);
}

fn take_quic(reported: event.Event) void {
    _ = router.handle(&seen_app, quic_engine, &reported);
}

fn start_routes() !void {
    try support.start(null, .{});
    support.program = take;
    router.init();
    seen_app = .{};
}

fn expect_address(expected: PeerAddress, actual: ?PeerAddress) !void {
    // The structs are equal field by field, the port and the interface too.
    try testing.expectEqual(expected, actual orelse return error.TestExpectedAddress);
}

test "decision 200: an h11 and an h2 connection each keep the address that accept got" {
    try start_routes();
    const h11 = engine.accept(.{ .tls = false, .client_address = first_client }, support.now_ns).?;
    const h2 = engine.accept(.{ .tls = false, .client_address = ipv6_client }, support.now_ns).?;
    try expect_address(first_client, engine.client_address(h11));
    try expect_address(ipv6_client, engine.client_address(h2));
    _ = support.give(h11, h11_get);
    try testing.expectEqual(1, seen_app.calls);
    try expect_address(first_client, seen_app.client);
    _ = support.give(h2, h2_support.client_preface);
    _ = support.give(h2, try h2_support.request_frame(first_stream, "/", true));
    try testing.expectEqual(2, seen_app.calls);
    try expect_address(ipv6_client, seen_app.client);
}

test "decision 200: a connection over TLS keeps the address that accept got" {
    try support.start(support.identity(), .{});
    const handle = engine.accept(.{ .client_address = second_client }, support.now_ns).?;
    try expect_address(second_client, engine.client_address(handle));
}

test "decision 200: a program that names no address, or one of no bytes, gives null" {
    try start_routes();
    const unnamed = engine.accept(.{ .tls = false }, support.now_ns).?;
    const empty = engine.accept(.{ .tls = false, .client_address = .{} }, support.now_ns).?;
    try testing.expectEqual(null, engine.client_address(empty));
    seen_app.client = first_client;
    _ = support.give(unnamed, h11_get);
    try testing.expectEqual(1, seen_app.calls);
    try testing.expectEqual(null, seen_app.client);
}

test "decision 200: an ended connection has no address, and the slot's next one does not take it" {
    try start_routes();
    const ended = engine.accept(.{ .tls = false, .client_address = first_client }, support.now_ns).?;
    engine.transport_closed(ended);
    support.collect();
    try testing.expectEqual(null, engine.client_address(ended));
    // Bounded: each slot is free, and the ended one is the last of them.
    for (0..support.tcp_slots) |_| {
        const later = engine.accept(.{ .tls = false }, support.now_ns).?;
        try testing.expectEqual(null, engine.client_address(later));
        if (later.slot == ended.slot) break;
    } else return error.TestExpectedSlot;
    // The handle still names the connection that ended, and not the slot's new one.
    try testing.expectEqual(null, engine.client_address(ended));
}

test "decision 209: a connection keeps the number that accept got, until it ends" {
    try start_routes();
    const first = engine.accept(.{ .tls = false, .user_data = first_user_data }, support.now_ns).?;
    const second = engine.accept(.{ .tls = false, .user_data = std.math.maxInt(u64) }, support.now_ns).?;
    try testing.expectEqual(first_user_data, engine.connection_user_data(first));
    try testing.expectEqual(std.math.maxInt(u64), engine.connection_user_data(second));
    _ = support.give(first, h11_get);
    try testing.expectEqual(1, seen_app.calls);
    try testing.expectEqual(first_user_data, seen_app.user_data);
    engine.transport_closed(first);
    support.collect();
    try testing.expectEqual(null, engine.connection_user_data(first));
    // Bounded: each slot but one is free, and the ended one is the last of them.
    for (0..support.tcp_slots) |_| {
        const later = engine.accept(.{ .tls = false }, support.now_ns).?;
        try testing.expectEqual(null, engine.connection_user_data(later));
        if (later.slot == first.slot) break;
    } else return error.TestExpectedSlot;
}

/// The handle of the one QUIC connection of the test, after its request `number`.
fn quic_handle(number: u64) event.ConnectionHandle {
    return quic_support.engine_support.id_of(number).connection;
}

test "decision 200: a route over h3 reads the address that the client's datagrams came from" {
    try quic_support.start_engine(null);
    try quic_support.connect();
    router.init();
    seen_app = .{};
    quic_support.seen_support.program = take_quic;
    defer quic_support.seen_support.program = null;
    _ = try quic_support.request("GET", "/", "");
    try quic_support.pump(quic_support.rounds_default);
    try testing.expectEqual(1, seen_app.calls);
    try expect_address(quic_support.client_address(), seen_app.client);
    // No `accept` starts a QUIC connection, so it has no number of the program's (decision 209).
    try testing.expectEqual(null, seen_app.user_data);
}

test "RFC 9000 §9.3.1: a client that moved keeps its old address until it answers at the new one" {
    try quic_support.start_engine(null);
    try quic_support.connect();
    const started = quic_support.client_address();
    const first = try quic_support.request("GET", "/", "");
    try quic_support.pump(quic_support.rounds_default);
    const handle = quic_handle(first.id);
    try expect_address(started, quic_engine.client_address(handle));
    // A request from another host arrives, and no PATH_RESPONSE came from there.
    quic_support.client_octets_now[0] +%= 1;
    const moved = quic_support.client_address();
    _ = try quic_support.request("GET", "/", "");
    try quic_support.deliver_unread();
    const path = &quic_support.served.transport.path;
    try testing.expect(path.address.eql(&moved) and !path.validated);
    try expect_address(started, quic_engine.client_address(handle));
    // The client answers the PATH_CHALLENGE, which validates the new address (§8.2.3).
    try quic_support.pump(quic_support.rounds_default);
    try testing.expect(path.validated);
    try expect_address(moved, quic_engine.client_address(handle));
}
