//! The tests of a `colibri.Server` over TCP (design §8 step 37b): a server runs on a thread of its
//! own on 127.0.0.1, and a client of `std.Io.Threaded` fetches from it over h11, in cleartext and
//! over TLS. Decision 150 ruling 7 lets these tests bind loopback. The test of the staged close
//! (decision 160) starts no thread: it runs the host's loop itself, a pass at a time, and names
//! the instant of each pass.
const std = @import("std");
const server = @import("server");
const testdata = @import("testdata");
const server_module = @import("server.zig");
const server_loop = @import("server_loop.zig");
const rotor_host = @import("rotor_host.zig");
const support = @import("test_support.zig");
const server_support = @import("server_test_support.zig");

const testing = std.testing;

const greeting = "hello from colibri";
/// The connections the test server holds, the router's requests at once, and its response space.
const connections = 2;
const response_buffer_bytes = 256;
/// The buffers of the test client's reader and writer, and the space for a response.
const client_buffer_len = 256;
const response_len = 1024;
/// The buffers of the test client's TLS records: std's client needs space for one record.
const record_buffer_len = std.crypto.tls.Client.min_buffer_len;
/// RFC 9110 §15.6.1: 500 (Internal Server Error).
const internal_server_error: server.Status = .internal_server_error;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/greeting", greet },
    },
};
const Router = server.Router(void, routes, .{ .requests = connections, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });

/// The address of the client that `greet` answered last, on the server's thread, and the address
/// of the last client's own socket. A test reads the first once `run` returned.
var greeted: ?server.Address align(@alignOf(?server.Address)) = null;
var connected: ?server.Address align(@alignOf(?server.Address)) = null;

fn greet(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    greeted = ctx.client_address();
    try response.header("content-type", "text/plain");
    try response.body().writeAll(greeting);
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}

const TestServer = server_module.Server(.{ .tcp_connections = connections, .quic_connections = 0, .reactor = .private });

/// The server and its router, which the tests place outside any stack frame. Test-only.
var test_server: TestServer align(@alignOf(TestServer)) = undefined;
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};

fn serve() void {
    test_server.run() catch |failure| std.debug.panic("run failed: {t}", .{failure});
}

/// Sends `request` over a new connection to the server, and returns what the server sent until it
/// closed the connection or `response` is full.
fn fetch(io: std.Io, request: []const u8, response: []u8) ![]const u8 {
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", test_server.port());
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const local = stream.socket.address.ip4;
    connected = .init(&local.bytes, local.port);
    var write_buffer: [client_buffer_len]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try writer.interface.writeAll(request);
    try writer.interface.flush();
    var read_buffer: [client_buffer_len]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    const len = try reader.interface.readSliceShort(response);
    return response[0..len];
}

test "decision 150: a server on port 0 answers an h11 request through its router, and shuts down" {
    var counter: support.Counter = .{};
    router = .{};
    try test_server.init(&.{ .engine = .{ .cpu_features = .none() }, .unix_seconds = testdata.now_seconds, .crypto = counter.crypto() }, &router, &context);
    try testing.expect(test_server.port() != 0);
    const thread = try std.Thread.spawn(.{}, serve, .{});
    var threaded: std.Io.Threaded = .init_single_threaded;
    var response: [response_len]u8 = undefined;
    // RFC 9112 §9.6: "Connection: close" makes the server close the connection after the
    // response, so the read ends.
    const answer = try fetch(threaded.io(), "GET /greeting HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", &response);
    const greeted_from = connected;
    try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 200"));
    try testing.expect(std.mem.endsWith(u8, answer, greeting));
    const missing = try fetch(threaded.io(), "GET /missing HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", &response);
    try testing.expect(std.mem.startsWith(u8, missing, "HTTP/1.1 404"));
    test_server.shutdown();
    thread.join();
    try testing.expect(test_server.stopped());
    // Decision 200: the route read the address of the client's own socket, which the loop asked the
    // system for. The request of `/missing` came from another port.
    try testing.expectEqual(greeted_from, greeted);
    try testing.expect(greeted_from.?.port != connected.?.port);
    // Decision 161: `run` started the engine at the program's Unix seconds, which its tickets
    // carry, and not at 0, which issues none.
    try testing.expectEqual(testdata.now_seconds, test_server.engine.state.connections.base_seconds);
    test_server.deinit();
    // A second `init` starts a server that has not stopped.
    try test_server.init(&.{ .engine = .{ .cpu_features = .none() }, .unix_seconds = testdata.now_seconds, .crypto = counter.crypto() }, &router, &context);
    try testing.expect(!test_server.stopped());
    test_server.deinit();
}

/// Sends `request` over a new TLS connection to the server, and returns what the server sent until
/// it closed the connection or `response` is full. The client judges no certificate: the test
/// shows the server's TLS path, not the client's trust.
fn fetch_tls(io: std.Io, request: []const u8, response: []u8) ![]const u8 {
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", test_server.port());
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var socket_write: [record_buffer_len]u8 = undefined;
    var socket_read: [record_buffer_len]u8 = undefined;
    var writer = stream.writer(io, &socket_write);
    var reader = stream.reader(io, &socket_read);
    var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
    var counter: support.Counter = .{};
    counter.random().bytes(&entropy);
    var plain_write: [record_buffer_len]u8 = undefined;
    var plain_read: [record_buffer_len]u8 = undefined;
    var client = try std.crypto.tls.Client.init(&reader.interface, &writer.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .write_buffer = &plain_write,
        .read_buffer = &plain_read,
        .entropy = &entropy,
        .realtime_now = .zero,
        // RFC 9112 §9.6: the server may close after "Connection: close" with no close_notify.
        .allow_truncation_attacks = true,
    });
    try client.writer.writeAll(request);
    try client.writer.flush();
    try writer.interface.flush();
    const len = try client.reader.readSliceShort(response);
    return response[0..len];
}

test "decision 150: a server with an identity answers an h11 request over TLS" {
    var counter: support.Counter = .{};
    router = .{};
    try test_server.init(&.{ .identity = .{ .chain = testdata.chain_pem, .key = testdata.key_pem }, .engine = .{ .cpu_features = .none(), .tls_buffer = &server_support.tls_buffer }, .unix_seconds = testdata.now_seconds, .crypto = counter.crypto() }, &router, &context);
    defer test_server.deinit();
    const thread = try std.Thread.spawn(.{}, serve, .{});
    defer thread.join();
    defer test_server.shutdown();
    var threaded: std.Io.Threaded = .init_single_threaded;
    var response: [response_len]u8 = undefined;
    // std's client offers no ALPN, and the server then speaks h11.
    const answer = try fetch_tls(threaded.io(), "GET /greeting HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", &response);
    try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 200"));
    try testing.expect(std.mem.endsWith(u8, answer, greeting));
}

/// How long one pass of a test's own loop waits for an event, and the passes one wait of a test
/// takes at most. A pass returns as soon as an event is ready. A wait takes all its passes, 10 s,
/// only when its event never comes, and the test then fails.
const pass_wait_ns: u64 = 10_000_000;
const passes_max: usize = 1000;

/// Starts the host's loop and the engine of `test_server` on the test's thread, as `run` starts
/// them, and returns the loop's first instant. The test then runs each pass itself, so it names
/// the instant of each. Test-only.
fn start_loop() !u64 {
    const now_ns = try test_server.host.begin();
    try server_loop.start(&test_server, .{ .unix_seconds = test_server.unix_seconds, .monotonic_ns = now_ns });
    return now_ns;
}

/// One pass of the server's loop at `now_ns`, an instant that the test names. Returns the bytes
/// that the receives of the first socket read in the pass. Test-only.
fn pass_at(now_ns: u64) !usize {
    const host = &test_server.host;
    _ = host.submit_turn(&test_server, server_loop, now_ns);
    const count = try host.loop.tick(&host.events, pass_wait_ns);
    var read: usize = 0;
    for (host.events[0..count]) |event| {
        const tagged = rotor_host.tag_of(event);
        if (tagged.kind == .receive and @intFromEnum(tagged.socket) == 0) read += event.outcome() catch 0;
    }
    host.deliver_events(&test_server, server_loop, host.events[0..count], now_ns);
    return read;
}

/// What a test waits for in the server's first socket: the end of the shutdown of its write
/// side, a receive that read bytes, the end of its connection, or its own end.
const Wait = enum { shut_down, read, ended, freed };

/// Runs passes of the loop at `now_ns` until `wait` holds, and fails after `passes_max` passes.
/// Test-only.
fn pass_until(wait: Wait, now_ns: u64) !void {
    const socket = &test_server.sockets[0];
    for (0..passes_max) |_| {
        const read = try pass_at(now_ns);
        const reached = switch (wait) {
            .shut_down => socket.live and socket.shutdown_submitted and !socket.shutting_down,
            .read => read > 0,
            .ended => !test_server.entries[0].attached,
            .freed => !socket.live,
        };
        if (reached) return;
    }
    return error.TestUnexpectedResult;
}

test "decision 160: after the half-close the socket receives again, and the peer's close ends the connection" {
    var counter: support.Counter = .{};
    router = .{};
    try test_server.init(&.{ .engine = .{ .cpu_features = .none() }, .unix_seconds = testdata.now_seconds, .crypto = counter.crypto() }, &router, &context);
    defer test_server.deinit();
    // Each pass gets this one instant, so the bound of `half_close_ns` cannot pass in the test.
    const now_ns = try start_loop();
    defer test_server.host.end();
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", test_server.port());
    const stream = try address.connect(io, .{ .mode = .stream });
    var client_open = true;
    defer if (client_open) stream.close(io);
    var write_buffer: [client_buffer_len]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    // RFC 9112 §9.3: 1 MiB is past `discard_len_max`, so the server closes in stages.
    try writer.interface.writeAll("POST /greeting HTTP/1.1\r\nHost: a\r\nContent-Length: 1048576\r\n\r\nabc");
    try writer.interface.flush();
    try pass_until(.shut_down, now_ns);
    const socket = &test_server.sockets[0];
    try testing.expect(socket.half_closing and !socket.closing and !socket.failed);
    // RFC 9112 §9.6: the bound runs from the `half_close`, at the one instant of this test.
    try testing.expectEqual(now_ns + server.constants.limits.half_close_ns, test_server.engine.deadline_ns().?);
    // The shutdown ran, so the read ends at the end of the server's data, and waits for no clock.
    var read_buffer: [client_buffer_len]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    var response: [response_len]u8 = undefined;
    const answer = response[0..try reader.interface.readSliceShort(&response)];
    // RFC 9110 §15.6.2: no route names POST, so the router answers 501 at the head.
    try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 501"));
    try testing.expect(std.mem.endsWith(u8, answer, "\r\n\r\n"));
    // RFC 9110 §10.1.1: the Content-Length is past the bound, so the 501 says that the server closes.
    try testing.expect(std.mem.indexOf(u8, answer, "\r\nConnection: close\r\n") != null);
    // RFC 9112 §9.6: the client writes on, and the socket reads the bytes and then receives again.
    try writer.interface.writeAll("more of the body");
    try writer.interface.flush();
    try pass_until(.read, now_ns);
    // The turn of the next pass steps the socket: the engine discards the bytes, and the socket
    // receives again.
    _ = test_server.host.submit_turn(&test_server, server_loop, now_ns);
    try testing.expect(socket.receiving and socket.unread().len == 0);
    // The peer closes first. The receive reads its close, and the connection ends with no `close`
    // from the engine, at the instant of the `half_close`.
    stream.close(io);
    client_open = false;
    try pass_until(.ended, now_ns);
    try testing.expect(socket.failed and !test_server.entries[0].closing);
    try pass_until(.freed, now_ns);
}
