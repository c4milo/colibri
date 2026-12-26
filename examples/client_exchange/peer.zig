//! The server of `client_exchange.zig`. This file is not an example by itself: it holds what the
//! client example runs against.
//!
//! The server is one `server.Engine` with one TCP slot and no UDP socket, so every datagram of
//! the client's QUIC connection is lost. It answers a GET with a greeting and a POST with its own
//! content. It answers 405, 404 or 501 to a request that no route serves, and it issues a
//! resumption ticket on its connection. Its router calls the function of each route, as the
//! router of `server_exchange.zig` does. It runs over the stream link, on the server's loop. `docs/usage.md` shows the server's calls with
//! the server example, so the comments here are short.
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;
const tls = colibri.tls;
const stdx = @import("stdx");
const identity = @import("identity");
const link_module = @import("harness").link;

const Link = link_module.Link;

pub const greeting = "hello from colibri over TCP\n";
pub const note = "a note the client posts, which the server sends back\n";
pub const content_type = "text/plain; charset=utf-8";

/// The bytes the server writes before it sends them, at most.
const output_len = 16384;

/// Events the server takes in one turn, and calls to `send_stream` one `send` event takes, at most.
const events_per_turn_max = 64;
const sends_per_event_max = 8;

/// The requests the client sends, and the sockets it connects.
const requests_count = 5;
const connections_count = 1;

/// Unix seconds, at which the server issues its tickets. A program reads them from its clock.
const now_seconds = identity.now_seconds;

pub const Error = error{
    /// What arrived is not what was sent.
    ExchangeWrong,
    /// A connection still had unsent bytes after `sends_per_event_max` calls to `send_stream`.
    SendUnfinished,
};

/// The server's table of routes, which the compiler builds.
const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .post, "/echo", echo },
    },
};

/// The bytes of the router's copy of the POST's header, which the router keeps until the content
/// ends (decision 163 ruling 5). The copy holds the header's fields, and over h2 its pseudo-header
/// fields too.
const request_header_bytes = 512;

/// One request at a time, with space for the POST's header and content.
const Router = server.Router(void, routes, .{ .requests = 1, .response_buffer_bytes = 256, .request_body_bytes = note.len, .request_header_bytes = request_header_bytes });

/// One TCP connection at a time, and no QUIC connection: this server has no UDP socket.
const Engine = server.Engine(.{ .tcp_connections = 1, .quic_connections = 0 });
const chain = [_][]const u8{ identity.leaf, identity.root };
/// The server's key, which `init` reads from the test identity's PEM file, and its identity.
var key: tls.Key align(@alignOf(tls.Key)) = .{};
const identities = [_]tls.Identity{.{ .chain = &chain, .key = &key }};

// The engine holds hundreds of kilobytes, so it lives outside the stack.
var link: *Link = undefined;
var output: [output_len]u8 = undefined;
var cookie_key: [tls.constants.protocol.server_key_len]u8 = undefined;
var ticket_key: [tls.constants.protocol.server_key_len]u8 = undefined;
var config: server.Config align(@alignOf(server.Config)) = undefined;
/// Space for the TLS session of the one TCP connection (decision 167).
var tls_buffer: [server.Config.tls_buffer_len(1)]u8 = undefined;
var engine: Engine align(@alignOf(Engine)) = undefined;
/// Where each `receive` of the engine writes what it took and the event it reports. The
/// program owns it, as it owns the engine (decision 165).
var received: server.ReceiveResult align(@alignOf(server.ReceiveResult)) = undefined;
/// The connection of the socket the client connected, once the listener accepted it.
var accepted: ?server.ConnectionHandle align(@alignOf(server.ConnectionHandle)) = null;
var router: Router align(@alignOf(Router)) = undefined;
var context: void = {};
/// Responses that are whole, sockets the engine said to close, and connections that are over.
var answered: u32 = 0;
var closes: u32 = 0;
var ended: u32 = 0;

/// Starts the server's engine on the stream link the example holds.
pub fn init(stream: *Link, crypto: stdx.crypto.Context) !void {
    link = stream;
    try tls.pem.key(crypto, identity.key_pem, identity.leaf, &key);
    // The cookie key and the ticket key come from the context's source, as every value the engine
    // draws does (decision 175).
    crypto.random.bytes(&cookie_key);
    crypto.random.bytes(&ticket_key);
    config = .{
        .cpu_features = crypto.features,
        .tls = .{
            .identities = &identities,
            .cookie_key = &cookie_key,
            .ticket_key = &ticket_key,
            .crypto = crypto,
        },
        .tls_buffer = &tls_buffer,
    };
    try engine.init(&config, .{ .unix_seconds = now_seconds, .monotonic_ns = link.now_ns(.server) });
    router.init();
}

/// The listener accepts the socket the client connected.
pub fn accept() !void {
    if (accepted != null) return error.ExchangeWrong;
    accepted = engine.accept(.{}, link.now_ns(.server)) orelse return error.ExchangeWrong;
}

/// One turn of the server: fire its deadlines, pass the engine the bytes the socket read, and
/// act on every event it reports.
pub fn turn() !void {
    const input = try link.receive(.server);
    const now_ns = link.now_ns(.server);
    engine.on_instant(now_ns);
    const connection = accepted orelse return;
    var consumed: usize = 0;
    for (0..events_per_turn_max) |_| {
        const read: server.StreamBytes = .{ .connection = connection, .bytes = input[consumed..] };
        engine.receive(.{ .stream = read }, now_ns, &received);
        consumed += received.consumed;
        const event = if (received.event) |*reported| reported else {
            if (received.consumed == 0) break;
            continue;
        };
        try serve(event, now_ns);
    }
    link.consume(.server, consumed);
}

fn serve(event: *const server.Event, now_ns: u64) !void {
    switch (event.*) {
        .request => |request| std.debug.print("server: {s} {s}\n", .{ request.method, request.target }),
        // A request is over: its response was sent, or it was cancelled.
        .finished => |finished| answered += @intFromBool(finished.result == .sent),
        else => {},
    }
    // The router answers each request, and hands back the events of the connection.
    switch (router.handle(&context, &engine, event)) {
        .taken => {},
        .event => |other| switch (other.*) {
            .send => |connection| try flush(connection, now_ns),
            .close => closes += 1,
            .ended => |connection| {
                if (connection.failed or connection.reason != null) return error.ExchangeWrong;
                ended += 1;
            },
            // Only a shutdown ends in `closed`.
            else => unreachable,
        },
    }
}

fn greet(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    try response.body().writeAll(greeting);
    try response.end();
}

/// Sends the POST's content back. The router calls the function once all of it arrived.
fn echo(_: *void, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    _ = try request.body.streamRemaining(response.body());
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

fn flush(connection: server.ConnectionHandle, now_ns: u64) !void {
    if (connection != accepted.?) return error.ExchangeWrong;
    for (0..sends_per_event_max) |_| {
        const written = engine.send_stream(connection, &output, now_ns);
        try link.send(.server, output[0..written]);
        if (written < output.len) return;
    }
    return error.SendUnfinished;
}

/// The soonest instant the engine wants `on_instant` at, or null.
pub fn deadline_ns() ?u64 {
    return engine.deadline_ns();
}

/// Whether the server's one connection is over.
pub fn over() bool {
    return ended == connections_count;
}

/// Whether the server answered each request whole, said to close its socket once, and saw its
/// connection end.
pub fn check() bool {
    if (answered == requests_count and closes == connections_count and ended == connections_count) return true;
    std.debug.print("client_peer: answered {d}, closes {d}, ended {d}\n", .{ answered, closes, ended });
    return false;
}
