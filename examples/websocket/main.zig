//! Example: a WebSocket echo. A stream route of `server.Router` answers the upgrade, and a
//! `client.ConnectionPool` asks it, over h11 in cleartext.
//!
//! WebSocket (RFC 6455) starts as an HTTP/1.1 GET that asks the upgrade. The server answers 101
//! (Switching Protocols), and the bytes after that are a tunnel: HTTP frames none of them
//! (decision 191). `server` and `client` carry the upgrade and the tunnel's bytes. The module
//! `websocket` is the protocol inside the tunnel: `websocket.handshake` and `websocket.deflate`
//! read and write the fields of the handshake, and a `websocket.Connection` reads and writes the
//! frames. Like every module of colibri it does no I/O and reads no clock.
//!
//! The files:
//! - `main.zig`, this file: the server's engine and router, the link, and the run.
//! - `echo.zig`: the route. It answers the handshake, echoes each message, and sends a Ping
//!   from the request's timer.
//! - `client.zig`: the pool that asks the upgrade, and the client's `websocket.Connection`.
//!
//! The run goes in this order:
//! 1. The client sends a GET that asks no upgrade, and the route answers 426 (Upgrade Required).
//!    Then it requests the GET with `websocket` set, and its key, version and offer of
//!    permessage-deflate (RFC 7692), on the same connection.
//! 2. The route's `on_request` answers 101 with Sec-WebSocket-Accept and the extension's answer,
//!    and sets the request's timer. The client's `headers` event is that 101.
//! 3. The client sends a text message, and a binary message of 300 bytes that it compresses,
//!    each in one masked frame. The pool holds one piece of a request at a time, so the second
//!    frame goes out once the pool took the first.
//! 4. The route's `on_data` reads each message and writes it back. It compresses the echo of
//!    the long one. The client's response body holds 8 bytes, so each echo comes in pieces.
//! 5. Nothing waits, so both sides sleep until the engine's `deadline_ns`: the request's timer.
//!    The route's `on_timer` writes a Ping and sets the timer again.
//! 6. The client's connection holds an unsent Pong, which the client writes. Then it sends
//!    its Close frame with the status code 1000.
//! 7. The route reads the Pong and the Close frame, writes the Close frame that answers it, and
//!    ends its response. That closes the connection: the server reports `close`, and the
//!    program closes the socket (RFC 6455 §7.1.1).
//! 8. The client reads the server's Close frame. Its socket then reads the close, which the
//!    program tells the pool with `transport_closed`, and the tunnel's exchange ends.
//!
//! The link of `link.zig` stands where a program's socket would be.
//!
//! The program checks what arrived. Each echo must be the message byte for byte, the second one
//! compressed both ways. A Ping must come back as a Pong with its payload. Both Close frames
//! must pass with the status code 1000 before the connection closes. Anything else exits with an
//! error, which is how `zig build examples` and CI know the example still works.
//!
//! Run it with `zig build example-websocket`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;
const websocket = colibri.websocket;
const client = @import("client.zig");
const echo = @import("echo.zig");
const link_module = @import("harness").link;
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Link = link_module.Link;

/// Turns of the client and the server before the example gives up.
const turns_max = 256;

/// The longest either side sleeps when nothing waits, in nanoseconds: 100 ms.
const wait_ns_max: u64 = 100_000_000;

/// The time between two Pings of the route, in nanoseconds: 20 ms, so that the run is short. A
/// program's interval is tens of seconds: shorter than the idle timeout of each proxy between
/// the two ends.
const ping_interval_ns: u64 = 20_000_000;

/// The bytes the server writes before it sends them, at most.
const output_len = 16384;

/// Events the server takes in one turn, and calls to `send_stream` one `send` event takes, at most.
const events_per_turn_max = 64;
const sends_per_event_max = 4;

/// Requests the router answers at once: the one tunnel.
const requests_max = 1;
/// Bytes of the entry's response memory: the copies of the 101's header lines, and the frames
/// that the connection has not taken. It holds the longest frame the route writes.
const response_buffer_bytes = 1024;
/// Bytes of the entry's body memory. The route keeps the tunnel's unread bytes in its own
/// `State`, and calls no `keep`.
const request_body_bytes = 0;
/// Bytes of the entry's copy of a request's header. The route reads the header in `on_request`
/// at the head, so the router copies none.
const request_header_bytes = 0;

pub const Error = error{
    /// The connection had not ended within `turns_max` turns.
    ExchangeUnfinished,
    /// What arrived is not what was sent.
    ExchangeWrong,
    /// The connection still had unsent bytes after `sends_per_event_max` calls to `send_stream`.
    SendUnfinished,
};

/// One TCP connection, and no QUIC connection.
const Engine = server.Engine(.{ .tcp_connections = 1, .quic_connections = 0 });

// The link and the engine hold hundreds of kilobytes, so they live outside the stack.
var link: Link align(@alignOf(Link)) = undefined;
var output: [output_len]u8 = undefined;
var engine_config: server.Config align(@alignOf(server.Config)) = undefined;
var engine: Engine align(@alignOf(Engine)) = undefined;
/// Where each `receive` of the engine writes what it took and the event it reports. The
/// program owns it, as it owns the engine (decision 165).
var received: server.ReceiveResult align(@alignOf(server.ReceiveResult)) = undefined;
/// The connection of the socket the client connected, until the server closes it.
var accepted: ?server.ConnectionHandle align(@alignOf(server.ConnectionHandle)) = null;
/// The server closed its socket, and connections that are over.
var socket_closed: bool = false;
var ended: u32 = 0;

/// The server's own state, which each callback of the route gets: the decoders and the encoder
/// of permessage-deflate, and what the route did.
var app: echo.App align(@alignOf(echo.App)) = undefined;

/// The route table: the WebSocket route on a GET. The router answers any other request with
/// 404, 405 or 501 itself.
const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, echo.path, echo.Echo },
    },
};

const Router = server.Router(echo.App, routes, .{ .requests = requests_max, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = request_body_bytes, .request_header_bytes = request_header_bytes });
var router: Router align(@alignOf(Router)) = undefined;

/// Chooses the status after a route's error, before the head went out. After the head, the router
/// cancels the request instead, which closes a tunnel's connection.
fn on_error(_: *echo.App, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// A random source over the operating system's entropy. RFC 6455 §5.3: a client derives each
/// masking key from a strong source of entropy, and §4.1 selects the handshake's nonce randomly.
/// A draw that fails halts the program, so no frame is masked with bytes the system did not give.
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

pub fn main(init: std.process.Init) !void {
    try link.init();
    defer link.deinit();
    const now_ns = link.now_ns(.server);
    var secure: SecureRandom = .{ .io = init.io };
    // The CPU features are the program's: it asks its CPU once, and colibri never asks it. The
    // engine, the pool and each `websocket.Connection` take the same value.
    const cpu_features: websocket.deflate.CpuFeatures = .detect();
    app = .{ .cpu_features = cpu_features, .ping_interval_ns = ping_interval_ns };
    // Every decoder free, before the pool's storage is given to a connection.
    app.decoders.init();
    engine_config = .{ .cpu_features = cpu_features };
    // Cleartext needs no Unix time: no certificate is judged and no ticket is issued.
    try engine.init(&engine_config, .{ .unix_seconds = 0, .monotonic_ns = now_ns });
    router.init();
    // The listener accepts the socket the client connects. The link stands where the socket would
    // be, so it is connected from the start.
    accepted = engine.accept(.{ .tls = false }, now_ns) orelse return error.ExchangeWrong;
    try client.init(&link, secure.random(), cpu_features);
    for (0..turns_max) |_| {
        try client.turn();
        try server_turn();
        // The server closed its socket, and the client read each byte the server sent before.
        // The client's socket then reads the close.
        if (socket_closed and !link.pending()) client.transport_closed();
        if (client.over() and ended == 1) return check();
        // No byte waits for either side. A program sleeps here until the socket has bytes or a
        // deadline passes, whichever comes first.
        if (!link.pending()) try link.wait(.server, sleep_ns());
    }
    return error.ExchangeUnfinished;
}

/// One turn of the server: fire its deadlines, pass the engine what the socket read, and act on
/// every event it reports.
fn server_turn() !void {
    const input = try link.receive(.server);
    const now_ns = link.now_ns(.server);
    // A request's timer is a deadline of the engine: `deadline_ns` names its instant, and
    // `on_instant` makes its `timer` event, which the router gives the route's `on_timer`.
    engine.on_instant(now_ns);
    var consumed: usize = 0;
    if (accepted) |connection| consumed = try read_stream(connection, input, now_ns);
    link.consume(.server, consumed);
    // With no input, `receive` returns the events the engine has to report.
    for (0..events_per_turn_max) |_| {
        engine.receive(.none, now_ns, &received);
        try serve(if (received.event) |*event| event else return, now_ns);
    }
}

/// Passes the engine the bytes the socket read, until it consumes nothing and reports nothing.
/// It returns how many bytes the engine consumed.
fn read_stream(connection: server.ConnectionHandle, input: []u8, now_ns: u64) !usize {
    var consumed: usize = 0;
    for (0..events_per_turn_max) |_| {
        // A closed socket reads nothing more.
        if (accepted == null) return input.len;
        const read: server.StreamBytes = .{ .connection = connection, .bytes = input[consumed..] };
        engine.receive(.{ .stream = read }, now_ns, &received);
        consumed += received.consumed;
        const event = if (received.event) |*reported| reported else {
            if (received.consumed == 0) break;
            continue;
        };
        try serve(event, now_ns);
    }
    return consumed;
}

/// Acts on one event of the server. The router takes each event of a request: the head, each
/// piece of the tunnel as a `body` event, and the `timer`. It hands back the events of the
/// connection.
fn serve(event: *const server.Event, now_ns: u64) !void {
    switch (router.handle(&app, &engine, event)) {
        .taken => {},
        .event => |other| switch (other.*) {
            .send => |connection| try flush(connection, now_ns),
            // The route ended its response, and the end of a tunnel's bytes closes its
            // connection (RFC 9112 §9.6). The program closes the socket once it sent the bytes
            // it took, and the connection's `ended` follows by itself.
            .close => |connection| {
                if (accepted == null or connection != accepted.?) return error.ExchangeWrong;
                accepted = null;
                socket_closed = true;
            },
            .ended => |over| {
                if (over.failed) return error.ExchangeWrong;
                ended += 1;
            },
            // The server reads the tunnel whole, so it never closes in stages (decision 160).
            else => return error.ExchangeWrong,
        },
    }
}

/// Sends the bytes the connection has for its socket, after its `send` event.
fn flush(connection: server.ConnectionHandle, now_ns: u64) !void {
    if (accepted == null or connection != accepted.?) return error.ExchangeWrong;
    for (0..sends_per_event_max) |_| {
        const written = engine.send_stream(connection, &output, now_ns);
        try link.send(.server, output[0..written]);
        if (written < output.len) return;
    }
    return error.SendUnfinished;
}

/// How long both sides may sleep: until the soonest deadline of either, and never longer than
/// `wait_ns_max`. The route's Ping is a deadline of the engine.
fn sleep_ns() u64 {
    var wait_ns: u64 = wait_ns_max;
    if (engine.deadline_ns()) |deadline_ns| wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.server));
    if (client.deadline_ns()) |deadline_ns| wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.client));
    // A wait of 0 would poll, so the shortest sleep is one nanosecond.
    return @max(wait_ns, 1);
}

/// The route refused the GET that asked no upgrade. The client got each echo and answered a
/// Ping, the route echoed each message and compressed the long one, both Close frames passed
/// with the status code 1000, and the connection ended.
fn check() Error!void {
    const closed = app.close_code != null and app.close_code.? == .normal and app.clean == 1;
    const served = app.refused == 1 and app.echoed == client.messages.len and app.compressed == 1 and app.pings > 0 and app.pongs > 0;
    if (client.check() and served and closed and ended == 1) {
        std.debug.print("websocket: each message came back, a Ping got its Pong, and both sides closed with 1000\n", .{});
        return;
    }
    std.debug.print("websocket: refused {d}, echoed {d}, compressed {d}, pings {d}, pongs {d}, clean {d}, ended {d}\n", .{ app.refused, app.echoed, app.compressed, app.pings, app.pongs, app.clean, ended });
    return error.ExchangeWrong;
}
