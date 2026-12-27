//! The WebSocket mode of the test-only client (design §8 step 127): one `client.ConnectionPool`
//! that asks the WebSocket upgrade over h11 (RFC 6455 §4.1), on one socket of one Rotor loop.
//! `tools/websocket_interop.sh` runs it against another implementation's server. `zig build
//! http-client -- --h11 --port <port> --websocket <path>` runs it, with `--tls <anchor-prefix>
//! --seconds <unix-seconds>` over TLS.
//!
//! This file holds the pool and the socket (`pool_tcp.zig`). `websocket_tunnel.zig` holds what
//! the client says over the tunnel, and reports what came back. Each turn waits in Rotor's
//! `tick`, passes the pool what the socket read, and writes the pool's unsent bytes. The server
//! closes the socket first (RFC 6455 §7.1.1): the client then tells the pool, which ends the
//! upgrade's exchange, and the run ends when the pool that was shut down reports `closed`.
//!
//! Nothing here allocates, and nothing reads a clock but the loop.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const client = @import("client");
const constants = @import("../constants.zig");
const entropy = @import("../entropy.zig");
const client_options = @import("client_options.zig");
const pool_tcp = @import("pool_tcp.zig");
const websocket_tunnel = @import("websocket_tunnel.zig");

const Run = client_options.Run;
const Pool = websocket_tunnel.Pool;

const loop_options: rotor.Loop.Options = .{
    .operations = @typeInfo(pool_tcp.Kind).@"enum".fields.len,
};

var loop_memory: [rotor.Loop.memory_bytes(&loop_options)]u8 align(rotor.memory_alignment) = undefined;
var loop: rotor.Loop align(@alignOf(rotor.Loop)) = undefined;
var events: [loop_options.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
var tcp: pool_tcp.Socket align(@alignOf(pool_tcp.Socket)) = undefined;

var pool: Pool align(@alignOf(Pool)) = undefined;
var pool_memory: [Pool.memory_bytes(.{})]u8 align(Pool.memory_alignment) = undefined;
var pool_config: client.Config align(@alignOf(client.Config)) = undefined;
var addresses: [1]client.Address align(@alignOf(client.Address)) = undefined;
/// The connection the pool's last `open` named. Generation 0 names none.
var tcp_connection: client.ConnectionHandle align(@alignOf(client.ConnectionHandle)) = .{ .slot = 0, .generation = 0 };
/// Seconds since 1970-01-01T00:00:00Z, which the command line gave for the server's chain.
var now_seconds: u64 = 0;
/// Whether the pool reported `closed`, and the first error of a step of the tunnel.
var closed: bool = false;
var failure: ?anyerror = null;

/// Asks the upgrade of `path`, takes the tunnel's steps, and reports. True when the tunnel
/// opened, each answer was the one its step expects, and the connection closed cleanly.
/// `shared` holds the authority, the CPU features and the TLS value of the run.
pub fn run_tunnel(run: *const Run, shared: *const client.Config, path: []const u8) !bool {
    assert(run.protocol == .h11);
    pool_config = shared.*;
    // RFC 6455 §4.1: the upgrade is HTTP/1.1's. A pool that may speak h2 or h3 refuses it.
    pool_config.protocols = .{ .h2 = false, .h3 = false };
    addresses[0] = client.Address.init(&run.address, 0);
    now_seconds = run.now_seconds;
    try loop.init(&loop_memory, &loop_options);
    defer loop.deinit();
    try pool.init(&pool_memory, &pool_config, &.{ .addresses = &addresses, .port = run.port }, null);
    tcp.init(0);
    try websocket_tunnel.start(&pool, path, entropy.random(), pool_config.cpu_features);
    try turn_until_closed();
    tcp.close_now(&loop);
    loop.cancel_all();
    try loop.drain(&events);
    if (failure) |first| std.debug.print("http-client: websocket step failed: {s}\n", .{@errorName(first)});
    const whole = websocket_tunnel.report();
    return whole and closed and failure == null;
}

/// Turns until the pool reported `closed` and the socket closed, a step fails, or no event
/// arrives for `client_wait_ns`, which means the server is not answering. A socket that the pool
/// asked to close sends what it holds first: the Close frame of a failed connection is there.
fn turn_until_closed() !void {
    for (0..constants.client_ticks_max) |index| {
        // The first tick waits for nothing: it reads the clock whose instant each turn passes on
        // (decision 63).
        const wait_ns = if (index == 0) 0 else next_wait_ns();
        const count = try loop.tick(&events, wait_ns);
        const now_ns = loop.now_ns();
        for (events[0..count]) |event| on_socket(tcp.on_event(&loop, event), now_ns);
        const moved = pump(now_ns);
        if (failure != null or (closed and tcp.state == .idle)) return;
        if (index > 0 and count == 0 and !moved and wait_ns == constants.client_wait_ns) return;
    }
}

/// How long the next tick may wait: until the pool's next deadline, and `client_wait_ns` at most.
fn next_wait_ns() u64 {
    const deadline_ns = pool.deadline_ns() orelse return constants.client_wait_ns;
    return @min(constants.client_wait_ns, deadline_ns -| loop.now_ns());
}

/// Tells the pool what an event of the socket meant.
fn on_socket(happened: pool_tcp.Happened, now_ns: u64) void {
    switch (happened) {
        .none => {},
        // A start chapulin refuses ends the attempt, and the pool reports no `close` event for a
        // connection that never started, so the socket closes here.
        .connected => pool.start_tcp(tcp_connection, now_seconds, null) catch tcp.close(&loop),
        // The server closed the socket, or it failed. RFC 6455 §7.1.1: the server closes first.
        // The pool reads each byte that the socket read before the close, and then learns of it.
        .failed, .open_failed => {
            if (tcp.input_len > 0) tcp.consume(drain(.{ .stream = .{ .connection = tcp_connection, .bytes = tcp.unread() } }, now_ns));
            websocket_tunnel.on_transport_closed();
            if (tcp.ending.cause == .peer_closed) pool.transport_closed(tcp_connection) else pool.transport_failed(tcp_connection);
        },
    }
}

/// Fires the pool's deadlines, passes it what the socket read, and writes its unsent bytes.
/// Returns whether a byte moved.
fn pump(now_ns: u64) bool {
    pool.on_instant(now_ns);
    var moved = drain(.none, now_ns) > 0;
    if (tcp.carrying() and tcp.input_len > 0) {
        const consumed = drain(.{ .stream = .{ .connection = tcp_connection, .bytes = tcp.unread() } }, now_ns);
        tcp.consume(consumed);
        moved = moved or consumed > 0;
    }
    moved = send_stream(now_ns) or moved;
    tcp.arm(&loop);
    return moved;
}

/// Passes `first` to the pool and does what each event asks, until the pool consumes nothing
/// and reports nothing. Returns the bytes it consumed.
fn drain(first: client.Input, now_ns: u64) usize {
    var input = first;
    var consumed: usize = 0;
    // Bounded: each pass consumes a byte or reports one of the finitely many events.
    for (0..constants.wire_read_len + constants.requests_max * constants.steps_per_read_max) |_| {
        const received = pool.receive(input, now_ns);
        consumed += received.consumed;
        input = rest_of(input, received.consumed);
        const reported = received.event orelse {
            if (received.consumed == 0) return consumed;
            continue;
        };
        handle(reported) catch |first_failure| {
            if (failure == null) failure = first_failure;
        };
    }
    return consumed;
}

/// What is left of `input` once the pool consumed `consumed` bytes of it.
fn rest_of(input: client.Input, consumed: usize) client.Input {
    return switch (input) {
        .none, .datagram => .none,
        .stream => |stream| if (consumed == stream.bytes.len) .none else .{ .stream = .{ .connection = stream.connection, .bytes = stream.bytes[consumed..] } },
    };
}

fn handle(reported: client.Event) !void {
    switch (reported) {
        .open => |open| {
            tcp_connection = open.connection;
            if (!tcp.open(&loop, rotor_address(open.to))) pool.transport_closed(open.connection);
        },
        // The pool asks for the close after the client's last piece, or after a failure.
        .close => |connection| if (connection.slot == tcp_connection.slot) {
            websocket_tunnel.on_transport_closed();
            tcp.close(&loop);
        },
        // `pump` writes the connection's unsent bytes at each turn.
        .send, .connected => {},
        // The client offers no ticket, so it keeps none it is given.
        .ticket => |connection| if (pool.take_ticket(connection)) |ticket| {
            var held = ticket;
            held.wipe();
        },
        .headers => |id| try websocket_tunnel.on_headers(id),
        .body_taken => |id| try websocket_tunnel.on_frames_taken(id),
        .body => |held| try websocket_tunnel.on_piece(held),
        .finished => |finished| {
            websocket_tunnel.on_finished(finished.id);
            // The pool takes no request more, and reports `closed` once its connection ended.
            pool.shutdown();
        },
        .closed => closed = true,
    }
}

/// Writes the unsent bytes of the pool's connection into the socket's output. Returns whether it
/// wrote.
fn send_stream(now_ns: u64) bool {
    var wrote = false;
    // Bounded: each pass writes a byte, or stops.
    for (0..constants.steps_per_read_max) |_| {
        if (!tcp.carrying()) return wrote;
        const space = tcp.space();
        if (space.len == 0) return wrote;
        const written = pool.send_stream(tcp_connection, space, now_ns);
        if (written == 0) return wrote;
        tcp.wrote(written);
        wrote = true;
        _ = drain(.none, now_ns);
    }
    return wrote;
}

/// The socket address the pool named, in Rotor's form: IPv4, the one family the command line
/// names.
fn rotor_address(address: client.Address) rotor.Address {
    assert(address.len == client_options.ipv4_octets);
    return rotor.Address.ipv4(address.octets[0..client_options.ipv4_octets].*, address.port);
}
