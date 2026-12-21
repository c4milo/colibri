//! Example: a sign-up service reads its forms by field name with a route's `.form`, over h2 in
//! cleartext (decision 180). `signup_service.zig` holds its routes, as a service would write them,
//! and `server_signup_peer.zig` posts the forms a browser posts.
//!
//! The service takes two forms:
//! 1. `POST /signup`, a function route. The router reads the form, of urlencoded pairs or of
//!    `multipart/form-data` parts, and calls the route once the body ended. The route checks each
//!    field, keeps a copy of the account, and answers 303 to the new account. It answers 422 with
//!    the field and what it needs, and 409 to an address an account holds.
//! 2. `POST /accounts/:id/avatar`, a stream route. Its `on_file` gets the image in pieces as the
//!    bytes arrive, and hashes each one: a service writes them to its object store. It answers 415
//!    to a file that is no image, and 413 to one past the service's bound. Its `on_form` gets the
//!    text fields once the body ended, and answers 201 with the image's SHA-256.
//!
//! The router answers by itself, with no call of a route: 400 to a form that lacks a field with no
//! default, 413 to values past `request_body_bytes`, and 415 to a body that is no form.
//!
//! The program checks what the service kept: two accounts, the first with its newsletter and its
//! avatar, whose SHA-256 is that of the bytes the client sent. The client must get each answer
//! that `server_signup_peer.zig` lists, and the connection must end. Anything else exits with an
//! error, which is how `zig build examples` and CI know the example still works.
//!
//! Run it with `zig build example-server_signup`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;
const peer = @import("peer.zig");
const service_module = @import("service.zig");
const link_module = @import("harness").link;
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Link = link_module.Link;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Turns of the client and the server before the example gives up.
const turns_max = 1024;

/// The longest either side sleeps when nothing waits, in nanoseconds: 100 ms.
const wait_ns_max: u64 = 100_000_000;

/// The bytes the server writes before it sends them, at most.
const output_len = 16384;

/// Events the server takes in one turn, and calls to `send_stream` one `send` event takes, at most.
const events_per_turn_max = 256;
const sends_per_event_max = 4;

/// The accounts the client signs up.
const accounts_signed_up = 2;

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

// The link, the engine and the router hold hundreds of kilobytes, so they live outside the stack.
var link: Link align(@alignOf(Link)) = undefined;
var output: [output_len]u8 = undefined;
var engine_config: server.Config align(@alignOf(server.Config)) = undefined;
var engine: Engine align(@alignOf(Engine)) = undefined;
/// Where each `receive` of the engine writes what it took and the event it reports. The
/// program owns it, as it owns the engine (decision 165).
var received: server.ReceiveResult align(@alignOf(server.ReceiveResult)) = undefined;
/// The connection of the socket the client connected, until the client closes it.
var accepted: ?server.ConnectionHandle align(@alignOf(server.ConnectionHandle)) = null;
/// Connections that are over.
var ended: u32 = 0;

/// The service's state, which each route gets first, and its router.
var service: service_module.Service align(@alignOf(service_module.Service)) = .{};
var router: service_module.Router align(@alignOf(service_module.Router)) = undefined;

pub fn main() !void {
    try link.init();
    defer link.deinit();
    const now_ns = link.now_ns(.server);
    // Each value has its default but the CPU features, which the program asks of its CPU once.
    engine_config = .{ .cpu_features = .detect() };
    // Cleartext needs no Unix time: no certificate is judged and no ticket is issued.
    try engine.init(&engine_config, .{ .unix_seconds = 0, .monotonic_ns = now_ns });
    router.init();
    // The listener accepts the socket the client connects. The link stands where the socket would
    // be, so it is connected from the start.
    accepted = engine.accept(.{ .tls = false }, now_ns) orelse return error.ExchangeWrong;
    try peer.init(&link);
    for (0..turns_max) |_| {
        try peer.turn();
        try server_turn();
        if (peer.over() and ended == 1) return check();
        // No byte waits for either side. A program sleeps here until the socket has bytes or a
        // deadline passes, whichever comes first.
        if (!link.pending()) try link.wait(.server, sleep_ns());
    }
    return error.ExchangeUnfinished;
}

/// One turn of the server: fire its deadlines, pass the engine what the socket read, and act on
/// every event it reports. Then a socket the client closed reads nothing more.
fn server_turn() !void {
    const input = try link.receive(.server);
    const now_ns = link.now_ns(.server);
    engine.on_instant(now_ns);
    var consumed: usize = 0;
    if (accepted) |connection| consumed = try read_stream(connection, input, now_ns);
    link.consume(.server, consumed);
    if (peer.closed() and accepted != null) {
        // The client closed its socket. The program closes its own end and tells the engine, and
        // the connection's `ended` follows.
        engine.transport_closed(accepted.?);
        accepted = null;
    }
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

/// Acts on one event of the server. The router takes each event of a request, calls the route's
/// callbacks, and hands back the events of the connection.
fn serve(event: *const server.Event, now_ns: u64) !void {
    switch (router.handle(&service, &engine, event)) {
        .taken => {},
        .event => |other| switch (other.*) {
            .send => |connection| try flush(connection, now_ns),
            .ended => |over| {
                if (over.failed) return error.ExchangeWrong;
                ended += 1;
            },
            // The client closes its socket first, so the server never says `close`. It reads
            // each request whole, so it never closes in stages (decision 160).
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
/// `wait_ns_max`.
fn sleep_ns() u64 {
    var wait_ns: u64 = wait_ns_max;
    if (engine.deadline_ns()) |deadline_ns| wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.server));
    if (peer.deadline_ns()) |deadline_ns| wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.client));
    // A wait of 0 would poll, so the shortest sleep is one nanosecond.
    return @max(wait_ns, 1);
}

/// The client got each answer it must get, the service kept the two accounts and the first one's
/// avatar as the client sent them, and the connection ended.
fn check() Error!void {
    if (peer.check() and kept_accounts() and ended == 1) {
        std.debug.print("server_signup: each form got its answer, and the service kept both accounts and the avatar\n", .{});
        return;
    }
    std.debug.print("server_signup: accounts {d}, ended {d}\n", .{ service.account_count, ended });
    return error.ExchangeWrong;
}

/// Ada's account holds her newsletter and her avatar, and Grace's holds the plan she chose and no
/// avatar, since her upload was no image.
fn kept_accounts() bool {
    if (service.account_count != accounts_signed_up) return false;
    const ada = &service.accounts[0];
    const grace = &service.accounts[1];
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(&peer.avatar, &digest, .{});
    const avatar_kept = std.mem.eql(u8, &(ada.avatar_sha256 orelse return false), &digest) and
        ada.avatar_len == peer.avatar.len and std.mem.eql(u8, ada.avatar_alt.get(), peer.alt);
    const ada_kept = std.mem.eql(u8, ada.display_name.get(), "ada") and ada.newsletter and avatar_kept;
    const grace_kept = std.mem.eql(u8, grace.display_name.get(), "Grace Hopper") and grace.plan == .pro and grace.avatar_sha256 == null;
    return ada_kept and grace_kept;
}
