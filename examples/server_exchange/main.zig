//! Example: a server answers clients over TCP and over QUIC through one `server.Engine`.
//!
//! The engine holds every connection one thread serves (decision 119): the TCP connections the
//! program accepts, which speak h11 or h2, and the QUIC connections behind one UDP socket, which
//! speak h3. The program calls `accept` for each TCP socket, and the handle it gets names the
//! connection from then on. A QUIC connection starts from a client's first datagram.
//!
//! The server routes each request through a table of `server.Router`, which the compiler builds
//! and checks. Its router calls the function of the request's route, and answers 404, 405, 501 and
//! 503 itself.
//!
//! In a turn the server fires the deadlines that passed, then passes the engine what each socket
//! read: the bytes of a TCP socket under the handle of its connection, and each datagram with the
//! address it came from. Each `receive` reports one event of any connection. The server answers a
//! request by its id, which names the request's connection too, in h11, h2 and h3 alike. It sends
//! what `send_stream` writes for a TCP connection at its `send` event, and every datagram
//! `send_datagram` writes. Then it sleeps until a socket has bytes or the engine's next
//! deadline passes (decision 110).
//!
//! The server also shows:
//! - `transport_closed`, for a socket whose peer closes it before it sends a byte;
//! - `set_timeouts`, which shortens the idle deadline of the one QUIC connection the engine
//!   holds once it has a request, so the server closes it when its client keeps it open;
//! - `h3_alternative`, with which each TLS connection advertises the server's h3 port;
//! - `shutdown`, once both clients are done, and the `closed` event that follows it;
//! - `resumes`, the provider of `server_resume.zig`, which the QUIC connection takes a saved set
//!   from when it starts and puts what it observed into when it ends (RFC 9959).
//!
//! Its clients are in `server_peers.zig`: one sends five requests over TCP, and one a GET over
//! QUIC. The links of `link.zig` and `link_datagram.zig` stand where a program's sockets would be.
//!
//! The program checks what arrived: each client must see 200, the content and its type, byte for
//! byte, for each request that a route names, and 405 with its Allow field or 404 for each other
//! request. The server must see six responses done, one `close`, three connections end, the QUIC
//! one at its idle deadline, and `closed`. Anything else exits with an error, which is how `zig
//! build examples` and CI know the example still works.
//!
//! Run it with `zig build example-server_exchange`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const assert = std.debug.assert;
const server = colibri.server;
const tls = colibri.tls;
const stdx = @import("stdx");
const platform = stdx.platform;
const identity = @import("identity");
const peers = @import("peers.zig");
const link_module = @import("harness").link;
const datagram_module = @import("harness").link_datagram;
const resumes = @import("resume.zig");

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Link = link_module.Link;
const DatagramLink = datagram_module.DatagramLink;

/// Turns of the server and its clients before the example gives up.
const turns_max = 256;

/// Events the server takes after one input, and datagrams it reads or writes in one turn, at most.
const events_per_input_max = 64;
const datagrams_per_turn_max = 32;

/// The longest the server sleeps when no byte waits, in nanoseconds: 100 ms.
const wait_ns_max: u64 = 100_000_000;

/// How long the server keeps a connection with no request open, in nanoseconds: 10 s, and 100 ms
/// for a QUIC connection once it has a request.
const idle_ns = 10_000_000_000;
const idle_after_answer_ns = 100_000_000;

/// Requests the server keeps state for, at most.
const requests_max = 7;
/// The bytes of the router's copy of a POST's header, which the router keeps until the content
/// ends (decision 163 ruling 5). The copy holds the header's fields, and over h2 its pseudo-header
/// fields too.
const request_header_bytes = 512;

const greeting = peers.greeting;
const note = peers.note;
const content_type = peers.content_type;

/// Unix seconds. A program reads them from its clock; colibri reads no clock. The server issues
/// its tickets at this instant.
const now_seconds = identity.now_seconds;

/// The address the QUIC client's datagrams come from, which a program's UDP socket gives.
const loopback = [_]u8{ 127, 0, 0, 1 };
const client_address: server.Address = .init(&loopback, peers.client_port);

pub const Error = error{
    /// The connections had not all ended within `turns_max` turns.
    ExchangeUnfinished,
    /// What arrived is not what was sent.
    ExchangeWrong,
};

// The links and the engine hold megabytes, so they live outside the stack. The datagram link
// runs on the stream link's loops.
var link: Link align(@alignOf(Link)) = undefined;
var datagram_link: DatagramLink align(@alignOf(DatagramLink)) = undefined;
var datagram_output: [datagram_module.datagram_len_max]u8 = undefined;

// The server: its configuration, which holds the TLS identity, and the engine that holds its
// connections. The identity is read from the PEM files an operator holds, which colibri's test
// identity stands in for: the chain's DER and the key go into these spaces, which stay in place
// while the engine serves.
/// The TCP and QUIC connections the engine holds at once, and the bytes each QUIC connection
/// holds unread.
const Engine = server.Engine(.{ .tcp_connections = 2, .quic_connections = 1, .receive_pool_len = 64 * 1024 });
var chain_der: [chain_der_len]u8 = undefined;
var chain_space: [tls.constants.limits.certificate_chain_len_max][]const u8 = undefined;
var key: tls.Key align(@alignOf(tls.Key)) = .{};
/// The identity the server presents: the chain and the key its end-entity certificate carries.
var identities: [1]tls.Identity align(@alignOf(tls.Identity)) = undefined;
/// Space for the DER of the chain: a PEM file's DER is at most three quarters of its length.
const chain_der_len = 4096;
var cookie_key: [tls.constants.protocol.server_key_len]u8 = undefined;
var ticket_key: [tls.constants.protocol.server_key_len]u8 = undefined;
var engine_config: server.Config align(@alignOf(server.Config)) = undefined;
/// Space for the TLS session of each TCP connection over TLS the engine holds at once: both
/// (decision 167). A server that serves no TLS over TCP passes no buffer, and holds no TLS state.
var tls_buffer: [server.Config.tls_buffer_len(2)]u8 = undefined;
var engine: Engine align(@alignOf(Engine)) = undefined;
/// Where each `receive` of the engine writes what it took and the event it reports. The
/// program owns it, as it owns the engine (decision 165).
var received: server.ReceiveResult align(@alignOf(server.ReceiveResult)) = undefined;
/// The instant the server started at.
var started_ns: u64 = 0;
/// The connection of the socket the TCP client opened, which `accept` named.
var accepted: server.ConnectionHandle align(@alignOf(server.ConnectionHandle)) = undefined;

/// The server's own state, which each route's function gets: here the requests whose head it read,
/// and those whose response is whole.
const App = struct {
    requests: u32 = 0,
    done: u32 = 0,
    /// The responses `Counted` wrapped, and the body bytes the routes wrote through it.
    counted: u32 = 0,
    request_body_bytes: usize = 0,
};
var app: App align(@alignOf(App)) = .{};

/// The server's table of routes, which the compiler builds and checks. A malformed table, or a
/// table with a conflict, does not compile.
const routes = .{
    .error_handler = on_error,
    .middleware = .{ Brand, Counted },
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .post, "/echo", echo },
        .{ .get, "/greetings/:name", greet_named, .{ .path = Name, .query = Mark } },
    },
};

/// The router's pool: an entry for each request at once. Each entry holds space for its response,
/// for the POST's content and for the copy of the POST's header. The program places it once and
/// does not move it.
const Router = server.Router(App, routes, .{ .requests = requests_max, .response_buffer_bytes = 256, .request_body_bytes = note.len, .request_header_bytes = request_header_bytes });
var router: Router align(@alignOf(Router)) = undefined;

/// Sockets the engine said to close, and to close in stages (decision 160), connections that are
/// over, those that ended at their idle deadline, and whether the shut-down engine is over.
var closes: u32 = 0;
var half_closes: u32 = 0;
var connections_ended: u32 = 0;
var idle_ended: u32 = 0;
var shut: bool = false;
var engine_closed: bool = false;

/// A random source over the operating system's entropy, which every TLS session of the program
/// draws from (decision 175). Each draw calls `io.randomSecure`, which is thread-safe, keeps no
/// state that a fork copies, and has no weaker fallback. A draw that fails halts the program, so
/// no session runs on bytes the system did not give.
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
    // The program's own resume table keys a client by its host alone (RFC 9959 §2.2), and gives
    // a set to one connection of a host at a time (§3.2).
    try resumes.check_another_port();
    try link.init();
    defer link.deinit();
    datagram_link.init(&link.loops);
    // A program detects its CPU features once, and makes one `stdx.crypto` context of them and
    // its source of randomness, which every TLS configuration holds (decision 175). It sets
    // PSTATE.DIT on each thread that runs TLS, where an arm64 core has FEAT_DIT, and stdx then
    // states the thread's timing to chapulin. On x86-64 stdx states it for every core.
    var secure: SecureRandom = .{ .io = init.io };
    const cpu_features: platform.CpuFeatures = .detect();
    _ = platform.set_data_independent_timing(cpu_features, true);
    const crypto = stdx.crypto.init(cpu_features, secure.random());
    started_ns = link.now_ns(.server);
    try start_server(crypto);
    // The key's scalar is a secret, which the program wipes once no session uses it.
    defer key.wipe();
    try peers.init(&link, &datagram_link, crypto);
    try accept_closed();
    for (0..turns_max) |_| {
        try peers.turn();
        try server_turn();
        if (engine_closed) return check();
        // No byte and no datagram waits. A program sleeps here until a socket has bytes or a
        // deadline passes, whichever comes first.
        if (!link.pending() and !datagram_link.pending()) try link.wait(.server, sleep_ns());
    }
    return error.ExchangeUnfinished;
}

fn start_server(crypto: stdx.crypto.Context) !void {
    // RFC 9846 §4.3.2's cookie key, and the key that seals the tickets of §4.7.1, which a server
    // draws once, from the context's source, as the engine draws every value (decision 175).
    crypto.random.bytes(&cookie_key);
    crypto.random.bytes(&ticket_key);
    // The program reads its PEM files into memory itself, and `tls.pem` reads them out of it: the
    // chain, the end-entity first, and the key the end-entity certificate carries. `pem.key` takes
    // the key's scheme, here ecdsa_secp256r1_sha256, from the file.
    const chain = try tls.pem.chain(identity.chain_pem, &chain_der, &chain_space);
    try tls.pem.key(crypto, identity.key_pem, chain[0], &key);
    identities[0] = .{ .chain = chain, .key = &key };
    // The router starts in place. `.{}` would copy its whole default value, each entry's buffers
    // too, from a constant of the program's image (https://github.com/c4milo/colibri/issues/148).
    router.init();
    engine_config = .{
        // The CPU features the engine's codecs run on: the context's, which the program detected
        // once. colibri never asks the CPU (decision 169).
        .cpu_features = crypto.features,
        // The identity names no protocol: the engine offers h2 and h11 through ALPN over TCP,
        // as `protocols` allows by default, and names h3 for its QUIC connections.
        .tls = .{
            .identities = &identities,
            .cookie_key = &cookie_key,
            .ticket_key = &ticket_key,
            .crypto = crypto,
        },
        .tls_buffer = &tls_buffer,
        // Decision 110: timeouts bound how long a peer may hold a connection. The defaults suit a
        // server, and this one ends an idle connection sooner.
        .timeouts = .{ .idle_ns = idle_ns },
        // Each TLS connection advertises h3 on the server's UDP port (RFC 7838).
        .h3_alternative = .{ .port = peers.server_port },
        // Decision 143: each QUIC connection runs BBRv3, the default, and `.cubic` chooses CUBIC.
        // BBRv3 draws its probe waits from the context's source.
        .congestion_controller = .bbr,
        // Decision 149: RFC 9959's saved sets, which the program keeps (`server_resume.zig`).
        .resumes = resumes.provider(),
    };
    const now_ns = link.now_ns(.server);
    // One engine for every socket the program accepts and for its UDP socket, in storage the
    // program owns. `init` checks that the key signs, and every value the engine draws comes from
    // the context's source.
    try engine.init(&engine_config, .{ .unix_seconds = now_seconds, .monotonic_ns = now_ns });
    // One call for each socket the listener accepts, with the client's address, which accept(2)
    // gives and a route reads (decision 200). The socket runs TLS unless the program passes
    // `.tls = false`. The handle names the connection in every later call and event. Null says the
    // engine starts no connection, and a program then closes the socket.
    accepted = engine.accept(.{ .client_address = client_address }, now_ns) orelse return error.ExchangeWrong;
}

/// Accepts a second socket, which its peer closes before it sends a byte, as a port scan does.
/// This example has no link for it: only the calls a program makes for such a socket are here.
fn accept_closed() !void {
    const closed = engine.accept(.{}, link.now_ns(.server)) orelse return error.ExchangeWrong;
    // The peer closed the socket first, so the program closes its own end and tells the engine.
    // A program calls `transport_closed` then, and when a socket fails. The connection's `ended`
    // follows, with no `close`.
    engine.transport_closed(closed);
}

/// One turn of the server: fire the deadlines that passed, pass the engine what each socket
/// read, act on every event it reports, and send every queued datagram.
fn server_turn() !void {
    const input = try link.receive(.server);
    const now_ns = link.now_ns(.server);
    // Decision 110: a deadline bounds how long a peer may hold a connection. `on_instant` ends
    // each connection whose peer is late, at the instant the program woke at, and the `receive`
    // calls below report what that leaves the program to do.
    engine.on_instant(now_ns);
    try read_stream(input, now_ns);
    try read_datagrams(now_ns);
    // Both clients are done, so the server stops. `closed` follows once every connection ended.
    if (peers.closed() and !shut) {
        engine.shutdown(now_ns);
        shut = true;
    }
    try serve_all(.none, now_ns);
    for (0..datagrams_per_turn_max) |_| {
        const sent = engine.send_datagram(&datagram_output, now_ns) orelse break;
        try datagram_link.send(.server, sent.bytes);
    }
}

/// Passes the engine the bytes the TCP socket read, until it consumes nothing and reports
/// nothing.
fn read_stream(input: []u8, now_ns: u64) !void {
    var consumed: usize = 0;
    for (0..events_per_input_max) |_| {
        // The handle says which connection's socket read the bytes.
        const read: server.StreamBytes = .{ .connection = accepted, .bytes = input[consumed..] };
        engine.receive(.{ .stream = read }, now_ns, &received);
        consumed += received.consumed;
        const event = if (received.event) |*reported| reported else {
            if (received.consumed == 0) break;
            continue;
        };
        try serve(event, now_ns);
    }
    // What an event carried points into the queue, so the queue is consumed only now.
    link.consume(.server, consumed);
}

/// Passes the engine each datagram the UDP socket read, with the address it came from. Every
/// call of the turn takes the instant the program woke at, so no call gets an instant earlier than
/// the instant of the call before it.
fn read_datagrams(now_ns: u64) !void {
    for (0..datagrams_per_turn_max) |_| {
        const datagram = try datagram_link.receive(.server) orelse break;
        // The engine finds the connection the datagram's connection ID names, or starts one.
        try serve_all(.{ .datagram = .{ .bytes = datagram, .from = client_address } }, now_ns);
        datagram_link.consume(.server);
    }
}

/// Passes `input` to the engine, then takes every event it reports until it reports none.
fn serve_all(input: server.Input, now_ns: u64) !void {
    var rest = input;
    for (0..events_per_input_max) |_| {
        engine.receive(rest, now_ns, &received);
        rest = .none;
        try serve(if (received.event) |*event| event else return, now_ns);
    }
}

/// Acts on one event of the server. A request is answered by its id, which names the request's
/// connection too, in h11, h2 and h3 alike.
fn serve(event: *const server.Event, now_ns: u64) !void {
    switch (event.*) {
        .request => |request| try note_request(request),
        // The request is over. A `sent` result says its response is whole, and colibri reads none
        // of the program's bytes for it again. Over QUIC the client acknowledged every byte of it.
        .finished => |finished| app.done += @intFromBool(finished.result == .sent),
        else => {},
    }
    // The router takes each event of a request. It calls the route's function at the head, or for
    // the POST once its body ended. It sends what waits at `writable`, and frees the request's
    // entry at its `finished`. It hands back the events of the connections, the program's I/O.
    switch (router.handle(&app, &engine, event)) {
        .taken => {},
        .event => |other| switch (other.*) {
            // A TCP connection has bytes for its socket.
            .send => |connection| try flush(connection, now_ns),
            // RFC 9112 §9.6: the program closes only the write side of this TCP connection's
            // socket, and passes on what the socket reads. The `close` follows.
            .half_close => half_closes += 1,
            // colibri reads and writes nothing more on this TCP connection. A program closes the
            // socket once it has sent the bytes it took, and needs no call to the engine: the
            // connection's `ended` follows by itself.
            .close => closes += 1,
            // The connection is over, and its slot takes a later socket or client.
            .ended => |over| try count_ended(over, now_ns),
            // The shut-down engine holds no connection.
            .closed => engine_closed = true,
            else => return error.ExchangeWrong,
        },
    }
}

/// Notes a request's head before the router answers it.
fn note_request(request: server.Request) !void {
    std.debug.print("server: {s} {s}\n", .{ request.method, request.target });
    app.requests += 1;
    if (request.version.major == 3) {
        // The engine holds one QUIC connection at a time. A client can keep its connection
        // open after the response, so the server shortens its idle deadline, and the slot is
        // free sooner.
        try engine.set_timeouts(request.id.connection, .{ .idle_ns = idle_after_answer_ns });
    }
}

/// Answers a GET of `/greeting`. The router passes the program's context, the request context,
/// the request and the response. The router ends a response the function leaves open,
/// and `end` adds its Content-Length.
fn greet(_: *App, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    try response.body().writeAll(greeting);
    try response.end();
}

/// The path and the query of `/greetings/:name`, which the route names as `.path` and `.query`.
const Name = struct { name: []const u8 };
const Mark = struct { mark: []const u8 = "" };

/// Answers a GET of `/greetings/:name` with a greeting to the name, ended with the query's `mark`.
/// The router decodes the name and the query's pairs, and fills each struct by its field names.
/// The request context lends the two structs during this call.
fn greet_named(_: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    try response.body().print("hello, {s}{s}\n", .{ ctx.path(Name).name, ctx.query(Mark).mark });
    try response.end();
}

/// Sends the POST's content back. The router calls the function once the content ended, and
/// `request.body` reads the whole content, which the request's entry holds. The read never waits.
fn echo(_: *App, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    _ = try request.body.streamRemaining(response.body());
    try response.end();
}

/// A middleware of the route table, which the router calls before each route: it adds a `server`
/// header to each response a route writes. A middleware that answers the request itself, such as
/// with a 401, returns `.answered`, and the router calls no route.
const Brand = struct {
    pub fn on_request(_: *App, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !server.middleware.Next {
        try response.header("server", "colibri");
        return .next;
    }
};

/// A middleware that wraps each response's body writer: it counts the bytes a route writes, and
/// writes them on unchanged. Its `State` lives in the request's pool entry. A middleware that
/// codes a body, such as gzip, wraps the writer the same way, and writes the bytes it still holds
/// at the end, such as its last block, in `finish_response`.
const Counted = struct {
    pub const State = struct {
        writer: std.Io.Writer = undefined,
        inner: *std.Io.Writer = undefined,
        bytes: usize = 0,
    };

    pub fn wrap_response(_: *App, _: *server.RequestContext, state: *State, _: *const server.Request, _: *server.Response, inner: *std.Io.Writer) ?*std.Io.Writer {
        state.* = .{ .writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} }, .inner = inner };
        return &state.writer;
    }

    pub fn finish_response(app_state: *App, _: *server.RequestContext, state: *State) !void {
        app_state.counted += 1;
        app_state.request_body_bytes += state.bytes;
    }

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const state: *State = @alignCast(@fieldParentPtr("writer", writer));
        const written = try state.inner.writeSplat(data, splat);
        state.bytes += written;
        return written;
    }
};

/// Chooses the status after a route's error. No route of this server returns one.
fn on_error(_: *App, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// Sends the bytes `connection` has for its socket, after its `send` event. The engine returns the
/// bytes where it holds them, so the send copies none into a buffer of the program's
/// (decision 176). `sent_stream` then says how many the send took: 0 for one that failed. The
/// engine reports another `send` for any bytes left.
fn flush(connection: server.ConnectionHandle, now_ns: u64) !void {
    // This example has one TCP link, so only the connection it carries may have bytes to send.
    if (connection != accepted) return error.ExchangeWrong;
    const output = engine.output_stream(connection, now_ns);
    link.send(.server, output) catch |failure| {
        engine.sent_stream(connection, 0, now_ns);
        return failure;
    };
    engine.sent_stream(connection, output.len, now_ns);
}

/// Counts a connection that is over. `failed` says colibri closed it because its peer broke a
/// protocol rule or its record layer failed, which does not happen here. `reason` names the
/// deadline or the limit colibri closed it for: here the idle deadline of the QUIC connection
/// alone, which `set_timeouts` shortened, so it passes before `idle_ns` could.
fn count_ended(over: server.Ended, now_ns: u64) !void {
    if (over.failed) return error.ExchangeWrong;
    connections_ended += 1;
    const reason = over.reason orelse return;
    if (now_ns - started_ns >= idle_ns) return error.ExchangeWrong;
    const name = switch (reason) {
        inline else => |value| @tagName(value),
    };
    std.debug.print("server: closed for {s}\n", .{name});
    if (!std.meta.eql(reason, .{ .timeout = .idle })) return error.ExchangeWrong;
    idle_ended += 1;
}

/// How long the server and its clients may sleep: until the soonest deadline of either, and never
/// longer than `wait_ns_max`. `server_turn` then calls `on_instant`.
fn sleep_ns() u64 {
    var wait_ns: u64 = wait_ns_max;
    if (engine.deadline_ns()) |deadline_ns| {
        wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.server));
    }
    if (peers.deadline_ns()) |deadline_ns| {
        wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.client));
    }
    // A wait of 0 would poll, so the shortest sleep is one nanosecond.
    return @max(wait_ns, 1);
}

/// The sockets the server accepts, the QUIC connection, and the requests the clients send.
const connections_count = 3;
const requests_count = 6;
/// The responses a route wrote, through `Counted`: the greeting over TCP and over QUIC, the note,
/// and the greeting to a name. The router answers the other two itself.
const routed_count = 4;
const routed_bytes = 2 * greeting.len + note.len + peers.named_greeting.len;

/// The clients saw what the server sent. The server saw each response done, one `close`, and
/// every connection end, the QUIC one at its idle deadline.
fn check() Error!void {
    const answered = app.requests == requests_count and app.done == requests_count and
        app.counted == routed_count and app.request_body_bytes == routed_bytes;
    const over = closes == 1 and connections_ended == connections_count and idle_ended == 1 and
        resumes.taken == 1 and resumes.put_back == 1;
    if (peers.check() and answered and over) {
        std.debug.print("server_exchange: every octet arrived as sent\n", .{});
        return;
    }
    std.debug.print("server_exchange: requests {d}, done {d}, counted {d}, bytes {d}, closes {d}, ended {d}, idle {d}, taken {d}, put {d}\n", .{
        app.requests, app.done, app.counted, app.request_body_bytes, closes, connections_ended, idle_ended, resumes.taken, resumes.put_back,
    });
    return error.ExchangeWrong;
}
