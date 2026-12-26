//! Example: a program serves a route table through `colibri.Server`, and fetches from it through
//! `colibri.Client`. `colibri` is the one module of colibri that binds sockets and runs a loop
//! (decisions 150 and 153).
//!
//! Each is `.private`: it runs on colibri's own Rotor loop (decision 159).
//!
//! The server gets a host, a port, its identity, its CPU and the router, and `init` binds. Port 0
//! asks the system for a port, which `port()` returns. `run` serves on the thread that calls it,
//! through Rotor's loop, until another thread calls `shutdown`. With an identity the server speaks
//! h11 and h2 over TLS, as ALPN selects, and h3 on the UDP socket of the same port.
//!
//! The client gets the server's destination, its addresses and its port, a pool's configuration
//! and the program's handler. The program hands it requests, calls `shutdown`, and calls `run`,
//! which returns once each exchange has finished. `fetch` runs one exchange in one call.
//!
//! The run goes in this order:
//! 1. The program places the server and calls `init` on 127.0.0.1, port 0, with the test identity
//!    and the router of a route table.
//! 2. A thread of its own calls `run`.
//! 3. A `colibri.Client` sends two GETs over h11, then over h2, then over h3, and the program
//!    checks each response byte for byte.
//! 4. A client with no handler hands the pool one request and cancels it, and runs one GET
//!    through `fetch`. Its `deinit` stops the loop that `fetch` made.
//! 5. The program calls `shutdown`, and the server's `run` returns once each connection has
//!    closed.
//! 6. The program calls `deinit`, which wipes the private key and the cookie key. `run` has
//!    closed the sockets, and `deinit` closes neither again.
//!
//! This example binds loopback sockets, which decision 96 as amended allows for `colibri` alone.
//! The test identity stands in for the certificate and the key a program reads from its files.
//!
//! Run it with `zig build example-colibri_server`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
// `colibri` names each library module, so the program imports no other module of colibri
// (decision 170).
const server = colibri.server;
const client = colibri.client;
const tls = colibri.tls;
const stdx = @import("stdx");
const platform = stdx.platform;
const identity = @import("identity");

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The program's own state, which each route's function gets: the requests it took and the
/// requests it answered.
const App = struct {
    taken: u32 = 0,
    answered: u32 = 0,
};
var app: App align(@alignOf(App)) = .{};

/// The server's table of routes, which the compiler builds and checks.
const routes = .{
    .error_handler = on_error,
    .Values = Values,
    .middleware = .{Numbered},
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .get, "/greetings/:name", greet_named, .{ .path = Name } },
    },
};

/// The router's pool: an entry for each request at once, with space for its response. No route
/// takes a request with a body, so the router keeps no copy of a header (`request_header_bytes`).
const Router = server.Router(App, routes, .{ .requests = connections, .response_buffer_bytes = 256, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = undefined;

/// A server that holds four TCP connections and four QUIC connections, on colibri's own loop. The
/// program places the server once, outside any stack frame, and does not move it.
const connections = 4;
const Server = colibri.Server(.{ .tcp_connections = connections, .quic_connections = connections, .reactor = .private });
var http_server: Server align(@alignOf(Server)) = undefined;
/// Space for the TLS session of each TCP connection over TLS the server holds at once (decision
/// 167). A server that serves no TLS over TCP passes no buffer.
var tls_buffer: [server.Config.tls_buffer_len(connections)]u8 = undefined;

/// The client, placed the same way. The default capacity holds one TCP connection, one QUIC
/// connection, and `client.constants.limits.requests_max` requests at once.
const Client = colibri.Client(.{ .reactor = .private });
var http_client: Client align(@alignOf(Client)) = undefined;

/// The server's address, which a program gets from its resolver: 127.0.0.1, with port 0 as a
/// destination names its addresses. colibri looks up no name (decision 100).
const loopback = [_]u8{ 127, 0, 0, 1 };
const server_addresses = [_]client.Address{.init(&loopback, 0)};

/// The origin the client names, and the root it trusts for it.
const origin = "localhost";
const anchors = [_]tls.Anchor{.{ .subject = identity.root_name, .spki = identity.root_spki }};
/// Seconds since 1970, which a program reads from its clock: the client judges each chain's dates
/// at this instant.
const now_seconds = identity.now_seconds;

const greeting = "hello from colibri\n";
const named_greeting = "hello, colibri!\n";
/// RFC 9110 §15.3.1: 200 (OK), and §15.6.1: 500 (Internal Server Error).
const ok: client.Status = .ok;
const internal_server_error: server.Status = .internal_server_error;
/// The space for each response's body.
const body_len_max = 256;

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
    // A program's code that takes a request context runs with no router, as in a test.
    try check_numbered();
    router.init();
    // A program detects its CPU features once, for the codecs (decision 169) and for TLS. It makes
    // one `stdx.crypto` context of them and the system's entropy, which the server and the
    // client's TLS value hold (decision 175). A server given no `crypto` makes its own of
    // `engine.cpu_features` and the system's entropy. On arm64 each thread that runs TLS sets
    // PSTATE.DIT, where the core has FEAT_DIT, and stdx then states the thread's timing.
    var secure: SecureRandom = .{ .io = init.io };
    const cpu_features: platform.CpuFeatures = .detect();
    _ = platform.set_data_independent_timing(cpu_features, true);
    const crypto = stdx.crypto.init(cpu_features, secure.random());
    try http_server.init(&.{
        .host = "127.0.0.1",
        .port = 0,
        .identity = .{ .chain = identity.chain_pem, .key = identity.key_pem },
        .crypto = crypto,
        .unix_seconds = now_seconds,
        .engine = .{ .tls_buffer = &tls_buffer, .cpu_features = cpu_features },
    }, &router, &app);
    defer http_server.deinit();
    const thread = try std.Thread.spawn(.{}, serve, .{cpu_features});
    defer thread.join();
    defer http_server.shutdown();

    // h11 alone: ALPN offers `http/1.1`. Then h11 and h2, and the server selects h2. Then every
    // version: by default the client opens TCP first, and with `.prefer = .quic` QUIC first.
    try fetch(crypto, .{ .h2 = false, .h3 = false }, .h11);
    try fetch(crypto, .{ .h3 = false }, .h2);
    try fetch(crypto, .{}, .h2);
    try fetch(crypto, .{ .prefer = .quic }, .h3);
    try fetch_one(crypto);
    std.debug.print("colibri_server: two GETs over h11, h2 and h3, and one fetch, to port {d}\n", .{http_server.port()});
}

/// Runs the server until `shutdown`, on the thread that calls it, which runs its TLS sessions and
/// so sets its own PSTATE.DIT first.
fn serve(cpu_features: platform.CpuFeatures) void {
    _ = platform.set_data_independent_timing(cpu_features, true);
    http_server.run() catch |failure| std.debug.panic("run failed: {t}", .{failure});
}

/// What the program keeps for its two exchanges, and what its handler records. The client writes
/// each response from `request` until its `finished` event.
const Fetch = struct {
    requests: [2]client.Request = .{
        .{ .method = "GET", .path = "/greeting" },
        .{ .method = "GET", .path = "/greetings/colibri" },
    },
    responses: [2]client.Response = undefined,
    bodies: [2][body_len_max]u8 = undefined,
    finished: u32 = 0,
    protocol: ?client.Protocol = null,

    /// `run` calls it on the loop's thread for each exchange that ended.
    pub fn on_finished(self: *Fetch, _: *Client, _: client.Finished) void {
        self.finished += 1;
    }

    /// `run` calls it for the connection that takes the exchanges, since the handler declares it.
    pub fn on_connected(self: *Fetch, _: *Client, connected: client.Connected) void {
        self.protocol = connected.protocol;
    }
};
var fetched: Fetch align(@alignOf(Fetch)) = .{};

/// Sends the two GETs through a client that speaks `protocols`, over TLS to the server, and checks
/// that `expected` carried them and that each response arrived byte for byte.
fn fetch(crypto: stdx.crypto.Context, protocols: client.Protocols, expected: client.Protocol) !void {
    try http_client.init(&.{
        .destination = .{ .addresses = &server_addresses, .port = http_server.port() },
        .pool = .{
            .cpu_features = crypto.features,
            .authority = origin,
            .protocols = protocols,
            .tls = .{ .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = origin } }, .crypto = crypto },
        },
        .unix_seconds = now_seconds,
    }, &fetched);
    defer http_client.deinit();
    fetched = .{};
    for (&fetched.requests, &fetched.responses, &fetched.bodies) |*request, *response, *body| {
        response.* = .{ .body = body };
        _ = try http_client.request(request, response);
    }
    // `run` returns once both exchanges have finished and each connection has closed.
    http_client.shutdown();
    try http_client.run();
    if (fetched.finished != 2 or fetched.protocol != expected) return error.FetchWrong;
    try expect_response(greeting, &fetched.responses[0]);
    try expect_response(named_greeting, &fetched.responses[1]);
}

/// Runs one GET through `fetch` on a client with no handler, over h2. Before it, the program
/// hands the pool one request and cancels it, so that exchange never ends.
fn fetch_one(crypto: stdx.crypto.Context) !void {
    try http_client.init(&.{
        .destination = .{ .addresses = &server_addresses, .port = http_server.port() },
        .pool = .{
            .cpu_features = crypto.features,
            .authority = origin,
            .protocols = .{ .h3 = false },
            .tls = .{ .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = origin } }, .crypto = crypto },
        },
        .unix_seconds = now_seconds,
    }, null);
    // `deinit` stops the loop that `fetch` made: the connection closes.
    defer http_client.deinit();
    var dropped_body: [body_len_max]u8 = undefined;
    var dropped: client.Response = .{ .body = &dropped_body };
    const id = try http_client.request(&fetched.requests[1], &dropped);
    http_client.cancel(id);
    var body: [body_len_max]u8 = undefined;
    const got = try http_client.fetch(&.{ .path = "/greeting", .response_body = &body });
    if (got.result != .response or got.status != ok) return error.ResponseWrong;
    if (!std.mem.eql(u8, greeting, body[0..got.body_len])) return error.ResponseWrong;
    // The cancelled exchange never ended, and its memory is the program's again.
    if (dropped.result != .pending) return error.CancelWrong;
}

fn expect_response(expected: []const u8, response: *const client.Response) !void {
    if (response.result != .response or response.status != ok) return error.ResponseWrong;
    const actual = response.body_received();
    if (std.mem.eql(u8, expected, actual)) return;
    std.debug.print("colibri_server: expected {f}\ncolibri_server: got {f}\n", .{ std.zig.fmtString(expected), std.zig.fmtString(actual) });
    return error.ResponseWrong;
}

/// What a middleware learns about one request, for the route of that request. The route table
/// names the type as `.Values`, and each request starts with these defaults.
const Values = struct {
    /// The number of the request among those the server took, which `Numbered` writes.
    number: u32 = 0,
};

/// A middleware of the route table: it numbers each request in the request's own values. The
/// program's state is one for every request, and the values are one for each.
const Numbered = struct {
    pub fn on_request(state: *App, ctx: *server.RequestContext, _: *const server.Request, _: *server.Response) !server.middleware.Next {
        number(state, ctx);
        return .next;
    }

    /// Gives the request the next number.
    fn number(state: *App, ctx: *server.RequestContext) void {
        state.taken += 1;
        ctx.values(Values).number = state.taken;
    }
};

/// Calls `Numbered.number` as a test of the program's code does: `RequestContext.init` makes a
/// context that lends values of the test's own, with no router.
fn check_numbered() !void {
    var state: App = .{};
    var values: Values = .{};
    const id: server.RequestId = .{ .connection = .{ .slot = 0, .generation = 0 }, .number = 1 };
    var ctx: server.RequestContext = .init(id, Values, &values);
    Numbered.number(&state, &ctx);
    if (values.number != 1) return error.RequestNotNumbered;
}

/// Answers a GET of `/greeting`. The router ends a response the function leaves open, and `end`
/// adds its Content-Length.
fn greet(state: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    // `Numbered` ran before the route, so the request's values hold its number.
    if (ctx.values(Values).number != state.taken) return error.RequestNotNumbered;
    state.answered += 1;
    try response.header("content-type", "text/plain");
    try response.body().writeAll(greeting);
    try response.end();
}

/// The parameter of `/greetings/:name`, which the route names as its `.path`.
const Name = struct { name: []const u8 };

/// Answers a GET of `/greetings/:name` with a greeting to the name. The request context lends the
/// route's path during this call.
fn greet_named(state: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    state.answered += 1;
    try response.header("content-type", "text/plain");
    try response.body().print("hello, {s}!\n", .{ctx.path(Name).name});
    try response.end();
}

/// Answers 500 when a route's function fails.
fn on_error(_: *App, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}
