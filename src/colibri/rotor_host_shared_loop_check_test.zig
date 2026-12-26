//! The cases of `.shared` (decision 205) for `zig build colibri-loop-check`
//! (build/colibri_loop_check.zig, design §8 step 151). `zig build colibri-hosted-check` compiles two of
//! them against `colibri` with no Rotor (build/colibri_hosted_check.zig).
//! It is a test file, which no library module imports. The build option `case` names one case:
//! - Each case but the `halt_` ones calls a function that `.shared` does not have. Its compile
//!   must fail with colibri's message.
//! - `halt_shared_deinit_early`: `deinit` before `stopped()` (decision 159, rule 2).
//! - `halt_shared_reactor_full`: a reactor whose one operation the program itself took.
//! - `halt_shared_after_deinit`: a call on an object that left the reactor.
//! - `halt_shared_h3_without_identity`: a server for h3 alone whose configuration names no identity.
const std = @import("std");
const colibri = @import("colibri");
const rotor = @import("rotor");
const server = @import("server");
const client = @import("client");
const stdx = @import("stdx");
const case = @import("loop_case").case;
const platform = stdx.platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Server = colibri.Server(.{ .tcp_connections = 1, .quic_connections = 0 }, .shared);
const H3Server = colibri.Server(.{ .tcp_connections = 0, .quic_connections = 1 }, .shared);
const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1 }, .shared);
var shared_server: Server align(@alignOf(Server)) = undefined;
var h3_server: H3Server align(@alignOf(H3Server)) = undefined;
var shared_client: Client align(@alignOf(Client)) = undefined;

const Reactor = rotor.Reactor(rotor.Loop);
/// One operation, which is fewer than the server's `operations_max`.
const small: Reactor.Options = .{ .loop = .{ .operations = 1 } };
var memory: [Reactor.memory_bytes(&small)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [small.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
const shares = 100;
/// More ticks than an idle server takes to stop.
const ticks_max = 16;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/", answer },
    },
};
/// Bytes of each request's response memory, which holds the empty answer of the route.
const response_buffer_bytes = 64;
const Router = server.Router(void, routes, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};

fn answer(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.end();
}

/// RFC 9110 §15.6.1: a route's function that fails answers 500 (Internal Server Error).
fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

/// Makes the small reactor, whose clock has a reading, and starts `object` on it.
fn serve_on_small(object: anytype) !void {
    try reactor.init(&memory, &small);
    const group = try reactor.reserve_scheduling_group(shares);
    _ = try reactor.tick(&events, 0);
    try object.init(&.{ .loop = reactor.shared(), .group = group, .unix_seconds = 0, .engine = .{ .cpu_features = .none() } }, &router, &context);
}

/// Starts the server. The next tick takes its first turn, which accepts.
fn serve() !void {
    try serve_on_small(&shared_server);
}

const cases = struct {
    pub fn shared_server_run() !void {
        try shared_server.run();
    }

    pub fn shared_server_turn() !void {
        _ = shared_server.turn(0, &.{});
    }

    pub fn shared_server_complete() !void {
        shared_server.complete(&.{ .id = @enumFromInt(0), .result = .closed }, 0);
    }

    pub fn shared_client_run() !void {
        try shared_client.run();
    }

    pub fn shared_client_fetch() !void {
        _ = try shared_client.fetch(&.{ .path = "/" });
    }

    pub fn shared_client_turn() !void {
        _ = shared_client.turn(0, &.{});
    }

    pub fn shared_client_complete() !void {
        shared_client.complete(&.{ .id = @enumFromInt(0), .result = .closed }, 0);
    }

    pub fn private_exporter() !void {
        _ = colibri.TraceExporter(.{ .kind = .private });
    }

    pub fn halt_shared_deinit_early() !void {
        try serve();
        shared_server.deinit();
    }

    pub fn halt_shared_reactor_full() !void {
        try serve();
        _ = reactor.submit(&.{rotor.Operation.timer(0, rotor.constants.ns_per_s, 0)}, &.{});
        _ = try reactor.tick(&events, 0);
    }

    pub fn halt_shared_after_deinit() !void {
        try serve();
        shared_server.shutdown();
        for (0..ticks_max) |_| {
            if (shared_server.stopped()) break;
            _ = try reactor.tick(&events, rotor.constants.ns_per_s);
        }
        shared_server.deinit();
        shared_server.shutdown();
    }

    pub fn halt_shared_h3_without_identity() !void {
        try serve_on_small(&h3_server);
    }
};

pub fn main() !void {
    try @field(cases, case)();
    // A halt case that returns broke its rule with no halt.
    if (std.mem.startsWith(u8, case, "halt_")) return error.NoHalt;
}
