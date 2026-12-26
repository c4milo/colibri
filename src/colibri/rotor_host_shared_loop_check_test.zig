//! The cases of `.shared` (decision 204) for `zig build colibri-loop-check`
//! (build/colibri_loop_check.zig, design §8 step 150). `zig build colibri-hosted-check` compiles two of
//! them against `colibri` with no Rotor (build/colibri_hosted_check.zig).
//! It is a test file, which no library module imports. The build option `case` names one case:
//! - Each case but the `halt_` ones calls a function that `.shared` does not have, or asks for a QUIC
//!   connection. Its compile must fail with colibri's message.
//! - `halt_shared_deinit_early`: `deinit` before `stopped()` (decision 159, rule 2).
//! - `halt_shared_reactor_full`: a reactor with too few operations for the server and its peer.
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
const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1 }, .shared);
var shared_server: Server align(@alignOf(Server)) = undefined;
var shared_client: Client align(@alignOf(Client)) = undefined;

const Reactor = rotor.Reactor(rotor.Loop);
/// One operation: the server's accept takes it, so its next one finds the reactor full.
const small: Reactor.Options = .{ .loop = .{ .operations = 1 } };
var memory: [Reactor.memory_bytes(&small)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [small.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
const shares = 100;
const ticks_max = 100;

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

/// 127.0.0.1 (RFC 791 §3.2).
const loopback_word: u32 = 0x7f00_0001;
const loopback: [@sizeOf(u32)]u8 = @bitCast(std.mem.nativeToBig(u32, loopback_word));

/// Starts the server on the small reactor, and ticks until its accept is in flight.
fn serve() !void {
    try reactor.init(&memory, &small);
    const group = try reactor.reserve_scheduling_group(shares);
    _ = try reactor.tick(&events, 0);
    try shared_server.init(&.{ .loop = reactor.shared(), .group = group, .unix_seconds = 0, .engine = .{ .cpu_features = .none() } }, &router, &context);
    _ = try reactor.tick(&events, 0);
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

    pub fn shared_server_quic() !void {
        _ = @sizeOf(colibri.Server(.{ .tcp_connections = 1, .quic_connections = 1 }, .shared));
    }

    pub fn shared_client_quic() !void {
        _ = @sizeOf(colibri.Client(.{ .tcp_connections = 1, .requests = 1 }, .shared));
    }

    pub fn halt_shared_deinit_early() !void {
        try serve();
        shared_server.deinit();
    }

    /// A peer connects, so the server's receive and its next accept need two operations.
    pub fn halt_shared_reactor_full() !void {
        try serve();
        const address = rotor.Address.ipv4(loopback, shared_server.port());
        const peer = try std.Thread.spawn(.{}, connect, .{address});
        peer.detach();
        for (0..ticks_max) |_| _ = try reactor.tick(&events, rotor.constants.ns_per_s);
    }

    /// Connects to `address` on a loop of its own, and keeps the socket open.
    fn connect(address: rotor.Address) void {
        const options: rotor.Loop.Options = .{ .operations = 1 };
        var loop_memory: [rotor.Loop.memory_bytes(&options)]u8 align(rotor.memory_alignment) = undefined;
        var loop: rotor.Loop = undefined;
        loop.init(&loop_memory, &options) catch return;
        const socket = rotor.sync.open_socket(.ipv4) catch return;
        _ = loop.submit(&.{rotor.Operation.connect(0, socket, &address)}, &.{});
        var taken: [1]rotor.Event = undefined;
        for (0..ticks_max) |_| _ = loop.tick(&taken, rotor.constants.ns_per_s) catch return;
    }
};

pub fn main() !void {
    try @field(cases, case)();
    // A halt case that returns broke its rule with no halt.
    if (std.mem.startsWith(u8, case, "halt_")) return error.NoHalt;
}
