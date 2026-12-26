//! The server that `server.zig`'s tests place, outside any stack frame, and a router of one route.
//! Test-only.
//!
//! The server is not `threadlocal`. glibc places the static TLS of each new thread on that
//! thread's stack, and `pthread_create` returns EINVAL when the stack cannot hold it. The default
//! server is about 58 MB, and `std.Thread.spawn` asks for a stack of 16 MiB. So a `threadlocal`
//! server stops each test of this module that spawns a thread, on Linux only.
const server = @import("server");
const server_module = @import("server.zig");

const Server = server_module.Server(.{ .reactor = .private });

pub var test_server: Server align(@alignOf(Server)) = undefined;

const Hosted = server_module.Server(.{ .tcp_connections = 1, .quic_connections = 0, .reactor = .hosted });

/// A hosted server with one TCP socket and no QUIC, which the test of decision 161 places.
pub var hosted_server: Hosted align(@alignOf(Hosted)) = undefined;

/// Space for the TLS sessions of a test server's TCP connections over TLS: four at once
/// (decision 167). One server of the tests runs at a time.
pub var tls_buffer: [server.Config.tls_buffer_len(tls_sessions)]u8 = undefined;
const tls_sessions = 4;

/// RFC 9110 §15.6.1: 500 (Internal Server Error).
const internal_server_error: server.Status = .internal_server_error;
/// The space of the router's one response, which holds a head and no body.
const response_buffer_bytes = 64;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/", answer },
    },
};

/// A router that answers a GET of `/` with an empty 200, and its context.
pub const Router = server.Router(void, routes, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });
pub var router: Router align(@alignOf(Router)) = .{};
pub var context: void = {};

fn answer(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}
