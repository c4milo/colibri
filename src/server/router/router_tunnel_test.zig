//! The tests of a stream route that holds the tunnel of a WebSocket upgrade (decision 191): the
//! router runs on the engine of the TCP tests. The route answers a request that asks the upgrade
//! with a 101, and writes each byte of the tunnel back. Test-only.
const std = @import("std");
const http = @import("http");
const support = @import("../engine/engine_tcp_test_support.zig");
const event = @import("../event.zig");
const Response = @import("../response/response.zig").Response;
const RequestBodyStream = @import("../request_body_stream.zig").RequestBodyStream;
const RequestContext = @import("../request_context.zig").RequestContext;
const Router = @import("router.zig").Router;

const testing = std.testing;
const engine = &support.engine;

const upgrade_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
const accept_value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const switched = "HTTP/1.1 101 Switching Protocols\r\nsec-websocket-accept: " ++ accept_value ++ "\r\n" ++
    "upgrade: websocket\r\nconnection: Upgrade\r\n\r\n";

/// The path whose route writes `greeting` in `on_request`, after it set the 101.
const greeting_path = "/greet";
const greeting = "hi";
/// The byte that makes the route end its response, which closes the tunnel.
const quit = 'q';
/// Pieces of one event that the route reads at most.
const pieces_max = 16;
/// Bytes of an entry's response memory, body memory and header memory.
const response_buffer_bytes = 256;
const request_body_bytes = 16;
const request_header_bytes = 256;

const switching_protocols: http.Status = .switching_protocols;
const upgrade_required: http.Status = .upgrade_required;
const internal_server_error: http.Status = .internal_server_error;

/// What the route did.
const App = struct {
    data_calls: usize = 0,
    received: usize = 0,
    body_ended: bool = false,
    /// Headers that the response took after its 101 went out.
    late_headers: usize = 0,
    result: ?event.Result = null,
};

/// Answers a request that asks the upgrade with a 101, and writes each byte of the tunnel back.
/// A piece that holds `quit` ends the response.
const Echo = struct {
    pub const State = struct { pieces: usize = 0 };

    pub fn on_request(_: *App, _: *RequestContext, _: *State, request: *const event.Request, response: *Response) !void {
        if (!request.websocket) {
            // RFC 9110 §15.5.22: the request needs the upgrade.
            response.status = upgrade_required;
            return response.end();
        }
        response.status = switching_protocols;
        try response.header("sec-websocket-accept", accept_value);
        // A route may write the tunnel's first bytes with the 101.
        if (!std.mem.eql(u8, request.path.?, greeting_path)) return;
        const writer = response.body();
        try writer.writeAll(greeting);
        try writer.flush();
    }

    pub fn on_data(seen: *App, _: *RequestContext, state: *State, body: *RequestBodyStream, response: *Response) !void {
        seen.data_calls += 1;
        if (response.header("late", "line")) |_| {
            seen.late_headers += 1;
        } else |_| {}
        // Bounded: each pass takes one piece of the bytes that arrived.
        for (0..pieces_max) |_| {
            const piece = body.next() orelse break;
            state.pieces += 1;
            seen.received += piece.len;
            const writer = response.body();
            try writer.writeAll(piece);
            try writer.flush();
            if (std.mem.indexOfScalar(u8, piece, quit) != null) return response.end();
        }
        seen.body_ended = seen.body_ended or body.ended();
    }

    pub fn on_finished(seen: *App, _: *RequestContext, _: *State, result: event.Result) void {
        seen.result = result;
    }
};

/// Answers each request with a 101, whether it asks the upgrade or not.
const Always = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.status = switching_protocols;
    }

    pub fn on_data(seen: *App, _: *RequestContext, _: *State, _: *RequestBodyStream, _: *Response) !void {
        seen.data_calls += 1;
    }

    pub fn on_finished(seen: *App, _: *RequestContext, _: *State, result: event.Result) void {
        seen.result = result;
    }
};

/// A function route, which the router ends when the function returns.
fn once(_: *App, _: *RequestContext, _: *const event.Request, response: *Response) !void {
    response.status = switching_protocols;
    try response.header("sec-websocket-accept", accept_value);
}

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, response: *Response) void {
    response.status = internal_server_error;
}

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/chat", Echo },
        .{ .get, greeting_path, Echo },
        .{ .get, "/always", Always },
        .{ .get, "/once", once },
    },
};

const Pool = Router(App, routes, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = request_body_bytes, .request_header_bytes = request_header_bytes });

var router: Pool align(@alignOf(Pool)) = .{};
var app: App align(@alignOf(App)) = .{};

/// Passes each request's event the engine reports to the router, as a program's loop does.
fn take(reported: event.Event) void {
    _ = router.handle(&app, engine, &reported);
}

/// Starts the engine with the router as its program, and accepts one cleartext connection.
fn start() !event.ConnectionHandle {
    try support.start(null, .{});
    support.program = take;
    router = .{};
    app = .{};
    return engine.accept(.{ .tls = false }, support.now_ns).?;
}

test "decision 191: a stream route answers the upgrade with a 101, and its body is the tunnel" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, upgrade_request));
    // The 101 goes out with no body byte, and `on_data` does not run for the request's end.
    try testing.expectEqualStrings(switched, support.sent_of(handle.slot));
    try testing.expectEqual(0, app.data_calls);
    // Each piece of the tunnel's bytes reaches `on_data`, which finds no end of the body.
    try testing.expectEqual(0, support.give(handle, "abc"));
    try testing.expectEqual(0, support.give(handle, "de"));
    try testing.expectEqualStrings(switched ++ "abcde", support.sent_of(handle.slot));
    try testing.expectEqual(2, app.data_calls);
    // RFC 9110 §15.2.2: the 101 closed the headers, so `on_data` adds none.
    try testing.expectEqual(0, app.late_headers);
    try testing.expect(!app.body_ended);
    try testing.expectEqual(null, app.result);
    try testing.expectEqual(null, support.nth(.close, 0));
    // The end of the route's response closes the connection, once its bytes are out.
    try testing.expectEqual(0, support.give(handle, "fq"));
    try testing.expectEqualStrings(switched ++ "abcdefq", support.sent_of(handle.slot));
    try testing.expectEqual(event.Result.sent, app.result.?);
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expect(support.nth(.close, 0) != null);
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "decision 191: a route that writes with its 101 holds the tunnel all the same" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "GET /greet HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"));
    try testing.expectEqualStrings(switched ++ greeting, support.sent_of(handle.slot));
    // The request's end at its head ends no body of the tunnel.
    try testing.expectEqual(0, app.data_calls);
    try testing.expectEqual(null, app.result);
    try testing.expectEqual(0, support.give(handle, "abc"));
    try testing.expectEqualStrings(switched ++ greeting ++ "abc", support.sent_of(handle.slot));
    try testing.expectEqual(null, support.nth(.close, 0));
}

test "decision 191: the route's request with no upgrade is a request as any other" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "GET /chat HTTP/1.1\r\nHost: example.test\r\n\r\n"));
    try testing.expect(std.mem.startsWith(u8, support.sent_of(handle.slot), "HTTP/1.1 426 Upgrade Required\r\n"));
    try testing.expectEqual(event.Result.sent, app.result.?);
    // RFC 9112 §9.3: the connection stays in HTTP/1.1, and serves the upgrade next.
    try testing.expectEqual(null, support.nth(.close, 0));
    app.result = null;
    const before = support.sent_of(handle.slot).len;
    try testing.expectEqual(0, support.give(handle, upgrade_request ++ "abc"));
    try testing.expectEqualStrings(switched ++ "abc", support.sent_of(handle.slot)[before..]);
}

test "decision 191: the close of the transport ends the tunnel's request as cancelled" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, upgrade_request ++ "abc"));
    try testing.expectEqualStrings(switched ++ "abc", support.sent_of(handle.slot));
    engine.transport_closed(handle);
    support.collect();
    try testing.expectEqual(event.CancelReason.closed, app.result.?.cancelled);
    try testing.expect(support.nth(.ended, 0) != null);
}

test "decision 191: a function route ends its response, so its 101 opens the tunnel and closes it" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "GET /once HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"));
    try testing.expectEqualStrings(switched, support.sent_of(handle.slot));
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expect(support.nth(.close, 0) != null);
}

test "RFC 9110 §7.8: a route's 101 to a request that asked no upgrade cancels the request" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "GET /once HTTP/1.1\r\nHost: example.test\r\n\r\n"));
    // The engine refuses the head, so no byte of a 101 leaves.
    try testing.expectEqualStrings("", support.sent_of(handle.slot));
    try testing.expect(support.nth(.cancelled, 0) != null);
}

test "RFC 9110 §7.8: a stream route's 101 to a request that asked no upgrade cancels it too" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "GET /always HTTP/1.1\r\nHost: example.test\r\n\r\n"));
    try testing.expectEqualStrings("", support.sent_of(handle.slot));
    try testing.expectEqual(event.CancelReason.program, app.result.?.cancelled);
    try testing.expectEqual(0, app.data_calls);
}
