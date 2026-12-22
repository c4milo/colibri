//! The tests of a stream route's timer (decision 192, design §8 step 125): the router runs on the
//! engine of the TCP tests. A callback sets the request's timer with `Response.set_timer`, the
//! route's `on_timer` runs once when it has passed, and the router holds a response that waits
//! for it. Test-only.
const std = @import("std");
const h2 = @import("h2");
const http = @import("http");
const support = @import("../engine/engine_tcp_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");
const server_constants = @import("../constants.zig");
const event = @import("../event.zig");
const Response = @import("../response/response.zig").Response;
const RequestBodyStream = @import("../request_body_stream.zig").RequestBodyStream;
const RequestContext = @import("../request_context.zig").RequestContext;
const Router = @import("router.zig").Router;

const testing = std.testing;
const engine = &support.engine;

/// The span of each timer: sooner than a deadline of decision 110, 10 s at the least.
const span_ns: u64 = span_seconds * server_constants.nanoseconds_per_second;
const span_seconds = 3;
/// What `on_timer` writes each time, and the timers the route `Ticks` sets for one request.
const tick = "tick\n";
const ticks: usize = 3;
/// Bytes of an entry's response memory, body memory and header memory.
const response_buffer_bytes = 256;
const request_body_bytes = 16;
const request_header_bytes = 256;
/// Pieces of one body event that a route reads at most.
const pieces_max = 16;
/// Bytes of the response that the route `Ended` writes: twice what the h2 peer's window takes.
const small_window: u32 = 100;
const ended_content: [small_window + small_window]u8 = @splat('e');
const stream_id: u32 = 1;

const switching_protocols: http.Status = .switching_protocols;
const internal_server_error: http.Status = .internal_server_error;

/// What the routes did.
const App = struct {
    timer_calls: usize = 0,
    next_calls: usize = 0,
    data_calls: usize = 0,
    result: ?event.Result = null,
};

fn write(response: *Response, bytes: []const u8) !void {
    const writer = response.body();
    try writer.writeAll(bytes);
    try writer.flush();
}

/// Writes `tick` at each timer, `ticks` times, and sets no timer after the last: the router ends
/// the response of a route with no `next`.
const Ticks = struct {
    pub const State = struct { left: usize = ticks };

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
    }

    pub fn on_timer(seen: *App, _: *RequestContext, state: *State, response: *Response) !void {
        seen.timer_calls += 1;
        try write(response, tick);
        state.left -= 1;
        if (state.left > 0) response.set_timer(span_ns);
    }

    pub fn on_finished(seen: *App, _: *RequestContext, _: *State, result: event.Result) void {
        seen.result = result;
    }
};

/// A route with `next`, which writes nothing until its timer: it ends its response there.
const Waits = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
    }

    pub fn next(seen: *App, _: *RequestContext, _: *State, _: *Response) !void {
        seen.next_calls += 1;
    }

    pub fn on_timer(seen: *App, _: *RequestContext, _: *State, response: *Response) !void {
        seen.timer_calls += 1;
        try write(response, tick);
        try response.end();
    }
};

/// A route whose `next` writes a byte at each of `writes` calls, more than one event makes, and
/// whose `on_timer` ends its response.
const writes: usize = pieces_of_events + server_constants.limits.response_pieces_max + writes_left;
/// The calls of `next` of one whole event, and those of the last one.
const pieces_of_events = server_constants.limits.response_pieces_max;
const writes_left = 3;
const Writes = struct {
    pub const State = struct { written: usize = 0 };

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
    }

    pub fn next(seen: *App, _: *RequestContext, state: *State, response: *Response) !void {
        seen.next_calls += 1;
        if (state.written == writes) return;
        state.written += 1;
        try write(response, "n");
    }

    pub fn on_timer(seen: *App, _: *RequestContext, _: *State, response: *Response) !void {
        seen.timer_calls += 1;
        try response.end();
    }
};

/// A route with no `on_timer`, which sets a timer: the router ends its response when it passes.
const Quiet = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
    }
};

/// Sets a timer, and ends its response at once with more than the peer's window takes.
const Ended = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
        try write(response, &ended_content);
        try response.end();
    }

    pub fn on_timer(seen: *App, _: *RequestContext, _: *State, _: *Response) !void {
        seen.timer_calls += 1;
    }
};

/// Fails at its timer, before its head went out.
const Fails = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
    }

    pub fn on_timer(_: *App, _: *RequestContext, _: *State, _: *Response) !void {
        return error.TestBroken;
    }
};

/// Reads a body: a piece that holds `drop` drops the timer that `on_request` set.
const drop = 'd';
const Reads = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.set_timer(span_ns);
    }

    pub fn on_data(seen: *App, _: *RequestContext, _: *State, body: *RequestBodyStream, response: *Response) !void {
        seen.data_calls += 1;
        // Bounded: each pass takes one piece of the bytes that arrived.
        for (0..pieces_max) |_| {
            const piece = body.next() orelse break;
            if (std.mem.indexOfScalar(u8, piece, drop) != null) response.set_timer(null);
        }
    }

    pub fn on_timer(seen: *App, _: *RequestContext, _: *State, _: *Response) !void {
        seen.timer_calls += 1;
    }
};

/// Answers the WebSocket upgrade with a 101, and writes `tick` to the tunnel at each timer.
const Tunnel = struct {
    pub const State = struct {};

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        response.status = switching_protocols;
        response.set_timer(span_ns);
    }

    pub fn on_data(seen: *App, _: *RequestContext, _: *State, body: *RequestBodyStream, _: *Response) !void {
        seen.data_calls += 1;
        // Bounded: each pass takes one piece of the bytes that arrived.
        for (0..pieces_max) |_| _ = body.next() orelse break;
    }

    pub fn on_timer(seen: *App, _: *RequestContext, _: *State, response: *Response) !void {
        seen.timer_calls += 1;
        try write(response, tick);
        response.set_timer(span_ns);
    }
};

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, response: *Response) void {
    response.status = internal_server_error;
}

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/ticks", Ticks },
        .{ .get, "/waits", Waits },
        .{ .get, "/writes", Writes },
        .{ .get, "/quiet", Quiet },
        .{ .get, "/ended", Ended },
        .{ .get, "/fails", Fails },
        .{ .post, "/reads", Reads },
        .{ .get, "/tunnel", Tunnel },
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

/// A GET of `path` over h11, which ends at its head.
fn get(comptime path: []const u8) !event.ConnectionHandle {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "GET " ++ path ++ " HTTP/1.1\r\nHost: example.test\r\n\r\n"));
    return handle;
}

/// Moves the fixture's clock to `spans` timers after the start, fires the deadlines that it
/// reached, and passes each event to the router, as a program's loop does.
fn move_to(spans: u64) void {
    support.instant_ns = support.now_ns + spans * span_ns;
    engine.on_instant(support.instant_ns);
    support.collect();
}

/// The chunks of an h11 response body that hold `tick` each (RFC 9112 §7.1).
fn chunks(comptime count: usize) []const u8 {
    return ("5\r\n" ++ tick ++ "\r\n") ** count;
}

test "decision 192: on_timer runs once for each timer, and the router ends the response after the last" {
    const handle = try get("/ticks");
    // The request ended at its head, and the response waits for its timer: no end, no cancel.
    try testing.expectEqual(0, app.timer_calls);
    try testing.expectEqual(null, app.result);
    for (1..ticks + 1) |count| {
        // A nanosecond before the timer of `on_request`, or of the `on_timer` before, no call.
        support.instant_ns = support.now_ns + count * span_ns - 1;
        engine.on_instant(support.instant_ns);
        support.collect();
        try testing.expectEqual(count - 1, app.timer_calls);
        move_to(count);
        try testing.expectEqual(count, app.timer_calls);
        try testing.expect(std.mem.endsWith(u8, support.sent_of(handle.slot), if (count < ticks) tick ++ "\r\n" else tick ++ "\r\n0\r\n\r\n"));
    }
    // The last `on_timer` set no timer, so the router ended the response, as at the body's end.
    try testing.expectEqual(event.Result.sent, app.result.?);
    try testing.expect(std.mem.endsWith(u8, support.sent_of(handle.slot), "\r\n\r\n" ++ comptime chunks(ticks) ++ "0\r\n\r\n"));
    move_to(ticks + 1);
    try testing.expectEqual(ticks, app.timer_calls);
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "decision 192: a route with next that waits for its timer is not cancelled" {
    const handle = try get("/waits");
    // Decision 127 cancels a response that `next` neither writes nor ends. This one waits for
    // its timer: one `next` wrote nothing, and no more come until the timer.
    try testing.expectEqual(1, app.next_calls);
    try testing.expectEqual(null, support.nth(.cancelled, 0));
    try testing.expectEqual(null, support.nth(.done, 0));
    move_to(1);
    try testing.expectEqual(1, app.timer_calls);
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expect(std.mem.endsWith(u8, support.sent_of(handle.slot), comptime chunks(1) ++ "0\r\n\r\n"));
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "decision 192: a route whose next writes while its timer is set is not cancelled" {
    _ = try get("/writes");
    // One event calls `next` a bounded count of times, and the engine took each byte. Decision
    // 127 cancels such a response once the body ended. This one waits for its timer, and the
    // router wakes it to write the rest (decision 199). The call that wrote nothing is the last.
    try testing.expectEqual(writes + 1, app.next_calls);
    try testing.expect(support.nth(.wake, 0) != null);
    try testing.expectEqual(null, support.nth(.cancelled, 0));
    move_to(1);
    try testing.expectEqual(1, app.timer_calls);
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "decision 192: a route with no on_timer holds its response until its timer" {
    const handle = try get("/quiet");
    try testing.expectEqual(null, support.nth(.done, 0));
    try testing.expectEqualStrings("", support.sent_of(handle.slot));
    move_to(1);
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expect(std.mem.startsWith(u8, support.sent_of(handle.slot), "HTTP/1.1 200 OK\r\n"));
}

test "decision 192: no on_timer runs after the route ended its response" {
    const handle = try start();
    // RFC 9113 §6.9.2: the peer's window holds half of the response, so the request stays open
    // past the route's `end`, and its timer passes.
    const preface = h2.constants.protocol.client_preface ++ "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++
        "\x00\x04\x00\x00\x00\x64" ++ h2_support.settings_ack;
    _ = support.give(handle, preface);
    _ = support.give(handle, try h2_support.request_frame(stream_id, "/ended", true));
    try testing.expectEqual(null, support.nth(.done, 0));
    move_to(1);
    try testing.expect(support.nth(.timer, 0) != null);
    try testing.expectEqual(0, app.timer_calls);
    // The window opens, and the response leaves whole.
    var update: [h2.constants.protocol.frame_header_len + h2.constants.protocol.window_update_len]u8 = undefined;
    var writer = h2.core.Writer.init(&update);
    try h2.frame.write_window_update(&writer, stream_id, small_window);
    _ = support.give(handle, &update);
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "decision 192: an on_timer that fails before the head went out gets the error function's status" {
    const handle = try get("/fails");
    move_to(1);
    try testing.expect(std.mem.startsWith(u8, support.sent_of(handle.slot), "HTTP/1.1 500 Internal Server Error\r\n"));
    try testing.expect(support.nth(.done, 0) != null);
}

test "decision 192: a timer that passes while the body is open leaves the response open" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "POST /reads HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2\r\n\r\n"));
    try testing.expectEqual(0, support.give(handle, "a"));
    move_to(1);
    try testing.expectEqual(1, app.timer_calls);
    // The route's next call is `on_data`, and the router ends the response at the body's end.
    try testing.expectEqual(null, support.nth(.done, 0));
    try testing.expectEqual(0, support.give(handle, "b"));
    try testing.expect(support.nth(.done, 0) != null);
    try testing.expectEqual(1, app.timer_calls);
}

test "decision 192: a timer that a callback dropped with null holds no response" {
    const handle = try start();
    try testing.expectEqual(0, support.give(handle, "POST /reads HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2\r\n\r\n"));
    // `on_data` drops the timer, and the body's end finds a response that waits for none.
    try testing.expectEqual(0, support.give(handle, &.{ drop, drop }));
    try testing.expect(support.nth(.done, 0) != null);
    move_to(1);
    try testing.expectEqual(0, app.timer_calls);
    try testing.expectEqual(null, support.nth(.timer, 0));
}

test "decision 192: a tunnel's route writes at each timer, between the peer's bytes" {
    const handle = try start();
    const upgrade = "GET /tunnel HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    const switched = "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n";
    try testing.expectEqual(0, support.give(handle, upgrade));
    try testing.expectEqualStrings(switched, support.sent_of(handle.slot));
    move_to(1);
    try testing.expectEqualStrings(switched ++ tick, support.sent_of(handle.slot));
    // The peer's bytes reach `on_data` as before, and the timer that `on_timer` set passes.
    try testing.expectEqual(0, support.give(handle, "abc"));
    try testing.expectEqual(1, app.data_calls);
    move_to(2);
    try testing.expectEqualStrings(switched ++ tick ++ tick, support.sent_of(handle.slot));
    try testing.expectEqual(2, app.timer_calls);
    try testing.expectEqual(null, support.nth(.close, 0));
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}
