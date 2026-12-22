//! The tests of `Router.wake` (decision 199, design §8 step 144): the router runs on the engine of
//! the TCP tests. A stream route waits under its timer, the program or another route wakes it,
//! and its `next` runs again. Test-only.
const std = @import("std");
const support = @import("../engine/engine_tcp_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");
const server_constants = @import("../constants.zig");
const event = @import("../event.zig");
const Response = @import("../response/response.zig").Response;
const RequestContext = @import("../request_context.zig").RequestContext;
const Router = @import("router.zig").Router;

const testing = std.testing;
const engine = &support.engine;

const span_ns: u64 = span_seconds * server_constants.nanoseconds_per_second;
const span_seconds = 3;
/// The streams that watch the count at once, and the requests of a test at most.
const watchers_max = 2;
const requests = watchers_max + 1;
/// Bytes of an entry's response memory, body memory and header memory.
const response_buffer_bytes = 256;
const request_body_bytes = 16;
const request_header_bytes = 256;
const first_stream: u32 = 1;
const second_stream: u32 = 3;
const third_stream: u32 = 5;

/// A count that streams watch, and the handles of the streams.
const App = struct {
    count: u8 = 0,
    watchers: [watchers_max]event.RequestHandle = @splat(.none),
    watching: usize = 0,
    next_calls: usize = 0,
    /// The instants that `grow` and `Watch.next` read last.
    grown_ns: u64 = 0,
    seen_ns: u64 = 0,
};

/// Sends the count each time it grew, and waits.
const Watch = struct {
    pub const State = struct { seen: u8 = 0 };

    pub fn on_request(seen: *App, ctx: *RequestContext, _: *State, _: *const event.Request, response: *Response) !void {
        seen.watchers[seen.watching] = ctx.handle();
        seen.watching += 1;
        response.set_timer(span_ns);
    }

    pub fn next(seen: *App, ctx: *RequestContext, state: *State, response: *Response) !void {
        seen.next_calls += 1;
        seen.seen_ns = ctx.now_ns();
        if (state.seen == seen.count) return;
        state.seen += 1;
        try response.body().writeByte('0' + state.seen);
        try response.body().flush();
    }
};

/// Grows the count, and wakes each stream that watches it, from inside a route.
fn grow(seen: *App, ctx: *RequestContext, _: *const event.Request, response: *Response) !void {
    seen.grown_ns = ctx.now_ns();
    seen.count += 1;
    for (seen.watchers[0..seen.watching]) |handle| _ = router.wake(engine, handle);
    // A function route has no `next`, so a wake of its own request changes nothing.
    _ = router.wake(engine, ctx.handle());
    try response.end();
}

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, _: *Response) void {}

const Pool = Router(App, .{
    .error_handler = on_error,
    .routes = .{ .{ .get, "/watch", Watch }, .{ .post, "/grow", grow } },
}, .{ .requests = requests, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = request_body_bytes, .request_header_bytes = request_header_bytes });

var router: Pool align(@alignOf(Pool)) = .{};
var app: App align(@alignOf(App)) = .{};

fn take(reported: event.Event) void {
    _ = router.handle(&app, engine, &reported);
}

/// Starts the engine and the router, and opens an h2 connection.
fn start() !event.ConnectionHandle {
    try support.start(null, .{});
    support.program = take;
    router.init();
    app = .{};
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, h2_support.client_preface);
    return handle;
}

test "decision 199: a route wakes the streams that wait, and each writes what changed" {
    const handle = try start();
    _ = support.give(handle, try h2_support.request_frame(first_stream, "/watch", true));
    _ = support.give(handle, try h2_support.request_frame(second_stream, "/watch", true));
    try testing.expectEqual(2, app.next_calls);
    try testing.expect(app.watchers[0] != app.watchers[1]);
    app.count = 1;
    // Two calls before the event run `next` until it writes nothing, once.
    try testing.expect(router.wake(engine, app.watchers[0]));
    try testing.expect(router.wake(engine, app.watchers[0]));
    support.collect();
    try testing.expectEqual(4, app.next_calls);
    try testing.expect(support.nth(.wake, 0) != null);
    try testing.expectEqual(null, support.nth(.wake, 1));
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "decision 199: a wake from inside a route runs the stream that waits, at the route's instant" {
    const handle = try start();
    _ = support.give(handle, try h2_support.request_frame(first_stream, "/watch", true));
    try testing.expectEqual(1, app.next_calls);
    support.instant_ns = support.now_ns + server_constants.nanoseconds_per_second;
    _ = support.give(handle, try h2_support.request_frame_with(third_stream, "POST", "/grow", &.{}, true));
    // The stream wrote the count, and the call after it wrote nothing.
    try testing.expectEqual(3, app.next_calls);
    try testing.expectEqual(support.instant_ns, app.grown_ns);
    try testing.expectEqual(support.instant_ns, app.seen_ns);
    try testing.expect(std.mem.indexOf(u8, support.sent_of(handle.slot), "\x00\x00\x01\x00\x00\x00\x00\x00\x011") != null);
}

test "decision 199: a handle of a request that finished wakes nothing, and not the entry's next request" {
    const handle = try start();
    _ = support.give(handle, try h2_support.request_frame(first_stream, "/watch", true));
    const stale = app.watchers[0];
    engine.cancel(support.id_of(handle, first_stream));
    // The cancel is unreported, and the request takes no wake from here.
    try testing.expect(!router.wake(engine, stale));
    support.collect();
    try testing.expect(!router.wake(engine, stale));
    app.watching = 0;
    _ = support.give(handle, try h2_support.request_frame(second_stream, "/watch", true));
    const later = app.watchers[0];
    try testing.expectEqual(stale.entry, later.entry);
    try testing.expect(later.generation != stale.generation);
    try testing.expect(!router.wake(engine, stale));
    try testing.expect(router.wake(engine, later));
    try testing.expectEqual(later, event.RequestHandle.from_token(later.token()));
}

test "decision 199: a word that no request gave wakes nothing" {
    _ = try start();
    for ([_]u64{ 0, 1, 1 << 32, 3, (1 << 32) | 3, std.math.maxInt(u64) }) |word| {
        try testing.expect(!router.wake(engine, .from_token(word)));
    }
    try testing.expectEqual(0, event.RequestHandle.none.token());
}

test "decision 199: a generation that wraps passes over 0, which names no request" {
    const handle = try start();
    router.entries[0].request_context.request_handle.generation = std.math.maxInt(u32);
    _ = support.give(handle, try h2_support.request_frame(first_stream, "/watch", true));
    try testing.expectEqual(std.math.maxInt(u32), app.watchers[0].generation);
    engine.cancel(support.id_of(handle, first_stream));
    support.collect();
    try testing.expectEqual(1, router.entries[0].request_context.request_handle.generation);
}
