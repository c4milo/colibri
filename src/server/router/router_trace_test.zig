//! The tests of the spans that a router records (decision 203, design §8 step 148). Each test
//! reads the spans as a collector does, in the bytes of an OTLP request.
const std = @import("std");
const http = @import("http");
const trace = @import("stdx").trace;
const event = @import("../event.zig");
const Trace = @import("../trace.zig").Trace;
const Response = @import("../response/response.zig").Response;
const RequestContext = @import("../request_context.zig").RequestContext;
const Next = @import("../middleware.zig").Next;
const Router = @import("router.zig").Router;
const support = @import("router_handle_test_support.zig");

const testing = std.testing;

const caller_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
const caller = "00-" ++ caller_trace_id ++ "-00f067aa0ba902b7-01";
const started_ns = 1000;
const step_ns = 10;

const App = struct {
    tracer: ?*trace.Tracer,
    now_ns: u64 = started_ns,
    /// What `route` answers.
    status: http.Status = .ok,
    fails_after_head: bool = false,
    /// What `Caller` reads, as a request's `traceparent`, or null for a caller it does not trust.
    traceparent: ?[]const u8 = null,
    seen: ?trace.Context = null,

    /// Each read of the clock is later than the one before.
    fn trace_of(app: *App) ?Trace {
        app.now_ns += step_ns;
        return .{ .tracer = app.tracer orelse return null, .now_ns = app.now_ns };
    }
};

/// A middleware that knows whom it trusts.
const Caller = struct {
    pub fn on_request(app: *App, ctx: *RequestContext, _: *const event.Request, _: *Response) Next {
        if (app.traceparent) |text| ctx.join_trace(text);
        return .next;
    }
};

fn route(app: *App, ctx: *RequestContext, _: *const event.Request, response: *Response) !void {
    app.seen = ctx.trace_context();
    response.status = app.status;
    if (!app.fails_after_head) return response.end();
    try response.write_kept("half");
    return error.TestRouteFailed;
}

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, response: *Response) void {
    response.status = .internal_server_error;
}

const routes = .{
    .error_handler = on_error,
    .middleware = .{Caller},
    .trace = App.trace_of,
    .routes = .{
        .{ .get, "/users/:id", route },
        .{ "PATCH", "/users/:id", route },
    },
};
const response_buffer_bytes = 64;
const Pool = Router(App, routes, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });

const ring_bytes = 16_384;
const resource_bytes = 64;
/// The status of a span that failed, as OTLP's `Span.status` (field 15) with the code 2. stdx
/// writes each length in four bytes.
const status_error = "\x7a\x82\x80\x80\x00\x18\x02";
/// Any byte: the tracer makes its IDs from a run of it.
const random_byte = 7;

const Fixture = struct {
    ring: [ring_bytes]u8 align(trace.constants.record_align) = undefined,
    tracer: trace.Tracer = undefined,
    app: App = .{ .tracer = null },
    recorder: support.Recorder = .{},
    pool: Pool = .{},
    body: [ring_bytes]u8 = undefined,

    fn start(fixture: *Fixture) void {
        fixture.* = .{};
        fixture.tracer.init(&fixture.ring, &@splat(random_byte), &.{});
        fixture.app.tracer = &fixture.tracer;
    }

    fn request(fixture: *Fixture, method: []const u8, target: []const u8) void {
        const handled = fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .request = support.request_of(1, method, target, true) });
        std.debug.assert(handled == .taken);
    }

    fn finish(fixture: *Fixture, result: event.Result) void {
        const handled = fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .finished = .{ .id = @bitCast(@as(u128, 1)), .user_data = fixture.recorder.user_data, .result = result } });
        std.debug.assert(handled == .taken);
    }

    /// The spans that ended since the last call, as OTLP, or "" with none.
    fn spans(fixture: *Fixture) ![]const u8 {
        var resource: [resource_bytes]u8 = undefined;
        var batch: trace.Batch = undefined;
        try batch.init(&fixture.body, try trace.encode_resource(&resource, .{ .@"service.name" = "test" }));
        try testing.expectEqual(.all, batch.take(&fixture.tracer));
        return batch.finish() orelse "";
    }
};

threadlocal var test_fixture: Fixture align(@alignOf(Fixture)) = .{};

fn expect_holds(spans: []const u8, texts: []const []const u8) !void {
    for (texts) |text| {
        if (std.mem.find(u8, spans, text) == null) {
            std.debug.print("no \"{s}\" in the spans\n", .{text});
            return error.TestTextMissing;
        }
    }
}

fn expect_lacks(spans: []const u8, texts: []const []const u8) !void {
    for (texts) |text| try testing.expectEqual(null, std.mem.find(u8, spans, text));
}

test "decision 203: a request has one span, named by its method and its route" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.request("GET", "/users/ada?token=secret");
    // The span ends with the request, and not with the response's last byte.
    try testing.expectEqualStrings("", try fixture.spans());
    fixture.finish(.sent);
    const spans = try fixture.spans();
    try expect_holds(spans, &.{ "GET /users/:id", "http.request.method", "http.route", "http.response.status_code" });
    try expect_lacks(spans, &.{ "ada", "secret", "error.type" });
    // The start and the end are the two instants that the program gave, as OTLP's fixed64.
    try expect_holds(spans, &.{ &std.mem.toBytes(@as(u64, started_ns + step_ns)), &std.mem.toBytes(@as(u64, started_ns + 2 * step_ns)) });
    try testing.expect(std.mem.find(u8, spans, &fixture.app.seen.?.span_id) != null);
    try testing.expectEqualStrings("", try fixture.spans());
}

test "decision 203: a HEAD that the route of a GET answers says HEAD" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.request("HEAD", "/users/ada");
    fixture.finish(.sent);
    const spans = try fixture.spans();
    try expect_holds(spans, &.{"HEAD /users/:id"});
    try expect_lacks(spans, &.{"GET"});
}

test "decision 203: a span says why a request failed" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.app.status = .service_unavailable;
    fixture.request("GET", "/users/ada");
    fixture.finish(.sent);
    try expect_holds(try fixture.spans(), &.{ "error.type", "503", status_error });
    // A client's mistake is no error of the server.
    fixture.app.status = .not_found;
    fixture.request("GET", "/users/ada");
    fixture.finish(.sent);
    try expect_lacks(try fixture.spans(), &.{ "error.type", status_error });
    fixture.request("GET", "/users/ada");
    fixture.finish(.{ .cancelled = .peer_reset });
    const reset = try fixture.spans();
    try expect_holds(reset, &.{ "error.type", "peer_reset", "http.response.status_code" });
    try expect_lacks(reset, &.{status_error});
    // The program cancels what it cannot answer.
    fixture.request("GET", "/users/ada");
    fixture.finish(.{ .cancelled = .program });
    try expect_holds(try fixture.spans(), &.{ "program", status_error });
}

test "decision 203: a request that ends before its head has no status" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.recorder.head_blocked = true;
    fixture.request("GET", "/users/ada");
    fixture.finish(.{ .cancelled = .closed });
    const spans = try fixture.spans();
    try expect_holds(spans, &.{"closed"});
    try expect_lacks(spans, &.{"http.response.status_code"});
}

test "decision 203: a request with no route has a span with no text of the client" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.request("GET", "/nothing/ada");
    const missing = try fixture.spans();
    try expect_holds(missing, &.{ "GET", "http.response.status_code" });
    try expect_lacks(missing, &.{ "http.route", "nothing", "ada", "error.type" });
    fixture.request("STEAL", "/users/ada");
    const unknown = try fixture.spans();
    try expect_holds(unknown, &.{ "HTTP", "_OTHER", "501" });
    try expect_lacks(unknown, &.{"STEAL"});
    // The one entry is taken, so the second request gets 503.
    fixture.request("PATCH", "/users/ada");
    fixture.request("PATCH", "/users/ada");
    try expect_holds(try fixture.spans(), &.{ "PATCH", "503" });
}

test "decision 203: a request joins its caller's trace only when the program says so" {
    const fixture = &test_fixture;
    fixture.start();
    var trace_id: [caller_trace_id.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&trace_id, caller_trace_id);
    fixture.request("GET", "/users/ada");
    try testing.expect(!std.mem.eql(u8, &trace_id, &fixture.app.seen.?.trace_id));
    fixture.finish(.sent);
    fixture.app.traceparent = caller;
    fixture.request("GET", "/users/ada");
    try testing.expectEqualSlices(u8, &trace_id, &fixture.app.seen.?.trace_id);
    fixture.finish(.sent);
    // The span keeps the instant of its start.
    try expect_holds(try fixture.spans(), &.{ &trace_id, &std.mem.toBytes(@as(u64, started_ns + 3 * step_ns)) });
    fixture.app.traceparent = "no traceparent";
    fixture.request("GET", "/users/ada");
    try testing.expect(!std.mem.eql(u8, &trace_id, &fixture.app.seen.?.trace_id));
}

test "decision 203: a request that its caller does not record reads the clock once" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.app.traceparent = caller[0 .. caller.len - 1] ++ "0";
    fixture.request("GET", "/users/ada");
    fixture.finish(.sent);
    try testing.expectEqual(started_ns + step_ns, fixture.app.now_ns);
    try testing.expectEqualStrings("", try fixture.spans());
}

test "decision 203: a program that gives no tracer records nothing" {
    const fixture = &test_fixture;
    fixture.start();
    fixture.request("GET", "/users/ada");
    fixture.finish(.sent);
    _ = try fixture.spans();
    fixture.app.tracer = null;
    fixture.app.traceparent = caller;
    fixture.request("GET", "/users/ada");
    // The entry's last request had a span, and this one has none.
    try testing.expectEqual(null, fixture.app.seen);
    fixture.finish(.sent);
    fixture.request("GET", "/nothing");
    fixture.app.tracer = &fixture.tracer;
    try testing.expectEqualStrings("", try fixture.spans());
}
