//! The test of an `.attached` trace exporter (decision 205, design §8 step 154) on real sockets. The
//! collector is a `colibri.Server` on the same reactor. Decision 150 ruling 7 lets this test bind
//! loopback.
const std = @import("std");
const rotor = @import("rotor");
const server = @import("server");
const trace = @import("stdx").trace;
const constants = @import("constants.zig");
const exporter_module = @import("trace_exporter.zig");
const server_module = @import("server.zig");
const support = @import("test_support.zig");
const client_support = @import("client_test_support.zig");
const TraceCollector = @import("trace_collector.zig").TraceCollector;

const testing = std.testing;
const Reactor = rotor.Reactor(rotor.Loop);

const ring_bytes = 16_384;
const batch_bytes = 4096;
const Exporter = exporter_module.TraceExporter(.{ .ring_bytes = ring_bytes, .batch_bytes = batch_bytes, .reactor = .attached });
const Work = trace.Span(.{ .scope = .{ .name = "test" }, .name = "work" });
const Server = server_module.Server(.{ .tcp_connections = 1, .quic_connections = 0, .reactor = .attached });
const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + Exporter.Client.operations_max } };

const shares = 100;
/// Any byte: the tracer makes its IDs from a run of it.
const random_byte = 7;
const unix_ns: u64 = 1_798_125_600_000_000_000;
/// The wait of a tick, and the ticks that a test takes at most: far more than a request needs.
const wait_ns_max = wait_ms * rotor.constants.ns_per_ms;
const wait_ms = 10;
const ticks_max = 1000;

var memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;
var collector: Server align(@alignOf(Server)) = undefined;
var exporter: Exporter align(@alignOf(Exporter)) = undefined;
var router: Router align(@alignOf(Router)) = .{};
var context: void = {};
var is_silent: bool align(@alignOf(bool)) = false;
/// Whether a request came while the collector says nothing.
var is_asked: bool align(@alignOf(bool)) = false;

const response_buffer_bytes = 64;
const Router = server.Router(void, .{ .error_handler = on_error, .routes = .{.{ .post, "/v1/traces", Take }} }, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = batch_bytes, .request_header_bytes = 0 });

/// The route of the collector. It takes the spans, or says nothing.
const Take = struct {
    pub const State = struct {};
    /// Longer than the exporter waits.
    const wait_ns = constants.limits.trace_timeout_ns + constants.limits.trace_timeout_ns;

    pub fn on_request(_: *void, _: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
        if (!is_silent) return response.end();
        is_asked = true;
        response.set_timer(wait_ns);
    }

    pub fn next(_: *void, _: *server.RequestContext, _: *State, response: *server.Response) !void {
        if (!is_silent) try response.end();
    }
};

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

fn start(group: rotor.SchedulingGroup) !void {
    try collector.init(&.{ .loop = reactor.shared(), .group = group, .unix_seconds = 0, .crypto = support.crypto(), .engine = .{ .cpu_features = .none() } }, &router, &context);
    try exporter.init(&.{
        .loop = reactor.shared(),
        .group = group,
        .collector = .{ .address = client_support.loopback(collector.port()).addresses[0], .port = collector.port(), .authority = "127.0.0.1" },
        .service = "orders",
        .random = &@splat(random_byte),
        .cpu_features = .none(),
        .unix_ns = unix_ns,
    });
}

/// Ends each object as a program does: the ticks go on until it has stopped.
fn stop() !void {
    exporter.stop(reactor.now_ns());
    collector.shutdown();
    for (0..ticks_max) |_| {
        if (exporter.http.stopped() and collector.stopped()) break;
        try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    } else return error.Stuck;
    exporter.http.deinit();
    collector.deinit();
}

fn add_span() void {
    const now_ns = reactor.now_ns();
    var span: Work = .start(&exporter.tracer, null, now_ns);
    span.end(&.{ .time = now_ns }, .{});
}

/// One round of the program: the exporter's look, which the program calls, and a tick.
fn round(now_ns: u64) !?exporter_module.TraceExporterEvent {
    const event = exporter.poll(now_ns, unix_ns);
    try testing.expectEqual(0, try reactor.tick(&events, wait_ns_max));
    return event;
}

fn start_reactor() !rotor.SchedulingGroup {
    router = .{};
    is_silent = false;
    is_asked = false;
    try reactor.init(&memory, &reactor_options);
    errdefer reactor.deinit();
    const group = try reactor.reserve_scheduling_group(shares);
    try testing.expectEqual(0, try reactor.tick(&events, 0));
    return group;
}

test "decision 205: an attached exporter sends its spans on the program's reactor" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start(group);
    add_span();
    try expect_taken(reactor.now_ns());
    try stop();
}

/// Runs rounds at the instant `now_ns` until the collector took the spans.
fn expect_taken(now_ns: u64) !void {
    for (0..ticks_max) |_| {
        try testing.expectEqual(null, try round(now_ns));
        if (exporter.has_finished) break;
    } else return error.Stuck;
    try testing.expectEqual(.ok, exporter.response.status);
}

test "decision 205: an attached exporter gives up a request that has no answer" {
    const group = try start_reactor();
    defer reactor.deinit();
    try start(group);
    is_silent = true;
    add_span();
    try testing.expectEqual(null, try round(reactor.now_ns()));
    const sent = exporter.sent.?;
    for (0..ticks_max) |_| {
        if (is_asked) break;
        try testing.expectEqual(null, try round(reactor.now_ns()));
    } else return error.Stuck;
    // The program's own instant, which is past the deadline.
    try testing.expectEqual(null, try round(sent.deadline_ns));
    try testing.expectEqual(null, exporter.sent);
    // The same request goes out again later.
    try testing.expect(!exporter.has_finished);
    const again_ns = sent.deadline_ns + constants.limits.trace_interval_ns;
    try testing.expectEqual(again_ns, exporter.next_ns);
    is_silent = false;
    try expect_taken(again_ns);
    try stop();
}
