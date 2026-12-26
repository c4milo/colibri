//! Example: a server records each request as an OpenTelemetry span, and sends the spans to a
//! collector (decision 203).
//!
//! Three programs take part, all in memory (`memory_network.zig`):
//! - A web shop, which calls the order service. Its `client.RequestSpan` records the call and
//!   writes the `traceparent` header.
//! - The order service. Its route table has a `trace` field, so its router records each request.
//!   Its middleware joins the caller's trace once the caller has shown its key.
//! - The collector, a stand-in for the OpenTelemetry Collector, which takes `POST /v1/traces`.
//!
//! The two services share one `colibri.TraceExporter` here, because they are one process. Two
//! processes have one each.
//!
//! The run goes in this order:
//! 1. The shop sends three requests: one with the key, one with a wrong key, and one for a path
//!    that no route has.
//! 2. The exporter sends the spans at its next look, one request for all of them.
//! 3. The program checks that the first call, the server's span and the span of its query are one
//!    trace. It checks that the other two requests did not join the shop's trace, and that no span
//!    holds the key or a query string.
//!
//! The clock here is a number that the program moves, so the run waits for nothing. A program of
//! your own reads the clock of its loop.
//!
//! Run it with `zig build example-server_trace`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;
const client = colibri.client;
const stdx = @import("stdx");
const memory_network = @import("memory_network.zig");

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (stdx.platform.memset_applies) @export(&stdx.platform.memset, .{ .name = "memset" });
}

/// The nanoseconds of the loop's clock, which the program moves.
var clock_ns: u64 = 1;
/// The time since 1970 at instant 0 of that clock.
const started_unix_ns: u64 = 1_798_125_600_000_000_000;

const Exporter = colibri.TraceExporter(.{});
var exporter: Exporter align(@alignOf(Exporter)) = undefined;

// The order service.

const service_key = "the shop's key";
const key_name = "service-key";

const routes = .{
    .error_handler = on_error,
    .trace = trace_of,
    .middleware = .{Caller},
    .routes = .{.{ .get, "/orders/:id", read_order }},
};

/// Gives the router the tracer, and the instant at which a span starts or ends. A program that
/// does not trace returns null.
fn trace_of(_: *void) ?server.Trace {
    return .{ .tracer = &exporter.tracer, .now_ns = clock_ns };
}

/// Lets in who shows the key, and puts the request into the trace of its caller. A stranger could
/// name the trace of somebody else, so the key comes first.
const Caller = struct {
    pub fn on_request(_: *void, ctx: *server.RequestContext, request: *const server.Request, response: *server.Response) !server.middleware.Next {
        const key = request.headers.find(key_name);
        if (key == null or !std.mem.eql(u8, key.?.value, service_key)) {
            response.status = .forbidden;
            try response.end();
            return .answered;
        }
        if (request.headers.find("traceparent")) |header| ctx.join_trace(header.value);
        return .next;
    }
};

/// The span of a query to the database, which has a name of the program's own.
const QuerySpan = stdx.trace.Span(.{ .scope = .{ .name = "orders" }, .name = "find_order", .kind = .client });

fn read_order(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const parent = ctx.trace_context();
    var span: QuerySpan = .start(&exporter.tracer, if (parent) |*context| context else null, clock_ns);
    // The database answers here.
    clock_ns += query_ns;
    span.end(&.{ .time = clock_ns }, .{ .@"db.system.name" = "postgresql" });
    try response.body().writeAll("two coffees\n");
    try response.end();
}

const query_ns = 2_000_000;

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

const OrderRouter = server.Router(void, routes, .{ .requests = 1, .response_buffer_bytes = 256, .request_body_bytes = 0, .request_header_bytes = 0 });
var order_router: OrderRouter align(@alignOf(OrderRouter)) = undefined;

// The collector.

/// The body of the exporter's request, and how many requests came.
const Collected = struct {
    bytes: [spans_bytes_max]u8 = undefined,
    len: usize = 0,
    requests: u32 = 0,
};
const spans_bytes_max = 16_384;
var collected: Collected align(@alignOf(Collected)) = .{};

const collector_routes = .{
    .error_handler = on_collector_error,
    .routes = .{.{ .post, "/v1/traces", take_spans }},
};

fn take_spans(taken: *Collected, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    var writer: std.Io.Writer = .fixed(&taken.bytes);
    taken.len = try request.body.streamRemaining(&writer);
    taken.requests += 1;
    try response.end();
}

fn on_collector_error(_: *Collected, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}

const CollectorRouter = server.Router(Collected, collector_routes, .{ .requests = 1, .response_buffer_bytes = 256, .request_body_bytes = spans_bytes_max, .request_header_bytes = 512 });
var collector_router: CollectorRouter align(@alignOf(CollectorRouter)) = undefined;

const Server = colibri.Server(.{ .tcp_connections = 1, .quic_connections = 0, .reactor = .hosted });
var order_server: Server align(@alignOf(Server)) = undefined;
var collector_server: Server align(@alignOf(Server)) = undefined;

// The shop.

const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1, .reactor = .hosted });
var shop: Client align(@alignOf(Client)) = undefined;
/// The calls of the shop that ended.
var calls: Calls align(@alignOf(Calls)) = .{};
const Calls = struct {
    ended: u32 = 0,

    pub fn on_finished(self: *Calls, _: *Client, _: client.Finished) void {
        self.ended += 1;
    }
};

const orders_host = "orders.internal";
const http_port: u16 = 80;
const orders_address = [_]client.Address{.init(&.{ 127, 0, 0, 1 }, 0)};

const OrderNetwork = memory_network.Connection(*Client, *Server);
const CollectorNetwork = memory_network.Connection(*Exporter.Client, *Server);
var order_network: OrderNetwork align(@alignOf(OrderNetwork)) = undefined;
var collector_network: CollectorNetwork align(@alignOf(CollectorNetwork)) = undefined;

/// A random source over the operating system's entropy. A draw that fails halts the program.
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
    const cpu_features: stdx.platform.CpuFeatures = .detect();
    // Two processes with the same bytes would give two traces one ID.
    var secure: SecureRandom = .{ .io = init.io };
    var random: [stdx.trace.constants.random_len]u8 = undefined;
    secure.random().bytes(&random);
    try exporter.init(&.{
        // The collector of the same host: OTLP over HTTP, whose port is 4318.
        .collector = try colibri.TraceCollector.parse("http://127.0.0.1:4318"),
        .service = "orders",
        .random = &random,
        .cpu_features = cpu_features,
        .now_ns = clock_ns,
        .unix_ns = started_unix_ns + clock_ns,
    });
    order_router.init();
    collector_router.init();
    var nothing: void = {};
    // In cleartext no certificate has dates to judge.
    const now: server.Timestamp = .{ .unix_seconds = 0, .monotonic_ns = clock_ns };
    const engine: server.Config = .{ .tls_buffer = &.{}, .cpu_features = cpu_features };
    const crypto = stdx.crypto.init(cpu_features, secure.random());
    try order_server.init(&.{ .crypto = crypto, .now = now, .engine = engine }, &order_router, &nothing);
    try collector_server.init(&.{ .crypto = crypto, .now = now, .engine = engine }, &collector_router, &collected);
    try shop.init(&.{
        .destination = .{ .addresses = &orders_address, .port = http_port },
        .pool = .{ .authority = orders_host, .protocols = .{ .h2 = false, .h3 = false }, .cpu_features = cpu_features },
        .now = now,
    }, &calls);
    order_network = .{ .client = &shop, .server = &order_server };
    collector_network = .{ .client = &exporter.http, .server = &collector_server };

    const trace_id = try call_orders("/orders/7?coupon=a-secret", service_key, .ok);
    const stranger_id = try call_orders("/orders/7", "a guess", .forbidden);
    // The path has no route, so no middleware runs, and the router answers 404.
    const lost_id = try call_orders("/basket", service_key, .not_found);
    try send_spans();
    try check_spans(&trace_id, &.{ &stranger_id, &lost_id });
    std.debug.print("server_trace: {d} bytes of spans reached the collector, and one trace holds the call, the request and its query\n", .{collected.len});
}

/// Sends one GET of the shop with its span, and returns the ID of its trace.
fn call_orders(path: []const u8, key: []const u8, expected: client.Status) !TraceId {
    var span: client.RequestSpan = undefined;
    span.start(&.{ .tracer = &exporter.tracer, .server_address = orders_host, .server_port = http_port, .now_ns = clock_ns });
    const request: client.Request = .{
        .method = "GET",
        .path = path,
        .headers = &.{ span.header(), .{ .name = key_name, .value = key } },
    };
    var body: [64]u8 = undefined;
    var response: client.Response = .{ .body = &body };
    const ended = calls.ended;
    _ = try shop.request(&request, &response);
    while (calls.ended == ended) _ = try order_network.settle(clock_ns);
    span.end(&request, &response, clock_ns);
    if (response.result != .response or response.status != expected) return error.ResponseWrong;
    const context = try stdx.trace.Context.parse_traceparent(span.header().value);
    return context.trace_id;
}

const TraceId = @FieldType(stdx.trace.Context, "trace_id");

/// What a program's loop does in each round for the exporter, until the spans have arrived.
fn send_spans() !void {
    for (0..rounds_max) |_| {
        if (exporter.follow(clock_ns, started_unix_ns + clock_ns)) |news| switch (news) {
            // A program writes these to its log.
            .failed => |failure| std.debug.print("the collector takes no traces: {t}\n", .{failure}),
            .recovered => std.debug.print("the collector takes the traces again\n", .{}),
            .dropped => |count| std.debug.print("{d} spans had no place, and are lost\n", .{count}),
        };
        const client_wait_ns = try collector_network.settle(clock_ns);
        if (collected.requests > 0) return;
        // The loop waits until the earlier of the two instants.
        clock_ns = switch (exporter.wait()) {
            .now => clock_ns,
            .at_ns => |at_ns| @max(clock_ns, @min(at_ns, client_wait_ns)),
            .none => return error.SpansMissing,
        };
    }
    return error.SpansMissing;
}

const rounds_max = 16;

fn check_spans(trace_id: *const TraceId, others: []const *const TraceId) !void {
    const spans = collected.bytes[0..collected.len];
    // The shop's call, the order service's request, and its query.
    if (std.mem.count(u8, spans, trace_id) != spans_of_a_call) return error.TraceWrong;
    // The call alone: the request of each has a trace of its own.
    for (others) |id| if (std.mem.count(u8, spans, id) != 1) return error.TraceWrong;
    for ([_][]const u8{ "GET /orders/:id", "find_order", orders_host }) |text| {
        if (std.mem.find(u8, spans, text) == null) return error.SpanMissing;
    }
    for ([_][]const u8{ service_key, "a guess", "coupon", "a-secret" }) |text| {
        if (std.mem.find(u8, spans, text) != null) return error.SecretInSpan;
    }
}

const spans_of_a_call = 3;
