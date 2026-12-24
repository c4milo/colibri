//! `client.RequestSpan`: the OpenTelemetry span of one request to another service (decision 203,
//! design §8 step 148), with the header that carries its trace to the server (W3C Trace Context
//! §3.2). The program keeps it beside the request, and gives it each instant.
//!
//! The names of the span and of its attributes are OpenTelemetry's for HTTP clients
//! (https://opentelemetry.io/docs/specs/semconv/http/http-spans/). It never holds the path, the
//! query, a header or the body, because each can hold a secret or name a person.
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const trace = @import("stdx").trace;
const event = @import("event.zig");
const event_internal = @import("event_internal.zig");

/// The lowercase name goes out as it is over each protocol (RFC 9113 §8.2).
const header_name = "traceparent";

pub const RequestSpan = struct {
    span: Span,
    server_address: []const u8,
    server_port: u16,
    /// The value of the header.
    traceparent: [trace.constants.traceparent_len]u8,

    const Span = trace.Span(.{ .scope = .{ .name = "colibri" }, .name = "HTTP", .kind = .client });

    /// What a span starts from. A literal, so it has no public name.
    const Options = struct {
        /// The tracer of the thread that makes the request.
        tracer: *trace.Tracer,
        /// The span that the request is a part of, such as `server.RequestContext.trace_context`
        /// gives, or null for a trace of its own.
        parent: ?*const trace.Context = null,
        /// The name or the address of the server, and its port, as the program configured them.
        /// The program keeps the slice until `end`.
        server_address: []const u8,
        server_port: u16,
        /// The instant, in nanoseconds, on the clock of the tracer's other spans.
        now_ns: u64,
    };

    /// Starts the span just before the program hands its request to a client. The span then stays
    /// in place until the exchange has finished, because the request's header names its bytes.
    pub fn start(span: *RequestSpan, options: *const Options) void {
        span.span = .start(options.tracer, options.parent, options.now_ns);
        span.server_address = options.server_address;
        span.server_port = options.server_port;
        span.traceparent = span.span.context.write_traceparent();
    }

    /// The `traceparent` header, which the program puts into `Request.headers`. The server learns
    /// the IDs of the trace and of this span from it, so the program sends it only to a server
    /// that may know them.
    pub fn header(span: *const RequestSpan) event.Header {
        return .{ .name = header_name, .value = &span.traceparent };
    }

    /// Ends the span of an exchange that finished, or that the program cancelled. A second call
    /// does nothing.
    pub fn end(span: *RequestSpan, request: *const event.Request, response: *const event.Response, now_ns: u64) void {
        if (!span.span.recording()) return;
        var digits: [http.constants.protocol.status_digits_len]u8 = undefined;
        const status = status_of(response);
        const failure = failure_of(status, response.result, &digits);
        span.span.end(&.{ .time = now_ns, .name = request.method, .status = if (failure == null) .unset else .err }, .{
            .@"http.request.method" = request.method,
            .@"server.address" = span.server_address,
            .@"server.port" = span.server_port,
            .@"http.response.status_code" = if (status) |known| @intFromEnum(known) else @as(?u16, null),
            .@"error.type" = failure,
        });
        assert(!span.span.recording());
    }
};

/// The status of the final response, or null when no final head arrived. An exchange that broke
/// after its head has one too.
fn status_of(response: *const event.Response) ?http.Status {
    // The client wrote no result, so it may never have taken the request, and written no status.
    if (response.result == .pending) return null;
    return if (response.status == event_internal.no_status) null else response.status;
}

/// Why the request failed, or null. For the client, an answer of 400 or more is a failure.
fn failure_of(status: ?http.Status, result: event.Result, digits: *[http.constants.protocol.status_digits_len]u8) ?[]const u8 {
    switch (result) {
        .response => {},
        // The program cancelled the exchange, or gave up on it.
        .pending => return "cancelled",
        else => return @tagName(result),
    }
    return switch (status.?.class()) {
        .client_error, .server_error => status.?.write_digits(digits),
        else => null,
    };
}

const testing = std.testing;
const public_names = @import("core").public_names;

const ring_bytes = 8192;
/// Any byte: the tracer makes its IDs from a run of it.
const random_byte = 7;
/// The instant of each end. Each start is at 1.
const end_ns = 2;
/// The status of a span that failed, as OTLP's `Span.status` (field 15) with the code 2. stdx
/// writes each length in four bytes.
const status_error = "\x7a\x82\x80\x80\x00\x18\x02";

const Fixture = struct {
    ring: [ring_bytes]u8 align(trace.constants.record_align) = undefined,
    tracer: trace.Tracer = undefined,
    body: [ring_bytes]u8 = undefined,
    span: RequestSpan = undefined,

    fn start(fixture: *Fixture, parent: ?*const trace.Context) void {
        fixture.tracer.init(&fixture.ring, &@splat(random_byte), &.{});
        fixture.span.start(&.{ .tracer = &fixture.tracer, .parent = parent, .server_address = "db.internal", .server_port = test_port, .now_ns = 1 });
    }

    /// The span as OTLP, after an exchange that ended with `response`.
    fn end(fixture: *Fixture, response: *const event.Response) ![]const u8 {
        fixture.span.end(&.{ .method = "PUT", .path = "/orders/7?key=secret", .headers = &.{fixture.span.header()} }, response, end_ns);
        // The second end adds no span.
        fixture.span.end(&.{ .method = "SECOND", .path = "/" }, response, end_ns);
        var batch: trace.Batch = undefined;
        try batch.init(&fixture.body, "");
        try testing.expectEqual(.all, batch.take(&fixture.tracer));
        return batch.finish() orelse "";
    }
};

const test_port = 8443;

fn holds(spans: []const u8, text: []const u8) bool {
    return std.mem.find(u8, spans, text) != null;
}

test "decision 115: a RequestSpan's calls" {
    try public_names.expect(RequestSpan, &.{ "start", "header", "end" });
}

test "decision 203: the header carries the trace of the parent, and the span as the server's parent" {
    var fixture: Fixture = .{};
    const parent: trace.Context = .{ .trace_id = @splat(3), .span_id = @splat(4), .flags = .{ .sampled = true } };
    fixture.start(&parent);
    const header = fixture.span.header();
    try testing.expectEqualStrings("traceparent", header.name);
    const read = try trace.Context.parse_traceparent(header.value);
    try testing.expectEqual(parent.trace_id, read.trace_id);
    try testing.expectEqual(fixture.span.span.context.span_id, read.span_id);
    try testing.expect(read.flags.sampled);
}

test "decision 203: a client's span says the method, the server and the status, and no path" {
    var fixture: Fixture = .{};
    fixture.start(null);
    const spans = try fixture.end(&.{ .result = .response, .status = .ok });
    for ([_][]const u8{ "PUT", "server.address", "db.internal", "server.port", "http.response.status_code" }) |text| try testing.expect(holds(spans, text));
    for ([_][]const u8{ "orders", "secret", "error.type", "SECOND", status_error }) |text| try testing.expect(!holds(spans, text));
}

test "decision 203: a client's span says why the request failed" {
    var fixture: Fixture = .{};
    const cases = [_]struct { response: event.Response, failure: []const u8, has_status: bool }{
        .{ .response = .{ .result = .response, .status = .not_found }, .failure = "404", .has_status = true },
        .{ .response = .{ .result = .response, .status = .bad_gateway }, .failure = "502", .has_status = true },
        .{ .response = .{ .result = .too_large, .status = .ok }, .failure = "too_large", .has_status = true },
        .{ .response = .{ .result = .closed, .status = .ok }, .failure = "closed", .has_status = true },
        .{ .response = .{ .result = .refused, .status = event_internal.no_status }, .failure = "refused", .has_status = false },
        .{ .response = .{}, .failure = "cancelled", .has_status = false },
    };
    for (&cases) |*case| {
        fixture.start(null);
        const spans = try fixture.end(&case.response);
        try testing.expect(holds(spans, "error.type") and holds(spans, case.failure) and holds(spans, status_error));
        try testing.expectEqual(case.has_status, holds(spans, "http.response.status_code"));
    }
}
