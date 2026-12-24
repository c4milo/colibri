//! `server.Trace`: what a router needs to record its requests as OpenTelemetry spans (decision
//! 203, design §8 step 148). The field `trace` of a route table names a function of the program
//! that gives one. The router then starts a span at each request's head and ends it when the
//! request ends, and a table with no such field holds and does nothing.
//!
//! The names of a span and of its attributes are OpenTelemetry's for HTTP servers
//! (https://opentelemetry.io/docs/specs/semconv/http/http-spans/). A span holds the method, the
//! route's pattern, the status and how the request ended. It never holds the path, the query or a
//! header, because each can hold a secret or name a person.
const std = @import("std");
const http = @import("http");
const trace = @import("stdx").trace;
const event = @import("event.zig");

/// What the program's function gives at the start of each span, and at the end of each one that
/// the tracer keeps.
pub const Trace = struct {
    /// The tracer of the thread that runs the router. It stays in place.
    tracer: *trace.Tracer,
    /// The instant of the call, in nanoseconds, on the clock of the tracer's other spans. A route
    /// can compute for a long time inside one event, so the program reads its clock for it.
    /// colibri reads none.
    now_ns: u64,
};

/// The span of one request, which its entry in the router holds. The root does not export it.
pub const RequestSpan = struct {
    tracer: *trace.Tracer,
    span: Span,
    /// A HEAD request, which the route of a GET answers (RFC 9110 §9.3.2).
    is_head: bool,

    pub fn start(given: *const Trace, is_head: bool) RequestSpan {
        return .{ .tracer = given.tracer, .span = .start(given.tracer, null, given.now_ns), .is_head = is_head };
    }

    /// Whether the tracer keeps the span. When it does not, its end needs no instant.
    pub fn recording(held: *const RequestSpan) bool {
        return held.span.recording();
    }

    /// Puts the span into the trace that `traceparent` names. Text that is no traceparent changes
    /// nothing (W3C Trace Context §4.3).
    pub fn join(held: *RequestSpan, traceparent: []const u8) void {
        const caller = trace.Context.parse_traceparent(traceparent) catch return;
        held.span = .start(held.tracer, &caller, held.span.started);
    }

    /// Ends the span of a request that `route` answered. `status` is null when no head went out.
    pub fn end(held: *RequestSpan, now_ns: u64, route: *const RouteName, status: ?http.Status, result: event.Result) void {
        const method = if (held.is_head) "HEAD" else route.method;
        record(&held.span, now_ns, if (held.is_head) route.head_name else route.name, method, route.pattern, status, result);
    }
};

const Span = trace.Span(.{ .scope = .{ .name = "colibri" }, .name = other_name, .kind = .server });

/// The name of a span whose method OpenTelemetry does not list. A stranger chooses the method, so
/// its own text would make a new name for each request.
const other_name = "HTTP";
/// OpenTelemetry's value for a method, or a type of error, that it does not list.
const other_value = "_OTHER";

/// A route's names, which the compiler makes from its table.
pub const RouteName = struct {
    /// The method and the pattern, such as "GET /users/:id".
    name: []const u8,
    /// The same with HEAD as the method.
    head_name: []const u8,
    method: []const u8,
    pattern: []const u8,
};

/// Records a request that the router answered itself, with no route: 404, 405, 501 or 503.
pub fn record_answer(given: *const Trace, method: []const u8, status: http.Status) void {
    var span: Span = .start(given.tracer, null, given.now_ns);
    const known = is_known(method);
    record(&span, given.now_ns, if (known) method else other_name, if (known) method else other_value, null, status, .sent);
}

/// The methods that OpenTelemetry lists: those of RFC 9110 §9.1, and PATCH of RFC 5789 §2.
fn is_known(method: []const u8) bool {
    return http.method.standard(method) != null or std.mem.eql(u8, method, "PATCH");
}

fn record(span: *Span, now_ns: u64, name: []const u8, method: []const u8, route: ?[]const u8, status: ?http.Status, result: event.Result) void {
    if (!span.recording()) return;
    var digits: [http.constants.protocol.status_digits_len]u8 = undefined;
    const failure = failure_of(status, result, &digits);
    span.end(&.{ .time = now_ns, .name = name, .status = if (failure.is_server_fault) .err else .unset }, .{
        .@"http.request.method" = method,
        .@"http.route" = route,
        .@"http.response.status_code" = if (status) |known| @intFromEnum(known) else @as(?u16, null),
        .@"error.type" = failure.type,
    });
}

const Failure = struct { type: ?[]const u8, is_server_fault: bool };

/// Why the request failed, and whether the server is at fault. A client that leaves, and one that
/// asks for what is not there, make no error of the server.
fn failure_of(status: ?http.Status, result: event.Result, digits: *[http.constants.protocol.status_digits_len]u8) Failure {
    switch (result) {
        // The program cancels a request that it cannot answer, such as after an error of a route
        // whose head went out.
        .cancelled => |reason| return .{ .type = @tagName(reason), .is_server_fault = reason == .program },
        .sent => {},
    }
    // RFC 9110 §15.6: only a 5xx is a failure of the server.
    if (status == null or status.?.class() != .server_error) return .{ .type = null, .is_server_fault = false };
    // A route can write any number into its response's status after the head went out.
    const type_name = if (http.Status.from_code(@intFromEnum(status.?))) |code| code.write_digits(digits) else |_| other_value;
    return .{ .type = type_name, .is_server_fault = true };
}
