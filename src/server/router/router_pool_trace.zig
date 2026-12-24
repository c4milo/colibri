//! The spans of a router's requests (decision 203, design §8 step 148), over `trace.zig`. A route
//! table with no `trace` compiles none of it: its entries hold no span, and each call here does
//! nothing. Split out of `router_pool.zig` for length.
const http = @import("http");
const event = @import("../event.zig");
const trace = @import("../trace.zig");
const router_call = @import("router_call.zig");
const router_method = @import("router_method.zig");
const router_pool = @import("router_pool.zig");

const Parts = router_pool.Parts;

/// What an entry holds for its request's span. Comptime-only.
pub fn SpanField(comptime table: anytype) type {
    return if (has_trace(table)) trace.RequestSpan else void;
}

fn has_trace(comptime table: anytype) bool {
    return @hasField(@TypeOf(table), router_call.trace_field);
}

/// Starts the span of a request that has an entry, before its middleware run.
pub inline fn start(comptime P: type, entry: *Parts(P).Entry, context: *Parts(P).Context, request: *const event.Request) void {
    if (comptime !has_trace(Parts(P).table)) return;
    entry.request_context.trace_held = .{};
    const given = Parts(P).table.trace(context) orelse return;
    // RFC 9110 §9.3.2: the route of a GET answers a HEAD, so the route does not name the method.
    entry.trace_span = .start(&given, http.method.standard(request.method) == .head);
    entry.request_context.trace_held = .init(trace.RequestSpan, &entry.trace_span);
}

/// Ends the span of a request that has an entry, after each `on_finished` of its middleware.
pub inline fn end(comptime P: type, entry: *Parts(P).Entry, context: *Parts(P).Context, result: event.Result) void {
    if (comptime !has_trace(Parts(P).table)) return;
    if (entry.request_context.trace_held.pointer == null) return;
    // The tracer left the request out, so the program need not read its clock.
    if (!entry.trace_span.recording()) return;
    // The program stopped its tracing while the request ran, so nothing sends the span.
    const given = Parts(P).table.trace(context) orelse return;
    const names = comptime names_of(Parts(P).table.routes);
    const status = if (entry.response.head_sent()) entry.response.status else null;
    entry.trace_span.end(given.now_ns, &names[@intFromEnum(entry.route)], status, result);
}

/// Records the span of a request that the router answers with no entry.
pub inline fn record_answer(comptime P: type, context: *Parts(P).Context, request: *const event.Request, status: http.Status) void {
    if (comptime !has_trace(Parts(P).table)) return;
    const given = Parts(P).table.trace(context) orelse return;
    trace.record_answer(&given, request.method, status);
}

/// The names of each route, in the table's order. Comptime-only.
fn names_of(comptime routes: anytype) *const [routes.len]trace.RouteName {
    @setEvalBranchQuota(names_quota_base + names_quota_per_route * routes.len);
    comptime var names: [routes.len]trace.RouteName = undefined;
    inline for (0..routes.len) |index| {
        const method = router_method.token_of(routes[index][0]);
        const pattern = routes[index][1];
        names[index] = .{
            .name = method ++ " " ++ pattern,
            .head_name = router_method.head_token ++ " " ++ pattern,
            .method = method,
            .pattern = pattern,
        };
    }
    const final = names;
    return &final;
}

/// The comptime branches of `names_of`: a base, and a share for each route.
const names_quota_base = 1000;
const names_quota_per_route = 1000;
