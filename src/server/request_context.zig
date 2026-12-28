//! The request's own object, which each router callback takes after the program's context
//! (decision 163). The root exports it as `server.RequestContext`.
const std = @import("std");
const assert = std.debug.assert;
const PeerAddress = @import("quic").PeerAddress;
const event = @import("event.zig");
const State = @import("engine/engine_state.zig").State;
const RequestSpan = @import("trace.zig").RequestSpan;
const trace = @import("stdx").trace;

/// A view of the router's entry for one request, valid during the callback that receives it. A
/// program keeps no pointer to it past that callback.
pub const RequestContext = struct {
    request_id: event.RequestId,
    /// The table's `Values` of this request, for the whole request.
    values_held: Held = .{},
    /// The route's path and query, during the route's `on_request` alone.
    path_held: Held = .{},
    query_held: Held = .{},
    /// The form's fields of a route with `.form`, during its call at the body's end alone.
    form_held: Held = .{},
    /// The request's handle (decision 199).
    request_handle: event.RequestHandle = .none,
    /// The engine's state, which holds the instant that the program passed last and each client's
    /// address, or null with no engine.
    engine_state: ?*State = null,
    /// The request's span, for the whole request, in a table that traces it (decision 203).
    trace_held: Held = .{},

    /// A context for request `id` that lends `values`, and no path and no query. A test of a
    /// program's code calls it to pass that code a context with no router (the owner's ruling of
    /// 2026-11-13). The router makes each request's context itself.
    pub fn init(request_id: event.RequestId, comptime T: type, request_values: *T) RequestContext {
        return .{ .request_id = request_id, .values_held = .init(T, request_values) };
    }

    /// The request this context belongs to.
    pub fn id(ctx: *const RequestContext) event.RequestId {
        return ctx.request_id;
    }

    /// The request's handle (decision 199), which stays with the program after the callback. The
    /// program passes it to `Router.wake`, or to `colibri.Server.wake`, to go on with a request
    /// that waits. A context that `init` made has the handle `none`.
    pub fn handle(ctx: *const RequestContext) event.RequestHandle {
        return ctx.request_handle;
    }

    /// The instant of the event that the callback handles, as the program passed it to the engine
    /// (decision 199). A route adds a span to it for a deadline that it gives to something else,
    /// such as a database query. colibri reads no clock. A context that `init` made gives 0.
    pub fn now_ns(ctx: *const RequestContext) u64 {
        const state = ctx.engine_state orelse return 0;
        return state.received_ns;
    }

    /// The address and port of the request's client (decision 200), for a limit of requests or
    /// for a log. Null when the program gave none for the connection, once the connection ended,
    /// and in a context that `init` made. With a proxy in front, it is the proxy's address.
    /// `Engine.client_address` says which address a QUIC client that moves has.
    pub fn client_address(ctx: *const RequestContext) ?PeerAddress {
        const state = ctx.engine_state orelse return null;
        return state.client_address(ctx.request_id.connection);
    }

    /// The number that the program gave colibri with the request's connection (decision 209), such
    /// as the index of the listener that took it. Null when the program gave none, over QUIC, once
    /// the connection ended, and in a context that `init` made.
    pub fn connection_user_data(ctx: *const RequestContext) ?u64 {
        const state = ctx.engine_state orelse return null;
        return state.user_data_of_connection(ctx.request_id.connection);
    }

    /// The span of the request, as the parent of what the program does for it, such as a database
    /// query or a request to another service (decision 203). It stays with the program after the
    /// callback. Null when the route table has no `trace`, or its function gave null.
    pub fn trace_context(ctx: *const RequestContext) ?trace.Context {
        if (ctx.trace_held.pointer == null) return null;
        return held_as(RequestSpan, ctx.trace_held, "trace_context").span.context;
    }

    /// Puts the request's span into the trace that `traceparent`, the value of the request's
    /// header of that name, names (W3C Trace Context §3.2). Text that is no traceparent changes
    /// nothing. The caller then decides whether the request is recorded, and in which trace, so a
    /// program calls it only once it knows that it trusts the caller (§7). It calls it before it
    /// reads `trace_context`, because a span that has a child keeps its place.
    pub fn join_trace(ctx: *const RequestContext, traceparent: []const u8) void {
        if (ctx.trace_held.pointer == null) return;
        held_as(RequestSpan, ctx.trace_held, "join_trace").join(traceparent);
    }

    /// The request's values, of the type the route table names as `.Values`. Every request starts
    /// with `.{}`, and each callback of the request reads the same ones (decision 163 ruling 2).
    pub fn values(ctx: *const RequestContext, comptime T: type) *T {
        return held_as(T, ctx.values_held, "values");
    }

    /// The path's parameters, of the type the route names as `.path`. The route's `on_request`
    /// reads them; another callback halts (decision 163 ruling 3).
    pub fn path(ctx: *const RequestContext, comptime P: type) *const P {
        return held_as(P, ctx.path_held, "path");
    }

    /// The query's pairs, of the type the route names as `.query`, during the route's
    /// `on_request` alone (decision 163 ruling 3).
    pub fn query(ctx: *const RequestContext, comptime Q: type) *const Q {
        return held_as(Q, ctx.query_held, "query");
    }

    /// The form's fields, of the type the route names as `.form`, during a function route's call
    /// and a stream route's `on_form` alone (decision 180).
    pub fn form(ctx: *const RequestContext, comptime F: type) *const F {
        return held_as(F, ctx.form_held, "form");
    }
};

/// A pointer the router lends the context, and the name of the type it points to. One that lends
/// nothing is all zero bits, so the router writes none for a route that names no path and no
/// query (design §8 step 50, sub-step 50c).
pub const Held = struct {
    pointer: ?*anyopaque = null,
    /// `@typeName` of the type `pointer` points to. Null with no pointer.
    name: ?[*:0]const u8 = null,

    /// What `init` lends: `item`, which the router owns.
    pub fn init(comptime T: type, item: *T) Held {
        return .{ .pointer = @ptrCast(item), .name = @typeName(T) };
    }
};

comptime {
    // A `Held` is a pointer and a name's address. Where an address is 8 bytes, the context is
    // its id, its five `Held`, its handle and a pointer, with no padding.
    assert(@sizeOf(Held) == @sizeOf(?*anyopaque) + @sizeOf(?[*:0]const u8));
    if (@sizeOf(usize) == @sizeOf(u64)) assert(@sizeOf(RequestContext) == @sizeOf(event.RequestId) + @sizeOf([5]Held) + @sizeOf(event.RequestHandle) + @sizeOf(?*State));
}

/// `held`'s pointer as a `*T`. Decision 163 ruling 3: a call with a type other than the one the
/// router lent, or when it lent none, is a program's error, and halts.
fn held_as(comptime T: type, held: Held, comptime call: []const u8) *T {
    const pointer = held.pointer orelse
        std.debug.panic("server.RequestContext.{s}: this callback has no {s} (decision 163)", .{ call, @typeName(T) });
    // `Held.init` sets the pointer and the name together.
    const name = held.name orelse unreachable;
    if (!names(T, name))
        std.debug.panic("server.RequestContext.{s}: {s} asked, {s} held (decision 163)", .{ call, @typeName(T), name });
    return @ptrCast(@alignCast(pointer));
}

/// Whether `name` is the name of `T`. The compiler most often keeps one copy of a type's name, so
/// the two addresses are compared first, and the bytes only when they differ.
fn names(comptime T: type, name: [*:0]const u8) bool {
    const asked: [*:0]const u8 = @typeName(T);
    if (name == asked) return true;
    return std.mem.eql(u8, std.mem.span(name), @typeName(T));
}

const testing = std.testing;
const public_names = @import("core").public_names;

test "decision 115: a RequestContext's calls" {
    // The owner's ruling of 2026-11-13 adds `init`, for a test of a program's code. Step 85 adds
    // `form` (decision 180), step 144 `handle` and `now_ns` (decision 199), and step 145
    // `client_address` (decision 200). Step 148 adds `trace_context` and `join_trace` (decision
    // 203).
    try public_names.expect(RequestContext, &.{
        "init", "id", "handle", "now_ns", "client_address", "connection_user_data", "trace_context", "join_trace", "values", "path", "query", "form",
    });
}

test "design §8 step 50c: a context that lends nothing is zero bits past its id" {
    // The router's pool starts each entry with such a context, and a request writes its id alone.
    const empty: RequestContext = .{ .request_id = event.id_of(0) };
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&empty), 0));
    try testing.expectEqual(null, empty.values_held.pointer);
    try testing.expectEqual(null, empty.path_held.name);
}

test "decision 163: one type's name from two copies is the same name" {
    const Path = struct { name: []const u8 };
    // A copy of the name at another address, as a second copy in a program would be.
    var copy = @typeName(Path).*;
    try testing.expect(names(Path, &copy));
    try testing.expect(names(Path, @typeName(Path)));
    try testing.expect(!names(Path, @typeName(u8)));
    copy[0] ^= 1;
    try testing.expect(!names(Path, &copy));
}

test "decision 163: values, path and query give what the router lent, by type" {
    const Values = struct { user: []const u8 = "", count: u32 = 0 };
    const Path = struct { name: []const u8 };
    var values: Values = .{};
    var path: Path = .{ .name = "ada" };
    var ctx: RequestContext = .{ .request_id = @bitCast(@as(u128, 7)), .values_held = .init(Values, &values), .path_held = .init(Path, &path) };
    ctx.values(Values).count += 1;
    try testing.expectEqual(1, values.count);
    try testing.expectEqualStrings("ada", ctx.path(Path).name);
    try testing.expectEqual(@as(u128, 7), @as(u128, @bitCast(ctx.id())));
}

test "decision 163: init gives a test a context that lends its values, and no path or query" {
    const Values = struct { number: u32 = 0 };
    var values: Values = .{};
    const id: event.RequestId = .{ .connection = .{ .slot = 3, .generation = 5 }, .number = 9 };
    var ctx: RequestContext = .init(id, Values, &values);
    ctx.values(Values).number = 7;
    try testing.expectEqual(7, values.number);
    try testing.expectEqual(id, ctx.id());
    try testing.expectEqual(null, ctx.path_held.pointer);
    try testing.expectEqual(null, ctx.query_held.pointer);
    // No engine holds the request, so the context knows no instant and no address.
    try testing.expectEqual(0, ctx.now_ns());
    try testing.expectEqual(null, ctx.client_address());
    try testing.expectEqual(null, ctx.connection_user_data());
    // No router traces the request.
    ctx.join_trace("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    try testing.expectEqual(null, ctx.trace_context());
}
