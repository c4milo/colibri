//! How the router's pool goes on with a request at something other than its peer: its timer
//! (decision 192), and the program's `wake` (decision 199, design §8 step 144). The root exports
//! none of it.
//!
//! A program keeps the `server.RequestHandle` of a request that waits. `wake` asks the engine for
//! the request's `wake`, at which the router calls the route's `next` again. It finds the entry by
//! the handle, whose generation says whether the entry still holds that request.
//!
//! A response waits while its timer is set (decision 192), so each wait has an end, and a route
//! that the program never wakes runs its `on_timer`.
const std = @import("std");
const assert = std.debug.assert;
const event = @import("../event.zig");
const router_call = @import("router_call.zig");
const router_pool = @import("router_pool.zig");
const router_pool_stream = @import("router_pool_stream.zig");

const Parts = router_pool.Parts;

/// Passes a request's `timer` to its stream route (decision 192): a function route's has ended.
pub fn on_timer(comptime P: type, pool: *P, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype) void {
    @setEvalBranchQuota(Parts(P).branch_quota);
    switch (entry.route) {
        inline else => |tag| {
            const handler = Parts(P).table.routes[@intFromEnum(tag)][router_call.handler_part];
            if (comptime !router_call.is_struct(handler)) return;
            router_pool_stream.run_timer(P, pool, @intFromEnum(tag), entry, context, engine);
        },
    }
}

/// Asks `engine` for the `wake` of request `handle` (decision 199).
pub fn wake(comptime P: type, pool: *P, engine: anytype, handle: event.RequestHandle) bool {
    const entry = open_entry(P, pool, handle) orelse return false;
    engine.wake(entry.request_context.request_id) catch return false;
    return true;
}

/// The entry that `handle` names while its request holds it, or null. A program passes any word
/// as a handle, so an entry past the router's is null too.
fn open_entry(comptime P: type, pool: *P, handle: event.RequestHandle) ?*Parts(P).Entry {
    if (handle.entry >= Parts(P).requests) return null;
    const entry = &pool.entries[handle.entry];
    if (!entry.used or entry.request_context.request_handle.generation != handle.generation) return null;
    assert(entry.request_context.request_handle.entry == handle.entry);
    return entry;
}
