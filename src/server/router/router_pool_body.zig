//! The bytes of a request's body that its route takes, which the router's pool reads at the
//! request's head (decision 178, decision 179 as amended). The root exports none of it.
const std = @import("std");
const http = @import("http");
const h2 = @import("h2");
const event = @import("../event.zig");
const router_call = @import("router_call.zig");
const router_pool = @import("router_pool.zig");
const router_pool_form = @import("router_pool_form.zig");

const Parts = router_pool.Parts;

/// The content length that the request's head states, or 0 when it states none (RFC 9110 §8.6).
/// The engine read the field before the router did. A value that no `u64` holds counts as the
/// most, so a route's limit refuses it.
pub fn stated_len(request: *const event.Request) u64 {
    const line = request.headers.find(http.content_length.name) orelse return 0;
    const digits_end = std.mem.indexOfNone(u8, line.value, "0123456789") orelse line.value.len;
    return std.fmt.parseUnsigned(u64, line.value[0..digits_end], @intCast(http.constants.protocol.content_length_radix)) catch std.math.maxInt(u64);
}

/// The most bytes of a request's body that its route takes: the least of the route's
/// `.request_body_max` and `held_max`, what a function route's entry holds, or null when the route
/// names neither. The router reads no field for it: h2 opens no more than the request's
/// Content-Length (RFC 9113 §8.1.1, decision 179 as amended). Comptime-only.
pub fn bound(comptime body_max: ?u64, comptime held_max: ?u64) ?u64 {
    const max = body_max orelse return held_max;
    const held = held_max orelse return max;
    return @min(max, held);
}

/// Whether a route that takes at most `most` bytes may need an h2 stream's window wider than
/// `h2.constants.policy.window_initial`, the one a server advertises at the start. A window never
/// shrinks, so a route that takes no more than that widens nothing, and the router makes no call
/// for it (decision 179 as amended). Comptime-only.
pub fn widens(comptime most: ?u64) bool {
    const max = most orelse return true;
    return max > h2.constants.policy.window_initial;
}

/// Whether `route` holds no raw byte of its body, since it names `.form` (decision 180).
/// Comptime-only.
pub fn form_route(comptime route: anytype) bool {
    return router_pool_form.Fields(route) != void;
}

/// Whether `route` is a stream route that reads its body through `on_data`. Its window holds what
/// the router holds until it reads a byte, and then opens to its whole bound (decision 184). The
/// router cannot tell such a route from one that keeps every byte until the body ends, which holds
/// no more than a function route does. Comptime-only.
pub fn opens_on_read(comptime route: anytype) bool {
    const handler = route[router_call.handler_part];
    return router_call.is_struct(handler) and !form_route(route) and router_call.has(handler, "on_data");
}

/// The most bytes of the body that the router holds for `route` before the route reads one: the
/// entry's `request_body_bytes` for a function route and for a stream route that reads through
/// `on_data` (decision 184), and null for a route with `.form` (decision 180) or a stream route
/// whose body the router drops. Comptime-only.
pub fn held_before_read(comptime route: anytype, comptime request_body_bytes: usize) ?u64 {
    const handler = route[router_call.handler_part];
    if (form_route(route)) return null;
    if (router_call.is_struct(handler) and !opens_on_read(route)) return null;
    return request_body_bytes;
}

/// Refuses a request that states more content than its route takes, and tells the engine the most
/// the route takes, so an h2 client may send that much with no wait (decision 179 as amended).
/// Whether the route runs.
pub fn admit(comptime P: type, comptime tag: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, request: *const event.Request) bool {
    const body_max = comptime router_pool.route_options(Parts(P).table.routes[tag]).request_body_max;
    // RFC 9110 §15.5.14: a request that states more content than the route takes gets 413 at its
    // head, with no call of the route (decision 178).
    if (body_max != null and stated_len(request) > body_max.?) {
        router_pool.refuse(P, entry, context, engine, router_pool.content_too_large);
        return false;
    }
    // Decision 184: a stream route that reads through `on_data` opens its window once it reads.
    entry.body.opens_on_read = comptime opens_on_read(Parts(P).table.routes[tag]);
    const held_max = comptime held_before_read(Parts(P).table.routes[tag], Parts(P).request_body_bytes);
    const most = comptime bound(body_max, held_max);
    if (comptime !widens(most)) return true;
    if (!request.end) engine.expect_body(request.id, most orelse std.math.maxInt(u64));
    return true;
}

const testing = std.testing;

test "decision 179 as amended: a route's bound is the least of its limit and its entry's memory" {
    try testing.expectEqual(@as(?u64, 8), bound(8, 16));
    try testing.expectEqual(@as(?u64, 8), bound(16, 8));
    try testing.expectEqual(@as(?u64, 16), bound(null, 16));
    try testing.expectEqual(@as(?u64, 8), bound(8, null));
    try testing.expectEqual(@as(?u64, null), bound(null, null));
}

test "decision 179 as amended: a route widens a stream's window only past h2's initial window" {
    const initial = h2.constants.policy.window_initial;
    try testing.expect(!widens(0));
    try testing.expect(!widens(initial));
    try testing.expect(widens(initial + 1));
    try testing.expect(widens(null));
}
