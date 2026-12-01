//! The bytes of a request's body that its route takes, which the router's pool reads at the
//! request's head (decision 178, decision 179 as amended). The root exports none of it.
const std = @import("std");
const http = @import("http");
const h2 = @import("h2");
const event = @import("../event.zig");
const router_call = @import("router_call.zig");
const router_pool_form = @import("router_pool_form.zig");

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
