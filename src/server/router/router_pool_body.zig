//! The bytes of a request's body that its route takes, which the router's pool reads at the
//! request's head (decision 178, decision 179 as amended). The root exports none of it.
const std = @import("std");
const http = @import("http");
const h2 = @import("h2");
const event = @import("../event.zig");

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
