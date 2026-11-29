//! The bytes of a request's body that its route takes, which the router's pool reads at the
//! request's head (decision 178, decision 179 as amended). The root exports none of it.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");

/// The content length that the request's head states, or 0 when it states none (RFC 9110 §8.6).
/// The engine read the field before the router did. A value that no `u64` holds counts as the
/// most, so a route's limit refuses it.
pub fn stated_len(request: *const event.Request) u64 {
    const line = request.headers.find(http.content_length.name) orelse return 0;
    const digits_end = std.mem.indexOfNone(u8, line.value, "0123456789") orelse line.value.len;
    return std.fmt.parseUnsigned(u64, line.value[0..digits_end], @intCast(http.constants.protocol.content_length_radix)) catch std.math.maxInt(u64);
}

/// The bytes of the request's body that its route takes: the least of its Content-Length, the
/// route's `.request_body_max`, and `held_max`, what a function route's entry holds.
pub fn taken(request: *const event.Request, body_max: ?u64, held_max: ?u64) u64 {
    var result: u64 = body_max orelse std.math.maxInt(u64);
    if (held_max) |held| result = @min(result, held);
    if (request.headers.find(http.content_length.name) != null) result = @min(result, stated_len(request));
    return result;
}
