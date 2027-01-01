//! What the client's own files call on a `Request` and a `Response`, and no program does
//! (decision 115): the Content-Length a request sends, how it frames its body and whether it says
//! it accepts trailers, and clearing a response before an exchange
//! writes it. `client.zig` does not export this file, so a program reaches neither.
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const event = @import("event.zig");
const constants = @import("constants.zig");
const headers = @import("headers.zig");

const Request = event.Request;
const Response = event.Response;

/// What `Response.status` holds before the final head. A peer sends three digits, 000 to 999
/// (RFC 9110 §15), so the client uses a value above 999, which no peer can send. The client
/// checks with it that it records one final head, and a program reads `result`.
pub const no_status: http.Status = @enumFromInt(std.math.maxInt(u16));

comptime {
    const digits = http.constants.protocol.status_digits_len;
    const radix = http.constants.protocol.status_digit_radix;
    assert(@intFromEnum(no_status) >= std.math.pow(u16, radix, digits));
}

/// The Content-Length value of `request`, written into `digits`, or null when it sends none.
/// RFC 9110 §8.6: a user agent sends one when the request has content, or when its method gives
/// content a meaning, as POST's and PUT's do (RFC 9110 §9.3.3, §9.3.4). A streamed request sends
/// the length it states, and none when it states none (decision 153 ruling 7).
pub fn content_length(request: *const Request, digits: []u8) ?[]const u8 {
    if (request.streamed.request) {
        const stated = request.streamed.request_len orelse return null;
        return std.fmt.bufPrint(digits, "{d}", .{stated}) catch unreachable;
    }
    const method = http.method.standard(request.method);
    const defines_content = method == .post or method == .put;
    if (request.body.len == 0 and !defines_content) return null;
    return std.fmt.bufPrint(digits, "{d}", .{request.body.len}) catch unreachable;
}

/// Whether h11 sends `request`'s body chunked: it goes in pieces and states no length (RFC 9112
/// §7.1, decision 153 ruling 7), or a trailer section follows it, which only a chunked body
/// carries (RFC 9112 §7.1.2, decision 152).
pub fn chunked(request: *const Request) bool {
    if (request.trailers.len > 0) return true;
    return request.streamed.request and request.streamed.request_len == null;
}

/// Whether the client adds `te: trailers` to `request`: its response has a buffer for trailers,
/// and the request's own headers name no TE (RFC 9110 §10.1.4, decision 152 ruling 7).
pub fn adds_te(request: *const Request, response: *const Response) bool {
    if (response.trailers.buffer.len == 0) return false;
    return !names_te(request);
}

/// Whether `request`'s own headers name TE (RFC 9110 §10.1.4).
pub fn names_te(request: *const Request) bool {
    for ([_][]const event.Header{ request.headers, request.never_indexed.headers }) |list| {
        for (list) |field| if (http.connection_specific.classify(field.name) == .te) return true;
    }
    return false;
}

/// Clears what the client writes into `response`, so an exchange writes it anew, and keeps where
/// the response goes.
pub fn clear(response: *Response) void {
    response.result = .pending;
    response.status = no_status;
    response.interims = 0;
    response.body_len = 0;
    response.body_sent = 0;
    response.error_code = 0;
    response.handshake_alert = null;
    response.tcp_connected = false;
    response.coding = null;
    headers.clear(&response.headers);
    headers.clear(&response.trailers);
    assert(response.result == .pending and response.body_len == 0);
}

const testing = std.testing;

test "clearing a response makes it pending again, and keeps where the response goes" {
    var buffer: [8]u8 = undefined;
    var response: Response = .{ .headers = .{ .buffer = &buffer, .len = 5 }, .trailers = .{ .buffer = &buffer, .len = 3 } };
    response.result = .response;
    response.status = .ok;
    response.body_len = 3;
    response.coding = .gzip;
    response.handshake_alert = .{ .description = .handshake_failure, .origin = .peer };
    response.tcp_connected = true;
    clear(&response);
    try testing.expectEqual(.pending, response.result);
    try testing.expectEqual(no_status, response.status);
    try testing.expectEqual(0, response.body_len);
    try testing.expectEqual(null, response.coding);
    try testing.expectEqual(null, response.handshake_alert);
    try testing.expectEqual(false, response.tcp_connected);
    try testing.expectEqual(0, response.headers.len);
    try testing.expectEqual(0, response.trailers.len);
    try testing.expectEqual(buffer.len, response.headers.buffer.len);
}

test "RFC 9110 §8.6: a request names its content's length, and a POST or PUT names it when empty" {
    var digits: [constants.limits.content_length_digits_max]u8 = undefined;
    const get: Request = .{ .method = "GET", .path = "/" };
    try testing.expectEqual(null, content_length(&get, &digits));
    const empty_post: Request = .{ .method = "POST", .path = "/" };
    try testing.expectEqualStrings("0", content_length(&empty_post, &digits).?);
    const put: Request = .{ .method = "PUT", .path = "/", .body = "abc" };
    try testing.expectEqualStrings("3", content_length(&put, &digits).?);
}

test "decision 153: a streamed request states the length it names, and none when it names none" {
    var digits: [constants.limits.content_length_digits_max]u8 = undefined;
    const stated: Request = .{ .method = "POST", .path = "/", .streamed = .{ .request = true, .request_len = 26 } };
    try testing.expectEqualStrings("26", content_length(&stated, &digits).?);
    try testing.expect(!chunked(&stated));
    const unstated: Request = .{ .method = "POST", .path = "/", .streamed = .{ .request = true } };
    try testing.expectEqual(null, content_length(&unstated, &digits));
    try testing.expect(chunked(&unstated));
}

test "decision 152: a request with trailers goes chunked, and a trailer buffer asks for te: trailers" {
    const trailers = [_]event.Header{.{ .name = "grpc-status", .value = "0" }};
    const with_trailers: Request = .{ .method = "POST", .path = "/", .body = "abc", .trailers = &trailers };
    try testing.expect(chunked(&with_trailers));
    var buffer: [8]u8 = undefined;
    const reads_trailers: Response = .{ .trailers = .{ .buffer = &buffer } };
    const drops_trailers: Response = .{};
    try testing.expect(adds_te(&with_trailers, &reads_trailers));
    try testing.expect(!adds_te(&with_trailers, &drops_trailers));
    // RFC 9110 §10.1.4: the program's own TE stands.
    const te = [_]event.Header{.{ .name = "TE", .value = "trailers" }};
    const names_its_own: Request = .{ .method = "GET", .path = "/", .headers = &te };
    try testing.expect(!adds_te(&names_its_own, &reads_trailers));
    // A never-indexed TE is the program's own TE too (decision 158 ruling 9).
    const never_indexed: Request = .{ .method = "GET", .path = "/", .never_indexed = .{ .headers = &te } };
    try testing.expect(!adds_te(&never_indexed, &reads_trailers));
}
