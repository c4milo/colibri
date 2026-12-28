//! The target of a request in the one form that a service and `sigv4` read the same way (decision
//! 209).
//!
//! A service normalizes the path and the query of the request that it got before it computes the
//! signature. So `is_canonical` takes only a target that this leaves as it is, and a program gets an
//! error in place of a signature that no service accepts.
const std = @import("std");
const core = @import("core");
const http = @import("http");

/// Whether `target` is a path, and "?" with a query when it has one, where:
/// - each byte of a segment, a name or a value is as `http.uri.write_encoded` writes it with
///   `.unreserved`;
/// - no segment is ".", ".." or empty, but the last one may be empty;
/// - each parameter has a "=", and the parameters are in ascending order of name and then of value.
pub fn is_canonical(target: []const u8) bool {
    const path, const query = split(target);
    if (!is_canonical_path(path)) return false;
    // A "?" with nothing after it is a query with no parameter, and no request needs it.
    return path.len == target.len or is_canonical_query(query);
}

/// The path of `target` and its query, which is empty when there is no "?".
pub fn split(target: []const u8) struct { []const u8, []const u8 } {
    return std.mem.cutScalar(u8, target, '?') orelse .{ target, "" };
}

fn is_canonical_path(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    var segments = std.mem.splitScalar(u8, path[1..], '/');
    while (segments.next()) |segment| {
        // RFC 3986 §5.2.4 removes the dot segments, and a service removes an empty one too.
        if (segment.len == 0 and segments.peek() != null) return false;
        if (std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return false;
        if (!is_encoded(segment)) return false;
    }
    return true;
}

const Parameter = struct { name: []const u8, value: []const u8 };

fn is_canonical_query(query: []const u8) bool {
    var before: ?Parameter = null;
    var parameters = std.mem.splitScalar(u8, query, '&');
    while (parameters.next()) |parameter| {
        const name, const value = std.mem.cutScalar(u8, parameter, '=') orelse return false;
        if (name.len == 0 or !is_encoded(name) or !is_encoded(value)) return false;
        if (before) |last| {
            const order = std.mem.order(u8, last.name, name);
            if (order == .gt or (order == .eq and std.mem.order(u8, last.value, value) == .gt)) return false;
        }
        before = .{ .name = name, .value = value };
    }
    return true;
}

/// Whether `text` is what `http.uri.write_encoded` writes for the bytes that it encodes.
fn is_encoded(text: []const u8) bool {
    var rest = text;
    // Bounded: each pass takes a byte at least.
    for (0..text.len) |_| {
        if (rest.len == 0) break;
        const byte = http.uri.decoded_at(rest, 0) orelse rest[0];
        var buffer: [http.uri.encoded_len]u8 = undefined;
        var writer = core.Writer.init(&buffer);
        http.uri.write_encoded(&writer, &.{byte}, .unreserved) catch unreachable;
        rest = std.mem.cutPrefix(u8, rest, writer.written()) orelse return false;
    }
    return true;
}

const testing = std.testing;

test "a target in the form that a service signs is canonical" {
    for ([_][]const u8{
        "/",           "/a",        "/a/",       "/a/b-._~9", "/a%20b%2Fc",  "/.../.a",
        "/?a=",        "/?a=1&b=2", "/?a=1&a=1", "/?a=1&a=2", "/?a=2&a-b=1", "/a?Action=x&B=%26",
        "/?a%2Fb=%3D", "/?B=1&a=1",
    }) |target| {
        errdefer std.debug.print("target: {s}\n", .{target});
        try testing.expect(is_canonical(target));
    }
}

test "a target that a service would sign in another form is not canonical" {
    for ([_][]const u8{
        "",       "a",         "*",       "//",     "/a//b",      "/.",          "/..",       "/a/./b",  "/a/../b",
        "/a b",   "/a:b",      "/a%2fb",  "/a%2",   "/a%",        "/a%GG",       "/%41",      "/%7E",    "/\xc3\xa9",
        "/?",     "/?a",       "/?=1",    "/?a=1&", "/?&a=1",     "/?b=1&a=1",   "/?a=2&a=1", "/?a=b=c", "/?a=b c",
        "/?a=+?", "/?a=1?b=2", "/?a=%2f", "/?a%=1", "/a\r\nx: y", "/?a-b=1&a=2", "/#a",       "/%4",
    }) |target| {
        errdefer std.debug.print("target: {s}\n", .{target});
        try testing.expect(!is_canonical(target));
    }
}

test "what write_encoded writes is canonical, for each byte" {
    for (0..std.math.maxInt(u8) + 1) |byte| {
        var buffer: [http.uri.encoded_len + "/a".len]u8 = undefined;
        var writer = core.Writer.init(&buffer);
        try writer.write_bytes("/a");
        try http.uri.write_encoded(&writer, &.{@intCast(byte)}, .unreserved);
        try testing.expect(is_canonical(writer.written()));
    }
}
