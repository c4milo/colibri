//! The parts of an https origin that a person writes: `https://`, a host's name and an optional port
//! (decision 201). A command line or a configuration names a server this way, and a client needs its
//! host, its port and its authority apart.
const std = @import("std");
const assert = std.debug.assert;
const uri = @import("uri.zig");
const constants = @import("../constants.zig");

/// The parts of an https origin (RFC 9110 §4.3.2). Each slice is of the text that `https_origin` read.
pub const HttpsOrigin = struct {
    /// The host and the port as the text has them, which a request sends in Host or `:authority`
    /// (RFC 9110 §7.2).
    authority: []const u8,
    /// The host's name, which the server's certificate must hold (RFC 9110 §4.3.4).
    host: []const u8,
    /// The port, 443 where the text names none (RFC 9110 §4.2.2).
    port: u16,
};

/// Reads an https origin, with or without one "/" after it. Gives null for any other text: another
/// scheme, user information, a path, a query, no host, or a port that no server has. It gives null for
/// an IP address too, because `tls.Trust.web_pki` compares a certificate with a name alone.
pub fn https_origin(octets: []const u8) ?HttpsOrigin {
    const read = origin(octets, constants.protocol.https_scheme) orelse return null;
    if (!is_name(read.host)) return null;
    return .{ .authority = read.authority, .host = read.host, .port = read.port orelse constants.protocol.https_port };
}

/// The parts of an origin of any scheme and any host. Each slice is of the text that `origin` read.
pub const Origin = struct {
    authority: []const u8,
    /// The host as the text has it, which may be empty.
    host: []const u8,
    /// Null where the text names none.
    port: ?u16,
};

/// Reads an origin of `scheme`, with or without one "/" after it. Gives null for any other text, as
/// `https_origin` does, and leaves what the host may be to the caller.
pub fn origin(octets: []const u8, scheme: []const u8) ?Origin {
    const parts = uri.absolute_uri(octets) orelse return null;
    // RFC 3986 §3.1: a scheme is the same in either case.
    if (!std.ascii.eqlIgnoreCase(parts.scheme, scheme)) return null;
    const authority = parts.authority orelse return null;
    const written_len = parts.scheme.len + "://".len + authority.len;
    assert(written_len <= octets.len);
    const rest = octets[written_len..];
    if (rest.len > 0 and !std.mem.eql(u8, rest, "/")) return null;
    // RFC 9110 §4.2.4: a sender writes no userinfo. `split_host_port` leaves its "@" in the host.
    if (std.mem.indexOfScalar(u8, authority, '@') != null) return null;
    const host, const port = uri.split_host_port(authority) orelse return null;
    const digits = port orelse return .{ .authority = authority, .host = host, .port = null };
    return .{ .authority = authority, .host = host, .port = port_of(digits) orelse return null };
}

/// Whether `host` is a name that a certificate can hold: 1 to 253 bytes (RFC 9110 §4.2.2 refuses an
/// empty host), and no IP address.
fn is_name(host: []const u8) bool {
    if (host.len == 0 or host.len > constants.protocol.host_name_len_max) return false;
    // RFC 3986 §3.2.2: only an IP-literal starts with "[".
    if (host[0] == '[') return false;
    return !uri.is_ipv4(host);
}

/// The port that `digits` name, or null for no digit, for 0 and for one past 65,535. `absolute_uri`
/// checked that each byte is a digit.
fn port_of(digits: []const u8) ?u16 {
    assert(uri.is_port(digits));
    const port = std.fmt.parseInt(u16, digits, constants.protocol.port_radix) catch return null;
    return if (port == 0) null else port;
}

const testing = std.testing;

fn expect_origin(octets: []const u8, authority: []const u8, host: []const u8, port: u16) !void {
    const read = https_origin(octets) orelse return error.TestExpectedOrigin;
    try testing.expectEqualStrings(authority, read.authority);
    try testing.expectEqualStrings(host, read.host);
    try testing.expectEqual(port, read.port);
}

test "RFC 9110 §4.2.2: an https origin gives its authority, its host and its port" {
    try expect_origin("https://api.example.com", "api.example.com", "api.example.com", 443);
    try expect_origin("https://api.example.com/", "api.example.com", "api.example.com", 443);
    try expect_origin("HTTPS://localhost:8443", "localhost:8443", "localhost", 8443);
    try expect_origin("https://a:65535/", "a:65535", "a", 65535);
}

test "a text that is no https origin gives null" {
    for ([_][]const u8{
        "",                  "api.example.com", "http://a",        "https:",        "https:a",
        "https://",          "https:///",       "https://:443",    "https://a/v1",  "https://a//",
        "https://a?b",       "https://a/?b",    "https://a#b",     "https://a b",   "https://user@a",
        "https://user@a:80", "https://a:0",     "https://a:65536", "https://a:",    "https://a:+1",
        "https://a:1:2",     "https://a:99999", "ahttps://a",      "https://a\r\n",
    }) |octets| try testing.expectEqual(null, https_origin(octets));
}

test "an address gives null, and a name that only looks like one does not" {
    for ([_][]const u8{ "https://127.0.0.1:8443", "https://[::1]:8443", "https://[::1]", "https://1.2.3.4/" }) |octets| {
        try testing.expectEqual(null, https_origin(octets));
    }
    try expect_origin("https://1.2.3.4.example", "1.2.3.4.example", "1.2.3.4.example", 443);
}

test "RFC 1035 §2.3.4: a host has 253 bytes at most" {
    const longest = "https://" ++ ("a" ** constants.protocol.host_name_len_max);
    try testing.expectEqual(constants.protocol.host_name_len_max, https_origin(longest).?.host.len);
    try testing.expectEqual(null, https_origin(longest ++ "a"));
}

test "an origin of another scheme names any host, and says that it has no port" {
    const address = origin("http://127.0.0.1:4318/", "http") orelse return error.TestExpectedOrigin;
    try testing.expectEqualStrings("127.0.0.1", address.host);
    try testing.expectEqual(4318, address.port);
    const without = origin("http://[::1]", "http") orelse return error.TestExpectedOrigin;
    try testing.expectEqualStrings("[::1]", without.host);
    try testing.expectEqual(null, without.port);
    for ([_][]const u8{ "https://a", "http://a:0", "http://a:", "http://ada:secret@a", "http://a/v1" }) |octets| try testing.expectEqual(null, origin(octets, "http"));
}

test "RFC 3986 §3.2.2: an IPv4address gives its four bytes" {
    try testing.expectEqual([_]u8{ 127, 0, 10, 255 }, uri.ipv4_address("127.0.10.255").?);
    for ([_][]const u8{ "", "127.0.0", "127.0.0.0.1", "127.0.0.256", "127.00.0.1", "127.0.0.+1", "127.0.0." }) |octets| try testing.expectEqual(null, uri.ipv4_address(octets));
}
