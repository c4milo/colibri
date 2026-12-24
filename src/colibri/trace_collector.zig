//! `colibri.TraceCollector`: where a program's OpenTelemetry collector is (decision 203, design
//! §8 step 148). A person writes it as a URL such as `http://127.0.0.1:4318`.
//!
//! It is on the host of the program alone, because the exporter's connection has no TLS. That
//! collector sends the spans on, with the encryption and the password that their storage asks for.
const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const uri = @import("http").uri;

pub const TraceCollector = struct {
    /// The address and the port as the text has them, which each request sends in Host.
    authority: []const u8,
    address: client.Address,
    port: u16,

    pub const ParseError = error{
        /// The text is no `http://` URL of an IP address and a port, with no path but "/".
        CollectorInvalid,
        /// The address is not one of this host, so the spans would cross a network in clear.
        CollectorNotLocal,
    };

    /// Reads the address of a collector from `text`, which the program keeps while its exporter
    /// lives.
    pub fn parse(text: []const u8) ParseError!TraceCollector {
        const parts = uri.absolute_uri(text) orelse return error.CollectorInvalid;
        // RFC 3986 §3.1: a scheme is the same in either case.
        if (!std.ascii.eqlIgnoreCase(parts.scheme, "http")) return error.CollectorInvalid;
        const authority = parts.authority orelse return error.CollectorInvalid;
        const written_len = parts.scheme.len + "://".len + authority.len;
        assert(written_len <= text.len);
        const rest = text[written_len..];
        if (rest.len > 0 and !std.mem.eql(u8, rest, "/")) return error.CollectorInvalid;
        // RFC 9110 §4.2.4: an "http" URI has no userinfo. A password would go out in Host.
        if (std.mem.findScalar(u8, authority, '@') != null) return error.CollectorInvalid;
        const host, const digits = uri.split_host_port(authority) orelse return error.CollectorInvalid;
        const port_digits = digits orelse return error.CollectorInvalid;
        // `absolute_uri` lets no other port through (RFC 3986 §3.2.3). `parseInt` reads a sign and "_".
        assert(uri.is_port(port_digits));
        const port = std.fmt.parseInt(u16, port_digits, decimal_radix) catch return error.CollectorInvalid;
        // RFC 6335 §6: port 0 is reserved.
        if (port == 0) return error.CollectorInvalid;
        return .{ .authority = authority, .address = try address_of(host), .port = port };
    }
};

const decimal_radix = 10;
/// The bytes of an IPv4 address (RFC 791 §3.1), and of an IPv6 one (RFC 4291 §2).
const ipv4_len = 4;
const ipv6_len = 16;
/// RFC 1122 §3.2.1.3: 127.0.0.0/8 is the host itself.
const loopback_ipv4_network = 127;
/// RFC 4291 §2.5.3: ::1 is the host itself. Its other spellings are refused, not misread.
const loopback_ipv6_text = "[::1]";
const loopback_ipv6: [ipv6_len]u8 = @bitCast(std.mem.nativeToBig(u128, 1));

/// The address that `host` names, with port 0, as a destination names each of its addresses.
fn address_of(host: []const u8) TraceCollector.ParseError!client.Address {
    if (std.mem.eql(u8, host, loopback_ipv6_text)) return .init(&loopback_ipv6, 0);
    if (std.mem.startsWith(u8, host, "[")) return error.CollectorNotLocal;
    // The program does no DNS here, so a name says nothing of where the collector is.
    const octets = ipv4_of(host) orelse return error.CollectorInvalid;
    if (octets[0] != loopback_ipv4_network) return error.CollectorNotLocal;
    return .init(&octets, 0);
}

/// The four bytes of an IPv4address, each a decimal number with no leading zero (RFC 3986
/// §3.2.2), or null for another text. Some programs read a leading zero as octal.
fn ipv4_of(host: []const u8) ?[ipv4_len]u8 {
    var octets: [ipv4_len]u8 = undefined;
    var parts = std.mem.splitScalar(u8, host, '.');
    for (&octets) |*octet| {
        const part = parts.next() orelse return null;
        for (part) |digit| {
            // RFC 3986 §3.2.2: a dec-octet holds digits alone.
            if (!std.ascii.isDigit(digit)) return null;
        }
        // RFC 3986 §3.2.2: a dec-octet has no leading zero.
        if (part.len > 1 and part[0] == '0') return null;
        octet.* = std.fmt.parseInt(u8, part, decimal_radix) catch return null;
    }
    return if (parts.next() == null) octets else null;
}

const testing = std.testing;

test "decision 203: a collector is an IP address of this host and a port" {
    const ipv4 = try TraceCollector.parse("http://127.0.0.1:4318");
    try testing.expectEqualStrings("127.0.0.1:4318", ipv4.authority);
    try testing.expectEqual(4318, ipv4.port);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, ipv4.address.octets[0..ipv4.address.len]);
    try testing.expectEqual(0, ipv4.address.port);
    const ipv6 = try TraceCollector.parse("http://[::1]:4318/");
    try testing.expectEqualStrings("[::1]:4318", ipv6.authority);
    try testing.expectEqualSlices(u8, &loopback_ipv6, ipv6.address.octets[0..ipv6.address.len]);
    try testing.expectEqual(1, loopback_ipv6[ipv6_len - 1]);
}

test "decision 203: spans leave this host over no connection in clear" {
    for ([_][]const u8{ "http://10.0.0.7:4318", "http://0.0.0.0:4318", "http://128.0.0.1:4318", "http://[2001:db8::1]:4318" }) |text|
        try testing.expectError(error.CollectorNotLocal, TraceCollector.parse(text));
}

test "decision 203: other texts are no collector" {
    const texts = [_][]const u8{
        "",                                 "127.0.0.1:4318",                  "https://127.0.0.1:4318",          "http://127.0.0.1",
        "http://127.0.0.1:",                "http://127.0.0.1:0",              "http://127.0.0.1:65536",          "http://localhost:4318",
        "http://ada@127.0.0.1:4318",        "http://127.0.0.1:4318/v1/traces", "http://127.0.0.1:4318?key=value", "http://127.1:4318",
        "http://127.0.0.1:+4318",           "http://127.0.0.256:4318",         "http://127.00.0.1:4318",          "http://127.0.0.0.1:4318",
        "http://ada:secret@127.0.0.1:4318",
    };
    for (texts) |text| try testing.expectError(error.CollectorInvalid, TraceCollector.parse(text));
}

test "decision 115: a TraceCollector's names" {
    try @import("core").public_names.expect(TraceCollector, &.{ "ParseError", "parse" });
}
