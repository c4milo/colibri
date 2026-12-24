//! `colibri.TraceCollector`: where a program's OpenTelemetry collector is (decision 203, design
//! §8 step 148). A person writes it as a URL such as `http://127.0.0.1:4318`.
//!
//! It is on the host of the program alone, because the exporter's connection has no TLS. That
//! collector sends the spans on, with the encryption and the password that their storage asks for.
const std = @import("std");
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
        const origin = uri.origin(text, http_scheme) orelse return error.CollectorInvalid;
        const port = origin.port orelse return error.CollectorInvalid;
        return .{ .authority = origin.authority, .address = try address_of(origin.host), .port = port };
    }
};

const http_scheme = "http";
/// The bytes of an IPv6 address (RFC 4291 §2).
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
    const octets = uri.ipv4_address(host) orelse return error.CollectorInvalid;
    if (octets[0] != loopback_ipv4_network) return error.CollectorNotLocal;
    return .init(&octets, 0);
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
