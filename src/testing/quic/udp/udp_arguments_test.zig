//! The tests of `udp_arguments.zig`: the command line of `zig build quic-udp`.
const std = @import("std");
const constants = @import("../../constants.zig");
const udp = @import("../../udp.zig");
const udp_arguments = @import("udp_arguments.zig");

const server_of = udp_arguments.server_of;
const parse_connections = udp_arguments.parse_connections;
const parse_address = udp_arguments.parse_address;
const parse_positive = udp_arguments.parse_positive;
const parse_qlogdir = udp_arguments.parse_qlogdir;
const seconds_prefix = udp_arguments.seconds_prefix;
const Server = udp_arguments.Server;

const testing = std.testing;

test "an address is IPv4 in dotted decimal or IPv6 in RFC 4291 text, with its port" {
    const port: u16 = 443;
    const v4 = parse_address("127.0.0.1", port).?;
    try testing.expectEqual(udp.Address.Family.ipv4, v4.family);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, v4.bytes[0..udp.Address.ipv4_bytes]);
    try testing.expectEqual(port, v4.port);
    const v6 = parse_address("fd00:cafe:cafe:100::100", port).?;
    try testing.expectEqual(udp.Address.Family.ipv6, v6.family);
    const expected = [_]u8{ 0xfd, 0x00, 0xca, 0xfe, 0xca, 0xfe, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0x01, 0x00 };
    try testing.expectEqualSlices(u8, &expected, &v6.bytes);
    try testing.expectEqual(port, v6.port);
    const any = parse_address("::", port).?;
    try testing.expectEqual(udp.Address.Family.ipv6, any.family);
    try testing.expectEqual(null, parse_address("127.0.0", port));
    try testing.expectEqual(null, parse_address("256.0.0.1", port));
    try testing.expectEqual(null, parse_address("server4", port));
    try testing.expectEqual(null, parse_address("fe80::1%eth0", port));
}

test "a server holds from 1 to quic_connections_max connections, and names the count in one word" {
    try testing.expectEqual(1, parse_connections("connections=1").?);
    const most = std.fmt.comptimePrint("connections={d}", .{constants.quic_connections_max});
    const too_many = std.fmt.comptimePrint("connections={d}", .{constants.quic_connections_max + 1});
    try testing.expectEqual(constants.quic_connections_max, parse_connections(most).?);
    try testing.expectEqual(null, parse_connections(too_many));
    try testing.expectEqual(null, parse_connections("connections=0"));
    try testing.expectEqual(null, parse_connections("connections="));
    try testing.expectEqual(null, parse_connections("connection=4"));
    try testing.expectEqual(null, parse_connections("once"));
}

test "a server's Unix seconds advance with Rotor's instant, and 0 stays no clock" {
    const started_ns: u64 = 7 * constants.nanoseconds_per_second;
    var server: Server = .{ .address = undefined, .identity_prefix = "", .www = "", .now_seconds = 1_790_000_000 };
    try testing.expectEqual(1_790_000_000, server.seconds_at(started_ns, started_ns));
    const later_ns = started_ns + 90 * constants.nanoseconds_per_second - 1;
    try testing.expectEqual(1_790_000_089, server.seconds_at(started_ns, later_ns));
    server.now_seconds = 0;
    try testing.expectEqual(0, server.seconds_at(started_ns, later_ns));
}

test "a server's clock is one word of Unix seconds, and 0 is no clock" {
    const seconds: u64 = 1_790_000_000;
    try testing.expectEqual(seconds, parse_positive("seconds=1790000000", seconds_prefix).?);
    try testing.expectEqual(null, parse_positive("seconds=0", seconds_prefix));
    try testing.expectEqual(null, parse_positive("seconds=", seconds_prefix));
    try testing.expectEqual(null, parse_positive("second=1790000000", seconds_prefix));
    try testing.expectEqual(null, parse_positive("connections=4", seconds_prefix));
}

test "main schema §12.1: a qlog directory is one word, and an empty one is none" {
    try testing.expectEqualStrings("/logs/qlog/", parse_qlogdir("qlogdir=/logs/qlog/").?);
    try testing.expectEqual(null, parse_qlogdir("qlogdir="));
    try testing.expectEqual(null, parse_qlogdir("qlog=/logs"));
    try testing.expectEqual(null, parse_qlogdir("/index.html"));
}

/// The words of a command line after the address and the port, which `server_of` takes in turn.
/// Test-only.
const Words = struct {
    words: []const []const u8,
    pub fn next(words: *Words) ?[]const u8 {
        if (words.words.len == 0) return null;
        defer words.words = words.words[1..];
        return words.words[0];
    }
};

test "routes=github and routes=forms are one word each, and a server routes over h3 alone" {
    const address = udp.Address.ipv4(.{ 127, 0, 0, 1 }, 443);
    var routed: Words = .{ .words = &.{ "identity", "www", "h3", "routes=github" } };
    const server = server_of(&routed, address).?;
    try testing.expect(server.h3 and server.routes == .github);
    var forms: Words = .{ .words = &.{ "identity", "www", "h3", "routes=forms" } };
    try testing.expectEqual(udp_arguments.Routes.forms, server_of(&forms, address).?.routes);
    var plain: Words = .{ .words = &.{ "identity", "www", "h3" } };
    try testing.expectEqual(udp_arguments.Routes.none, server_of(&plain, address).?.routes);
    var alone: Words = .{ .words = &.{ "identity", "www", "routes=github" } };
    try testing.expectEqual(null, server_of(&alone, address));
    var other: Words = .{ .words = &.{ "identity", "www", "h3", "routes=gitlab" } };
    try testing.expectEqual(null, server_of(&other, address));
}

test "no-gso is one word, and a server sends segments without it" {
    const address = udp.Address.ipv4(.{ 127, 0, 0, 1 }, 443);
    var plain: Words = .{ .words = &.{ "identity", "www", "h3" } };
    try testing.expect(server_of(&plain, address).?.segments);
    var single: Words = .{ .words = &.{ "identity", "www", "h3", "no-gso" } };
    try testing.expect(!server_of(&single, address).?.segments);
    var other: Words = .{ .words = &.{ "identity", "www", "h3", "no-gro" } };
    try testing.expectEqual(null, server_of(&other, address));
    // `bbr` runs through `server`, which the `h3` mode alone does.
    var bbr: Words = .{ .words = &.{ "identity", "www", "h3", "bbr" } };
    try testing.expect(server_of(&bbr, address).?.bbr);
    var bbr_alone: Words = .{ .words = &.{ "identity", "www", "bbr" } };
    try testing.expectEqual(null, server_of(&bbr_alone, address));
    // `newreno` likewise, and a server runs one controller.
    var newreno: Words = .{ .words = &.{ "identity", "www", "h3", "newreno" } };
    try testing.expect(server_of(&newreno, address).?.newreno);
    var newreno_alone: Words = .{ .words = &.{ "identity", "www", "newreno" } };
    try testing.expectEqual(null, server_of(&newreno_alone, address));
    var both: Words = .{ .words = &.{ "identity", "www", "h3", "bbr", "newreno" } };
    try testing.expectEqual(null, server_of(&both, address));
    // `careful-resume` likewise, under any controller.
    var resumes: Words = .{ .words = &.{ "identity", "www", "h3", "bbr", "careful-resume" } };
    try testing.expect(server_of(&resumes, address).?.careful_resume);
    var without: Words = .{ .words = &.{ "identity", "www", "h3", "bbr" } };
    try testing.expect(!server_of(&without, address).?.careful_resume);
    var resumes_alone: Words = .{ .words = &.{ "identity", "www", "careful-resume" } };
    try testing.expectEqual(null, server_of(&resumes_alone, address));
    // `idle=<milliseconds>` likewise, and no server advertises an idle timeout of 0.
    var idle: Words = .{ .words = &.{ "identity", "www", "h3", "idle=2000" } };
    try testing.expectEqual(2000, server_of(&idle, address).?.idle_ms.?);
    var idle_alone: Words = .{ .words = &.{ "identity", "www", "idle=2000" } };
    try testing.expectEqual(null, server_of(&idle_alone, address));
    var idle_none: Words = .{ .words = &.{ "identity", "www", "h3", "idle=0" } };
    try testing.expectEqual(null, server_of(&idle_none, address));
}
