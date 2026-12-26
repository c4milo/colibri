//! The client's address of a socket that an accept took (decision 200), for `.private`. Rotor's
//! accept gives no address, and Rotor has no call that asks for one, so this file calls
//! getpeername(2) itself: through a system call on Linux, which needs no libc, and through the
//! libSystem that every macOS program links. It is a file of colibri's own Rotor host.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const rotor = @import("rotor");
const server = @import("server");

const posix = std.posix;

comptime {
    // The two systems Rotor's backends run on (decision 58).
    assert(builtin.os.tag == .linux or builtin.os.tag.isDarwin());
}

/// The space for the address of an IPv4 or an IPv6 socket, as the system writes it.
const SocketAddress = extern union {
    any: posix.sockaddr,
    ipv4: posix.sockaddr.in,
    ipv6: posix.sockaddr.in6,
};

/// The address and port of the client of `socket`, a TCP socket that an accept took. Null when the
/// system gives none, as for a client that reset the connection before this call.
pub fn client_address(socket: rotor.Descriptor) ?server.Address {
    assert(socket >= 0);
    var address = std.mem.zeroes(SocketAddress);
    var len: posix.socklen_t = @sizeOf(SocketAddress);
    if (!ask(socket, &address, &len)) return null;
    return address_of(&address);
}

fn ask(socket: rotor.Descriptor, address: *SocketAddress, len: *posix.socklen_t) bool {
    if (builtin.os.tag == .linux) return std.os.linux.errno(std.os.linux.getpeername(socket, &address.any, len)) == .SUCCESS;
    return std.c.getpeername(socket, &address.any, len) == 0;
}

/// `address` in colibri's form, or null for a family that is not IPv4 or IPv6.
fn address_of(address: *const SocketAddress) ?server.Address {
    switch (address.any.family) {
        posix.AF.INET => return .init(std.mem.asBytes(&address.ipv4.addr), std.mem.bigToNative(u16, address.ipv4.port)),
        posix.AF.INET6 => {
            var held = server.Address.init(&address.ipv6.addr, std.mem.bigToNative(u16, address.ipv6.port));
            held.scope_id = address.ipv6.scope_id;
            return held;
        },
        else => return null,
    }
}

const testing = std.testing;

const test_port: u16 = 50_001;
const test_scope: u32 = 3;
test "decision 200: the system's address becomes colibri's, with its port and its interface" {
    const port = std.mem.nativeToBig(u16, test_port);
    // 192.0.2.7 (RFC 5737) and fe80::1.
    const test_ipv4 = [_]u8{ 192, 0, 2, 7 };
    const test_ipv6 = [_]u8{ 0xfe, 0x80 } ++ [_]u8{0} ** 13 ++ [_]u8{1};
    const ipv4: SocketAddress = .{ .ipv4 = .{ .port = port, .addr = @bitCast(test_ipv4) } };
    try testing.expectEqual(server.Address.init(&test_ipv4, test_port), address_of(&ipv4).?);
    const ipv6: SocketAddress = .{ .ipv6 = .{ .port = port, .flowinfo = 0, .addr = test_ipv6, .scope_id = test_scope } };
    var expected = server.Address.init(&test_ipv6, test_port);
    expected.scope_id = test_scope;
    try testing.expectEqual(expected, address_of(&ipv6).?);
    const unspecified = std.mem.zeroes(SocketAddress);
    try testing.expectEqual(null, address_of(&unspecified));
}

test "decision 200: a socket with no client gives no address" {
    const local = rotor.Address.ipv4(.{ 127, 0, 0, 1 }, 0);
    const listener = try rotor.sync.listen(&local, .{ .backlog = 1, .reuse_port = false });
    defer rotor.sync.close_now(listener);
    try testing.expectEqual(null, client_address(listener));
}
