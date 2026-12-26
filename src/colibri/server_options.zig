//! The options of a `colibri.Server` (decision 207): the connections that its engine holds, and who runs its
//! reactor.
const std = @import("std");
const server = @import("server");
const host = @import("host.zig");

const testing = std.testing;

/// What a `Server` holds, fixed at build time: the connections of `server.Capacity`, and who runs the server's
/// reactor (decision 207).
pub const ServerOptions = struct {
    /// The connections over TCP, for h11 and h2.
    tcp_connections: usize = default_capacity.tcp_connections,
    /// The connections over QUIC, for h3.
    quic_connections: usize = default_capacity.quic_connections,
    /// `server.Capacity.receive_pool_len`.
    receive_pool_len: usize = default_capacity.receive_pool_len,
    /// Who runs the reactor: colibri with `.private`, or the program with `.attached`. With `.hosted`, the
    /// program does the I/O on any loop.
    reactor: host.ReactorKind = .private,

    const default_capacity: server.Capacity = .{};
};

/// What the engine of a server with `options` holds. A field that `server.Capacity` gains does not compile here
/// until `ServerOptions` has it too.
pub fn capacity_of(comptime options: ServerOptions) server.Capacity {
    var capacity: server.Capacity = .{};
    for (@typeInfo(server.Capacity).@"struct".fields) |field| @field(capacity, field.name) = @field(options, field.name);
    return capacity;
}

/// Whether a server may hold the connections that `options` names. Each one holds a TCP connection, but a
/// `.attached` one may serve h3 alone (decision 205).
pub fn may_hold(comptime options: ServerOptions) bool {
    return options.tcp_connections > 0 or (options.reactor == .attached and options.quic_connections > 0);
}

test "decision 207: the options of a Server hold the sizes of its engine, and run its own reactor by default" {
    const options: ServerOptions = .{};
    try testing.expectEqual(server.Capacity{}, comptime capacity_of(options));
    try testing.expectEqual(.private, options.reactor);
    const sizes: server.Capacity = .{ .tcp_connections = 1, .quic_connections = 2, .receive_pool_len = 3 };
    try testing.expectEqual(sizes, comptime capacity_of(.{ .tcp_connections = 1, .quic_connections = 2, .receive_pool_len = 3 }));
}
