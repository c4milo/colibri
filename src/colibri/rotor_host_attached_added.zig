//! The connections that a program accepts on listeners of its own and gives to an `.attached` server
//! (decision 209), such as those of a Unix socket for each of its parts. The program's number for a
//! connection tells a route which listener took it.
const std = @import("std");
const server = @import("server");
const host = @import("host.zig");
const rotor_host_attached = @import("rotor_host_attached.zig");
const server_loop = @import("server_loop.zig");

/// The type of a socket of the program's system, which only a build with Rotor names.
pub const Descriptor = if (host.rotor_present) rotor_host_attached.Descriptor else void;

/// Why `add_connection` served no socket.
pub const AddConnectionError = error{
    /// Each of the server's TCP connections is in use, or its TLS sessions are.
    ConnectionsFull,
    /// The program called `shutdown`.
    ShutDown,
};

/// Names a connection that `add_connection` started, for `has_connection`.
pub const AddedConnection = struct {
    index: u32,
    handle: server.ConnectionHandle,
};

/// `Server.add_connection`, without the turn that it asks for.
pub fn add(state: anytype, socket: Descriptor, user_data: u64) AddConnectionError!AddedConnection {
    if (state.stopping.load(.acquire)) return error.ShutDown;
    const client_address = rotor_host_attached.client_address(socket);
    const index = server_loop.add_connection(state, client_address, user_data, state.host.now_ns()) orelse return error.ConnectionsFull;
    state.host.take(@enumFromInt(index), socket);
    return .{ .index = @intCast(index), .handle = state.entries[index].handle };
}

/// `Server.has_connection`. An entry keeps the handle of its last connection, so the socket of a later
/// connection in the same place is not the one that `added` names.
pub fn has(state: anytype, added: AddedConnection) bool {
    return state.sockets[added.index].live and std.meta.eql(state.entries[added.index].handle, added.handle);
}
