//! Which address a connection's client has (decision 200), and the program's number for the
//! connection (decision 209). The program gives a TCP client's address to `accept`, and a QUIC
//! client's with each datagram, since colibri owns no socket (non-negotiable 1). `server.zig` does
//! not export this file.
const quic = @import("quic");
const event = @import("../event.zig");
const State = @import("engine_state.zig").State;

const PeerAddress = quic.PeerAddress;

/// The address of the client of `connection`, or null when the program gave none or when the
/// connection ended.
pub fn client_address(state: *State, connection: event.ConnectionHandle) ?PeerAddress {
    const slot = state.slots.resolve(connection) orelse return null;
    const address = if (state.is_tcp(slot)) state.client_addresses[slot] else validated_address(&state.connections.at(slot).transport);
    // An address of no bytes is how a program names none (decision 72).
    return if (address.len == 0) null else address;
}

/// The number that the program gave `accept` for `connection` (decision 209), or null for a QUIC
/// connection, which no `accept` starts, and when the connection ended.
pub fn user_data_of_connection(state: *State, connection: event.ConnectionHandle) ?u64 {
    const slot = state.slots.resolve(connection) orelse return null;
    return if (state.is_tcp(slot)) state.accepted_user_data[slot] else null;
}

/// The last address at which the client of `transport` was shown to be. RFC 9000 §9.3.1: a peer can
/// send with the address of a victim, so a new address is not the client's until the client answers
/// a PATH_CHALLENGE there. A client that never answers goes back to the old address (§9.3.2).
fn validated_address(transport: *const quic.Connection) PeerAddress {
    if (transport.path.validated) return transport.path.address;
    // No request comes before the handshake validates the first path (RFC 9000 §8.1).
    const previous = &(transport.migration.previous orelse return transport.path.address);
    return previous.address;
}
