//! The 100 (Continue) a server connection has to send (RFC 9110 §10.1.1), split off
//! `connection.zig` because a hand-written source file stays at or under 500 lines (CLAUDE.md).
const connection_module = @import("connection.zig");
const connection_h11 = @import("connection_h11.zig");
const connection_h2 = @import("connection_h2.zig");
const internal = @import("connection_internal.zig");

const Connection = connection_module.Connection;
const Number = connection_module.Number;

/// Writes the unsent 100 (Continue), and returns whether none is unsent any more. A request the
/// caller answered with a final response, or cancelled, needs none, and the protocol refuses one.
/// The test for an unsent 100 is inline, so a call with none to send costs no frame of its own.
pub inline fn write(connection: *Connection) bool {
    const id = connection.continue_unsent orelse return true;
    return write_unsent_continue(connection, id);
}

/// `write` when request `id` has an unsent 100.
fn write_unsent_continue(connection: *Connection, id: Number) bool {
    if (connection.phase != .open or connection.stopped) {
        connection.continue_unsent = null;
        return true;
    }
    const written = switch (connection.session) {
        .h2 => connection_h2.write_continue(connection, id),
        .h11 => connection_h11.write_continue(connection),
        .none => unreachable,
    } catch |failure| {
        // No space: the caller sends, and the 100 goes out on the next call.
        if (failure == error.NoSpaceLeft) return false;
        // The request ended before the 100 could go out, and needs none.
        connection.continue_unsent = null;
        return true;
    };
    internal.wrote(connection, written);
    connection.continue_unsent = null;
    return true;
}
