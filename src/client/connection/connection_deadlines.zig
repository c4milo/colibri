//! The instants that a TCP connection of the client waits for: the end of its TLS handshake's time
//! (decision 204), of h11's drop (decision 146), and of the time that its server may stay silent
//! (decision 206). `Connection.deadline_ns` and `Connection.on_instant` call them.
const std = @import("std");
const assert = std.debug.assert;
const connection_module = @import("connection.zig");
const connection_h11 = @import("connection_h11.zig");

const Connection = connection_module.Connection;
const Slot = @import("../slots.zig").Slot;

/// The first instant at which the connection wants `on_instant`. Null for none.
pub fn next(connection: *Connection) ?u64 {
    if (connection.phase == .handshake) return connection.handshake_until_ns;
    if (connection.phase != .open) return null;
    const silence_ns = silence_end_ns(connection) orelse return drop_end_ns(connection);
    return @min(silence_ns, drop_end_ns(connection) orelse silence_ns);
}

/// Ends a connection whose handshake or whose server's silence ran out at `now_ns`, and fails one
/// whose drop ran out.
pub fn on_instant(connection: *Connection, now_ns: u64) void {
    const is_open = connection.phase == .open;
    const end_ns = if (is_open) silence_end_ns(connection) else next(connection);
    if (now_ns >= end_ns orelse std.math.maxInt(u64)) {
        // The client closes the connection, and not the server. So a body or a tunnel that runs until
        // the server's close (RFC 9112 §6.3 rule 8) is cut short here, and its exchange ends `closed`.
        connection.slots.end_all(.refused, .closed);
        return connection.transport_closed();
    }
    if (is_open and drop_end_ns(connection) != null) connection_h11.on_instant(connection, now_ns);
}

/// A `receive` at `now_ns` was given `input_len` bytes and took `consumed` of them. The caller gives
/// the ones left again, so only more bytes than those are news of the server.
pub fn note_input(connection: *Connection, input_len: usize, consumed: usize, now_ns: u64) void {
    if (connection.config.silence_ns == null) return;
    assert(consumed <= input_len);
    note(connection, input_len -| connection.input_left, now_ns);
    if (input_len > 0) connection.input_left = input_len - consumed;
}

/// A call at `now_ns` read `bytes_len` new bytes of the server, or wrote that many of a request's
/// content. They start the time of the silence again, and so does the first call after which the server
/// has the next step (decision 206). The bytes of a head do not: the system takes them for a server
/// that is dead too, so requests that keep coming would hide its silence.
pub fn note(connection: *Connection, bytes_len: usize, now_ns: u64) void {
    if (connection.config.silence_ns == null) return;
    if (!waits_for_server(connection)) {
        connection.silent_from_ns = null;
    } else if (bytes_len > 0 or connection.silent_from_ns == null) {
        connection.silent_from_ns = now_ns;
    }
}

fn silence_end_ns(connection: *const Connection) ?u64 {
    const limit_ns = connection.config.silence_ns orelse return null;
    const from_ns = connection.silent_from_ns orelse return null;
    // The largest limit saturates, so it never ends.
    return from_ns +| limit_ns;
}

fn drop_end_ns(connection: *Connection) ?u64 {
    assert(connection.phase == .open);
    if (connection.stopped or connection.session != .h11) return null;
    return connection_h11.deadline_ns(connection);
}

/// Whether the next step is the server's: it has a request to read or to answer, or the last bytes
/// of a connection that ends to take. While the program holds a piece of a response, the connection
/// reads nothing.
fn waits_for_server(connection: *const Connection) bool {
    if (connection.phase != .open) return false;
    if (connection.stopped) return true;
    if (connection.slots.holding_body()) return false;
    const in_tunnel = connection.session == .h11 and connection.session.h11.phase == .tunnel;
    var written = false;
    var queued_ready = false;
    for (connection.slots.used()) |*slot| {
        switch (slot.stage) {
            .free, .ended => {},
            .queued => queued_ready = queued_ready or has_server_step(slot, in_tunnel),
            .sent, .dropping => {
                if (has_server_step(slot, in_tunnel)) return true;
                written = true;
            },
        }
    }
    // Each written request waits for the program. One behind them waits for their end too: h11 writes
    // in order (RFC 9112 §9.3.2), and h2 up to the server's limit of streams (RFC 9113 §5.1.2).
    if (written) return false;
    return queued_ready or connection.draining;
}

/// Whether the exchange of `slot` waits for the server. A streamed request whose next piece the program
/// has not handed does not. An upgrade takes no piece before its answer (decision 191), so it waits for
/// the server until then. An open tunnel waits for it only to take a piece: either side may be silent
/// for as long as it likes.
fn has_server_step(slot: *const Slot, in_tunnel: bool) bool {
    if (slot.piece_held or slot.piece_end or slot.content_stopped) return true;
    return slot.request.websocket and !in_tunnel;
}
