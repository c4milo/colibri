//! The tunnel of a websocket upgrade in the h11 half of a client connection (decision 191, design
//! §8 step 124). A request that sets `Request.websocket` asks the upgrade, and h11 writes nothing
//! after it until its final response (RFC 6455 §4.1).
//!
//! A 101 is the head of the exchange's streamed response, and the connection is then the tunnel:
//! the server's bytes are the response's pieces, and the pieces the program hands are the
//! client's bytes, with no framing of HTTP. The connection takes no other exchange from there on.
//! The tunnel ends with the connection (RFC 9112 §9.6): when the program's last piece went out,
//! when the transport closes, or when the program cancels the exchange. Any other status is a
//! response as any other, and the connection stays in HTTP/1.1.
const std = @import("std");
const assert = std.debug.assert;
const connection_module = @import("connection.zig");
const internal = @import("connection_internal.zig");
const slots_module = @import("../slots.zig");
const event = @import("../event.zig");

const Connection = connection_module.Connection;
const Slot = slots_module.Slot;

/// The two field lines the client adds to a request that asks the upgrade. RFC 6455 §4.1: the
/// request "MUST contain an |Upgrade| header field whose value MUST include the "websocket"
/// keyword", and "a |Connection| header field whose value MUST include the "Upgrade" token".
pub const request_lines = [_]event.Header{
    .{ .name = "Upgrade", .value = "websocket" },
    .{ .name = "Connection", .value = "Upgrade" },
};

/// The final head of the response to `slot`'s request, which asked the upgrade, is recorded.
pub fn on_final_head(connection: *Connection, slot: *Slot) void {
    assert(slot.stage == .sent and slot.request.websocket);
    if (connection.session.h11.phase != .tunnel) {
        // RFC 6455 §4.1: a status that is not 101 is handled as HTTP has it, so the exchange has
        // no bytes of a tunnel to write, and the next request may follow.
        slot.content_stopped = true;
        return;
    }
    // RFC 9110 §15.2.2: after the 101 the connection speaks the protocol that Upgrade named, so
    // it carries no other request. Each one that waited may go on another connection.
    internal.start_draining(connection);
    for (connection.slots.used()) |*waiting| {
        if (waiting.stage == .queued) slots_module.end(waiting, .refused);
    }
    assert(connection.slots.count(.queued) == 0);
}

/// The program's last piece went out. RFC 9112 §9.6: a tunnel ends with its connection, so the
/// exchange ends as a response that is whole, and the connection closes once `send` wrote what it
/// has to send. RFC 6455 §7.1.1 lets a client close the connection once it sent and received a
/// Close message.
pub fn end_written(connection: *Connection, slot: *Slot) void {
    assert(connection.draining and slot.content_ended);
    slots_module.end(slot, .response);
    // The connection reads nothing from here on, and over TLS it opens no record: the bytes of
    // the server that the program has not read are dropped with the tunnel.
    connection.stopped = true;
}

/// Whether the close of the transport ends an open tunnel whole. In cleartext it does. RFC 9846
/// §6.1: over TLS, data that ends with no close_notify may be cut short, so the exchange then
/// ends `closed`.
pub fn ended_by_close(connection: *const Connection) bool {
    if (connection.session.h11.phase != .tunnel) return false;
    return connection.config.tls == null or connection.peer_closed;
}
