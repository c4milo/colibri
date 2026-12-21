//! The bytes a server connection over TCP gives its socket to send from where they are
//! (decision 176, design §8 step 79). `begin_send` returns the connection's unsent bytes, where
//! the connection holds them. Those bytes are in flight until `end_send` drops what the socket's
//! send took. They are the front of `output`: the protocol's bytes in cleartext, and over TLS the
//! records sealed where the protocol wrote them (decision 182). Split off `connection.zig`, which
//! stays under 500 lines.
//!
//! Bytes in flight are out, as copied bytes are (decision 176 as amended, design §8 step 80).
//! The idle deadline, a body's meter, the linger and the close read `has_queued`: whether the
//! connection holds bytes that are not in flight. So a send that takes every byte in flight
//! starts no deadline, and `end_send_whole` fires and observes none.
const std = @import("std");
const assert = std.debug.assert;
const connection_module = @import("connection.zig");
const connection_tls = @import("connection_tls.zig");
const connection_continue = @import("connection_continue.zig");
const connection_coding = @import("connection_coding.zig");
const connection_deadline = @import("connection_deadline.zig");
const connection_sends = @import("connection_sends.zig");
const internal = @import("connection_internal.zig");

const Connection = connection_module.Connection;

/// Begins a send of the bytes the connection has for its socket at `now_ns`, and returns them. What
/// the protocol has to send is written first, as `send` writes it. Over TLS it is sealed after the
/// records that an earlier send left. The bytes are in flight: they stay where they are until
/// `end_send`, and the connection writes only after them. A second call before `end_send` returns
/// the same bytes from the same front, and those written since, for a socket that has not started
/// its send.
pub fn begin_send(connection: *Connection, now_ns: u64) []const u8 {
    const in_flight_before = connection.in_flight_len;
    _ = connection_deadline.fire(connection, now_ns);
    _ = connection_continue.write(connection);
    _ = internal.write_pending(connection, now_ns);
    connection_coding.drain(connection);
    const unsent = unsent_bytes(connection, now_ns);
    // Decision 176: a call never moves or drops the bytes that an earlier call put in flight.
    assert(unsent.len >= in_flight_before);
    connection.in_flight_len = unsent.len;
    connection_deadline.observe(connection, now_ns);
    return unsent;
}

/// The bytes the socket sends next: the output, and over TLS the records sealed where the
/// protocol wrote them, after those a send left.
fn unsent_bytes(connection: *Connection, now_ns: u64) []const u8 {
    if (connection.config.tls != null) {
        connection_tls.seal_output(connection, now_ns);
        // Decision 182: once sealed, the output holds records alone.
        assert(connection.output_len == connection.records_len);
    }
    return connection.output[0..connection.output_len];
}

/// The socket's send took the first `sent` of the bytes in flight, at `now_ns`: 0 for a send
/// that failed or never went. They leave the front, and what is left moves there. The send meter
/// counts them before the deadlines fire (decision 110).
pub fn end_send(connection: *Connection, sent: usize, now_ns: u64) void {
    assert(sent <= connection.in_flight_len);
    connection.in_flight_len = 0;
    internal.take_output(connection, sent);
    connection_sends.count(connection, sent);
    _ = connection_deadline.fire(connection, now_ns);
    connection_deadline.observe(connection, now_ns);
}

/// The socket's send took every byte in flight. They leave the front, and the bytes written
/// since move there. The bytes were out since their send began, so no deadline starts and none
/// fires (decision 176 as amended). The send meter counts them, and stops when the output holds
/// nothing.
pub fn end_send_whole(connection: *Connection) void {
    const sent = connection.in_flight_len;
    assert(sent > 0);
    connection.in_flight_len = 0;
    internal.take_output(connection, sent);
    connection_sends.count(connection, sent);
    connection_sends.drained(connection);
}

/// The bytes of `output` that are not in flight: those after the ones in flight. Once the
/// transport closed, the output holds none, and a send may still hold the bytes in flight.
pub fn queued_len(connection: *const Connection) usize {
    assert(connection.phase == .closed or connection.in_flight_len <= connection.output_len);
    return connection.output_len -| connection.in_flight_len;
}

/// Whether the connection holds bytes that are not in flight: the bytes of `output` after the
/// ones in flight, records over TLS or plaintext a send has not sealed. Bytes in flight are out,
/// as a copy's were (decision 176 as amended). The deadlines read this at each call, so it reads
/// two lengths and no more.
pub fn has_queued(connection: *const Connection) bool {
    return connection.output_len > connection.in_flight_len;
}

/// Whether the first `len` bytes of `output` hold a byte that is not in flight: the bytes in
/// flight are the output's first ones.
pub fn queued_within(connection: *const Connection, len: usize) bool {
    // Most calls ask about no byte.
    if (len == 0) return false;
    return len > connection.output_len - queued_len(connection);
}
