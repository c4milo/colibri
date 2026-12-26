//! What the files of the client's TCP connection call on it between themselves, and no caller of
//! the module does: opening its protocol's session, reading the protocol, the space in its output,
//! the events it has not reported, and its failure. `client.zig` does not export this file, so a
//! program reaches none of it (design §8 step 17f).
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const tls_provider = @import("tls_provider");
const event = @import("../event.zig");
const alt_svc = @import("../alt_svc.zig");
const connection_module = @import("connection.zig");
const connection_h11 = @import("connection_h11.zig");
const connection_h2 = @import("connection_h2.zig");
const connection_body = @import("connection_body.zig");

const Connection = connection_module.Connection;
const Protocol = event.Protocol;

/// Makes the protocol's connection, which then serves this one.
pub fn open_session(connection: *Connection, chosen: Protocol) void {
    switch (chosen) {
        .h2 => {
            connection.session = .{ .h2 = undefined };
            connection.session.h2.init(.{ .role = .client });
        },
        .h11 => {
            connection.session = .{ .h11 = undefined };
            // RFC 9112 §9.3.2: after a failed connection, the first request goes out alone.
            connection.session.h11.init(.{ .role = .client, .retrying = connection.retrying, .cpu_features = connection.config.cpu_features });
        },
        // h3 runs over QUIC (`QuicConnection`), never over this connection's TCP.
        .h3 => unreachable,
    }
    connection.phase = .open;
    connection.unreported_events.connected = true;
    assert(connection.protocol().? == chosen);
}

/// Reads the protocol's bytes until an exchange ends, or the bytes run out, and returns
/// the bytes taken.
pub fn read_protocol(connection: *Connection, plaintext: []const u8, now_ns: u64) usize {
    if (connection.stopped) return 0;
    // Decision 153 ruling 7: while the caller holds a piece of a response, h11 reads no more of
    // the connection, since its responses come in order (RFC 9112 §9.2), and h2 reads no more
    // either. Every byte waits for the next call.
    if (connection.slots.holding_body()) {
        if (plaintext.len > 0) connection.unread_len = plaintext.len;
        return 0;
    }
    if (connection.tail.pending()) return connection_body.read_tail(connection, plaintext);
    return switch (connection.session) {
        .h2 => connection_h2.receive(connection, plaintext, now_ns),
        .h11 => connection_h11.receive(connection, plaintext, now_ns),
        // `receive` reads the protocol only once the connection is open.
        .none => unreachable,
    };
}

/// Takes the ticket the server issued, if any, and then has its event to report. Over TLS only.
pub fn collect_ticket(connection: *Connection) void {
    assert(connection.config.tls != null);
    const issued = connection.tls_client.take_ticket() orelse return;
    wipe_ticket(connection);
    connection.ticket = issued;
    connection.unreported_events.ticket = true;
}

pub fn wipe_ticket(connection: *Connection) void {
    if (connection.ticket) |*held| held.wipe();
    connection.ticket = null;
    connection.unreported_events.ticket = false;
}

/// Keeps what the Alt-Svc lines of a final response's `section` say, from its regular line
/// `first` on.
pub fn note_alt_svc(connection: *Connection, section: *const http.FieldSection, first: u32) void {
    // RFC 9114 §3.1.2: h3 cannot reach an "http" origin, which a cleartext connection serves.
    if (connection.config.tls == null) return;
    const host = alt_svc.host_of(connection.config.authority);
    connection.alt_svc = alt_svc.from_section(section, first, host) orelse return;
}

/// Takes no new request from here on, and has the `draining` event to report.
pub fn start_draining(connection: *Connection) void {
    if (connection.draining) return;
    connection.draining = true;
    connection.unreported_events.draining = true;
}

/// Ends the connection on a failure: every exchange it holds ends, nothing more is read, and
/// what it has to send goes out.
pub fn fail(connection: *Connection) void {
    // RFC 9113 §5.4.1, RFC 9112 §9.6 and RFC 9846 §6: after a connection error nothing more is
    // read, and the connection closes once what it has to send is out.
    connection.stopped = true;
    connection.failed = true;
    connection.slots.end_all(.refused, .closed);
    assert(connection.slots.idle());
}

/// Whether the protocol has bytes to send that `write_pending` has not written yet.
pub fn protocol_pending(connection: *const Connection) bool {
    return switch (connection.session) {
        .h2 => connection.session.h2.has_pending(),
        .h11 => connection.session.h11.has_pending(),
        .none => false,
    };
}

/// Whether the record layer failed (RFC 9846 §6), which ends the connection with an alert.
pub fn tls_failed(connection: *const Connection) bool {
    return switch (connection.session) {
        .h2 => connection.session.h2.tls_failed,
        .h11 => connection.session.h11.tls_failed,
        .none => false,
    };
}

/// Whether the TLS provider has the alert of a failure to send (RFC 9846 §6). A KeyUpdate's answer
/// alone never makes it true: the provider writes it in front of the next record of data (RFC 9846
/// §4.7.3).
pub fn has_unsent_alert(connection: *const Connection) bool {
    return switch (connection.session) {
        .h2 => connection.session.h2.alert_unsent,
        .h11 => connection.session.h11.alert_unsent,
        .none => false,
    };
}

/// Whether an open connection may have bytes to send that its output does not hold yet: what the
/// protocol has to send, a request not written whole, and over TLS an alert or the `close_notify`
/// (decision 125). After a record failed, the alert is all that goes out, and the pool closes the
/// transport once it is out, before it asks again.
pub fn should_send_when_open(connection: *const Connection) bool {
    assert(connection.phase == .open);
    const over_tls = connection.config.tls != null;
    if (protocol_pending(connection)) return true;
    if (!connection.stopped and connection.slots.unwritten()) return true;
    if (!over_tls) return false;
    // RFC 9846 §6: after a failure, the provider has its alert to send.
    if (has_unsent_alert(connection)) return true;
    // RFC 9846 §6.1: "Each party MUST send a "close_notify" alert before closing its write side of
    // the connection".
    return !connection.close_sent and finished(connection);
}

/// Drops the first `written` bytes of `output`, which `send` has taken.
pub fn take_output(connection: *Connection, written: usize) void {
    assert(written <= connection.output_len);
    @memmove(connection.output[0 .. connection.output_len - written], connection.output[written..connection.output_len]);
    connection.output_len -= written;
    connection.records_len -= @min(connection.records_len, written);
}

/// Drops the first `read` bytes of the protocol's plaintext, which the protocol has taken.
pub fn take_plaintext(connection: *Connection, read: usize) void {
    assert(read <= connection.plain_in_len);
    @memmove(connection.plain_in[0 .. connection.plain_in_len - read], connection.plain_in[read..connection.plain_in_len]);
    connection.plain_in_len -= read;
}

/// The space left in `output`.
pub fn space(connection: *Connection) []u8 {
    return connection.output[connection.output_len..];
}

/// The bytes that fill the record of what the output holds over TLS, and none when it holds none
/// or in cleartext, where no record joins them. A request's content up to this many bytes is
/// copied into the output, so a small content goes out in the record of its head
/// (https://github.com/c4milo/colibri/issues/105).
pub fn record_fill(connection: *const Connection) usize {
    if (connection.config.tls == null) return 0;
    assert(connection.output_len >= connection.records_len);
    const plaintext_len = connection.output_len - connection.records_len;
    if (plaintext_len == 0) return 0;
    return tls_provider.constants.protocol.record_plaintext_len_max -| plaintext_len;
}

/// Whether the connection has nothing more to write but what `output` holds and, over TLS,
/// its `close_notify`.
pub fn finished(connection: *const Connection) bool {
    return connection.unreported_events.closed_reported and !protocol_pending(connection);
}

/// Writes what the protocol sends on its own, such as its preface, the acknowledgments and a
/// GOAWAY, after what `output` holds. Returns whether it wrote anything. `send` calls it first.
pub fn write_pending(connection: *Connection, now_ns: u64) bool {
    if (connection.phase != .open) return false;
    const free = space(connection);
    const written = switch (connection.session) {
        .h2 => connection.session.h2.write_pending(free, now_ns),
        .h11 => connection.session.h11.write_pending(free) catch 0,
        // An open connection has a protocol.
        .none => unreachable,
    };
    connection.output_len += written;
    return written > 0;
}
