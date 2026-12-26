//! The TLS half of a server connection (decision 100): the handshake through `tls.record.Server`,
//! then records opened into the protocol's bytes and the protocol's bytes sealed into records,
//! through h11's or h2's `connection_tls`, which apply each protocol's rules to its records.
//!
//! A handshake that fails ends the connection with what chapulin wrote, the alert that says why
//! last (RFC 9846 §6.2). A record that fails ends it with the provider's unsent alert, which
//! `send` writes, and no data after it (RFC 9846 §6). A connection that finishes sends its
//! `close_notify` after its last record (RFC 9846 §6.1).
const std = @import("std");
const assert = std.debug.assert;
const h11 = @import("h11");
const h2 = @import("h2");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const connection_module = @import("connection.zig");
const connection_close = @import("connection_close.zig");
const connection_queries = @import("connection_queries.zig");
const internal = @import("connection_internal.zig");

const Connection = connection_module.Connection;
const Error = connection_module.Error;
const ConnectionResult = event.ConnectionResult;
const Protocol = event.Protocol;
const Protocols = @import("../protocols.zig").Protocols;

/// Why a record did not open or go out, in either protocol. Both name the same five.
const RecordError = h2.Connection.RecordError || h11.Connection.RecordError;

/// Runs the handshake over what the transport read. Once it completes, the protocol ALPN selected
/// takes the session, and the rest of `input` is read as its records.
pub fn handshake(connection: *Connection, input: []u8, now_ns: u64) Error!ConnectionResult {
    assert(connection.phase == .handshake);
    // chapulin writes a flight whole or fails the handshake, so it runs only with space for one.
    if (internal.space(connection).len < constants.limits.flight_len_max) return .{ .consumed = 0, .event = null };
    const session = connection.tls_session.?;
    const progress = session.server.handshake(input, internal.space(connection)) catch {
        // RFC 9846 §6.2: what the refused handshake wrote ends with the alert that says why, and
        // the connection closes once `send` has written it.
        connection.output_len += session.server.failure_written();
        connection.records_len = connection.output_len;
        connection.phase = .closed;
        return internal.fail(connection);
    };
    connection.output_len += progress.written;
    connection.records_len = connection.output_len;
    if (!progress.complete) return .{ .consumed = progress.consumed, .event = null };
    try attach(connection, session.server.provider());
    const rest = try read(connection, input[progress.consumed..], now_ns);
    return .{ .consumed = progress.consumed + rest.consumed, .event = rest.event };
}

/// Opens the protocol ALPN selected over the handshake `provider` finished, after that
/// protocol's checks.
pub fn attach(connection: *Connection, provider: tls_provider.Provider) Error!void {
    // RFC 7301 §3.2: the protocol ALPN selected is definitive for the connection.
    internal.open_session(connection, protocol_of(provider.negotiated_alpn(), connection.config.protocols));
    // RFC 9113 §3.2, §9.2 and decision 88: the handshake is checked before any HTTP byte moves.
    const attached = switch (connection.session) {
        .h2 => |*session| session.attach_tls(provider),
        .h11 => |*session| session.attach_tls(provider),
        .none => unreachable,
    };
    attached catch {
        connection.phase = .closed;
        return internal.fail(connection);
    };
}

/// The protocol a finished handshake runs: h2 when ALPN selected "h2" (RFC 9113 §3.2), and h11
/// when it selected "http/1.1". A selection of none is h11 while `versions` allows it (decision
/// 88), and otherwise h2, whose own check then refuses the handshake: RFC 9113 §3.3 has h2 over
/// TLS "use protocol negotiation in TLS" (decision 117).
pub fn protocol_of(selected: ?[]const u8, versions: Protocols) Protocol {
    const name = selected orelse return if (versions.h11) .h11 else .h2;
    return if (std.mem.eql(u8, name, &tls_provider.constants.protocol.alpn_h2)) .h2 else .h11;
}

/// Opens the records of `input` that fit, then reads at most one event from what they held.
pub fn read(connection: *Connection, input: []u8, now_ns: u64) Error!ConnectionResult {
    internal.drop_read_plaintext(connection);
    // RFC 9846 §6.1: the close_notify closed this side's write side. The protocol reads nothing
    // after it, of a record or of the bytes an earlier record left: the provider seals no answer,
    // such as h2's acknowledgment of a SETTINGS frame (RFC 9113 §6.5.3).
    if (connection.close_sent) return .{ .consumed = 0, .event = null };
    const consumed = try open_records(connection, input, now_ns);
    const read_event = try internal.read_protocol(connection, connection.tls_session.?.plain_in[0..connection.plain_in_len], now_ns);
    connection.plain_in_read = read_event.consumed;
    return .{ .consumed = consumed, .event = read_event.event };
}

/// Opens whole records into the protocol's bytes while one fits, and returns the bytes taken.
fn open_records(connection: *Connection, input: []u8, now_ns: u64) Error!usize {
    var consumed: usize = 0;
    // Bounded: every pass takes a whole record, or ends the loop.
    for (0..input.len + 1) |_| {
        // RFC 9846 §6.1: nothing after the peer's close_notify is read. RFC 9846 §4.7.3 asks for a
        // KeyUpdate's answer "prior to sending its next Application Data record". The provider
        // writes the answer in front of that record, so this loop opens records while it is unsent.
        // RFC 9112 §9.6: an h11 connection that closed reads no more either. The engine drops
        // the bytes of a connection that reads no input, which can cut a record, so the bytes
        // of a later call can start inside a record and are not opened.
        if (connection_queries.reads_no_input(connection)) return consumed;
        const space = connection.tls_session.?.plain_in[connection.plain_in_len..];
        const record = decrypt(connection, input[consumed..], space, now_ns) catch |failure| switch (failure) {
            // The protocol has not read enough of what earlier records held.
            error.NoSpaceLeft => return consumed,
            // An h2 connection error with its GOAWAY queued.
            error.ConnectionFailed => return internal.fail(connection),
            // TLS failed with its alert unsent. RFC 9846 §6: no data goes out after the failure, so
            // the protocol's bytes queued behind the flight's records are dropped.
            error.TlsFailed => {
                connection.output_len = connection.records_len;
                connection.update_held_len = @min(connection.update_held_len, connection.records_len);
                return internal.fail(connection);
            },
            // The protocol took the provider of a finished handshake.
            error.HandshakeIncomplete, error.NoProvider => unreachable,
        };
        if (record.consumed == 0) return consumed;
        consumed += record.consumed;
        connection.plain_in_len += record.plaintext_len;
        if (record.end_of_data) connection.peer_closed = true;
    }
    unreachable; // Each record takes at least its header, so the input ends first.
}

/// Seals the protocol's bytes where they lie, after the records the output holds, then the
/// `close_notify` once the connection has finished (decision 182). The records join the others
/// at the front of the output, where the socket sends them. Nothing is sealed before the protocol
/// opens or after the connection closed.
pub fn seal_output(connection: *Connection, now_ns: u64) void {
    if (connection.phase != .open) return;
    seal_run(connection, now_ns);
    if (connection.close_sent or connection.output_len > connection.records_len or !connection_close.finished(connection)) return;
    // RFC 9846 §6.1: "Each party MUST send a "close_notify" alert before closing its write side of
    // the connection".
    const written = close_notify(connection, connection.output[connection.records_len..]) catch return;
    connection.records_len += written;
    connection.output_len = connection.records_len;
    connection.close_sent = true;
}

/// The passes `seal_run` makes at most: the run's, and after a failure the alert's.
const seal_passes_max: usize = 2;

/// Seals the run of the protocol's bytes after the records. A provider with an unsent answer to a
/// KeyUpdate writes it in front of them. After a failure, it writes only its alert.
fn seal_run(connection: *Connection, now_ns: u64) void {
    // Bounded: a pass seals the run, or fails it and the next pass writes the alert.
    for (0..seal_passes_max) |_| {
        const start = connection.records_len;
        const plaintext_len = internal.run_len(connection);
        const written = encrypt(connection, connection.output[start..], plaintext_len, now_ns) catch |failure| switch (failure) {
            error.NoSpaceLeft => {
                // `space` kept the space of the run's records, so only the provider's unsent alert
                // after a failure waits for the next call.
                assert(plaintext_len == 0);
                return;
            },
            // RFC 9846 §6: no data goes out after a failure, and the next pass writes the
            // provider's unsent alert.
            error.TlsFailed => {
                connection.output_len = start;
                connection.stopped = true;
                continue;
            },
            error.ConnectionFailed, error.HandshakeIncomplete, error.NoProvider => unreachable,
        };
        connection.records_len += written;
        connection.output_len = connection.records_len;
        // Decision 110 as amended: a WINDOW_UPDATE the run held is out once its records are.
        if (connection.update_held_len > start) connection.update_held_len = connection.records_len;
        return;
    }
}

/// What one opened record gave, in either protocol.
const Opened = struct {
    consumed: usize,
    plaintext_len: usize,
    end_of_data: bool,
};

fn decrypt(connection: *Connection, input: []u8, plaintext: []u8, now_ns: u64) RecordError!Opened {
    return switch (connection.session) {
        .h2 => |*session| opened(try h2.Connection.decrypt(session, input, plaintext, now_ns)),
        .h11 => |*session| opened(try h11.Connection.decrypt(session, input, plaintext)),
        // Records open only once the protocol took the handshake's provider.
        .none => unreachable,
    };
}

fn opened(decrypted: anytype) Opened {
    return .{
        .consumed = decrypted.consumed,
        .plaintext_len = decrypted.plaintext_len,
        .end_of_data = decrypted.end_of_data,
    };
}

fn encrypt(connection: *Connection, output: []u8, plaintext_len: usize, now_ns: u64) RecordError!usize {
    return switch (connection.session) {
        .h2 => |*session| h2.Connection.encrypt(session, output, plaintext_len, now_ns),
        .h11 => |*session| h11.Connection.encrypt(session, output, plaintext_len, now_ns),
        .none => unreachable,
    };
}

fn close_notify(connection: *Connection, output: []u8) RecordError!usize {
    return switch (connection.session) {
        .h2 => |*session| h2.Connection.close_notify(session, output),
        .h11 => |*session| h11.Connection.close_notify(session, output),
        .none => unreachable,
    };
}
