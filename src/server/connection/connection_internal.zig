//! What the files of the server's TCP connection call on it between themselves, and no caller of
//! the module does: opening its protocol's session, reading the protocol, the space in its output,
//! and its failure. `server.zig` does not export this file, so a program reaches none of it
//! (design §8 step 17f).
const std = @import("std");
const assert = std.debug.assert;
const event = @import("../event.zig");
const connection_module = @import("connection.zig");
const connection_h11 = @import("connection_h11.zig");
const connection_h2 = @import("connection_h2.zig");
const connection_bodies = @import("connection_bodies.zig");
const connection_config = @import("connection_config.zig");
const connection_coding = @import("connection_coding.zig");
const h2 = @import("h2");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");

const Connection = connection_module.Connection;
const Error = connection_module.Error;
const Protocol = event.Protocol;
const ConnectionResult = event.ConnectionResult;

/// The transport closed: nothing more is read or written, and over TLS the session's secrets are
/// wiped. The `done` of each response written whole stays unreported, which a server's engine
/// reports before the connection's `ended` (INV-30); `Connection.transport_closed` drops them too.
/// A second call changes nothing.
pub fn close_transport(connection: *Connection) void {
    if (connection.phase == .open and connection.session == .h11) _ = connection.session.h11.transport_closed();
    connection.phase = .closed;
    connection.stopped = true;
    connection.output_len = 0;
    connection.records_len = 0;
    connection.update_held_len = 0;
    connection_coding.forget_all(connection);
    // chapulin's close wipes every secret, and is safe on a session that closed or failed. A send
    // may still read the records in flight in the output: nothing writes them again, and the
    // engine frees the slot only after that send's `sent_stream` (decision 176).
    if (connection.tls_session) |session| session.server.close();
}

/// Makes h2 the session's protocol and leaves its payload's bytes as they are. ReleaseSafe fills
/// a payload written as `undefined` with 0xAA, which for `h2.Connection` is 163,384 bytes on
/// every connection; runtime safety is off in this function alone, at the owner's ruling of
/// 2026-10-13, so only the tag is stored. `h2.Connection.init` then writes every field a read
/// reaches, which `connection_internal_test.zig` holds: an h2 connection sends the same bytes
/// whatever its storage held before.
fn make_h2_session(connection: *Connection) void {
    @setRuntimeSafety(false);
    connection.session = .{ .h2 = undefined };
}

/// Makes h11 the session's protocol and leaves its payload's bytes as they are, as
/// `make_h2_session` does for h2. ReleaseSafe would fill all 35,056 bytes of `h11.Connection`
/// with 0xAA on every connection. `h11.Connection.init` then writes every field that code reads.
/// h11's `connection_init_test.zig` and `connection_internal_test.zig` check it.
fn make_h11_session(connection: *Connection) void {
    @setRuntimeSafety(false);
    connection.session = .{ .h11 = undefined };
}

/// Makes the protocol's connection, which then serves this one.
pub fn open_session(connection: *Connection, chosen: Protocol) void {
    switch (chosen) {
        .h2 => {
            make_h2_session(connection);
            connection.session.h2.init(.{ .role = .server });
            connection.session.h2.data_frame_len_min = connection.config.limits.data_frame_len_min;
            connection.session.h2.peer_resets_max = connection.config.limits.peer_resets_max;
            connection.session.h2.resets_sent_max = connection.config.limits.resets_sent_max;
            connection.session.h2.limit_peer_streams(connection.config.limits.requests_max);
        },
        .h11 => {
            make_h11_session(connection);
            connection.session.h11.init(.{
                .role = .server,
                .decoders = connection.config.decoders,
                .cpu_features = connection.config.cpu_features,
                // Decision 160: the rest of a body a response did not wait for is read, to a bound.
                .discard_len_max = constants.limits.discard_len_max,
            });
        },
        // RFC 9114 §3.1: h3 runs over QUIC alone, which `QuicConnection` serves.
        .h3 => unreachable,
    }
    connection.phase = .open;
    assert(connection.protocol().? == chosen);
    // A shutdown the caller asked for while the TLS handshake ran reaches the protocol now.
    if (connection.shutting_down) shut_session(connection);
}

/// Has the open protocol end the connection once its requests are answered: h2 sends GOAWAY (RFC
/// 9113 §6.8), and h11 closes after the current response (RFC 9112 §9.6).
pub fn shut_session(connection: *Connection) void {
    assert(connection.phase == .open);
    switch (connection.session) {
        .h2 => connection.session.h2.shutdown(h2.constants.protocol.error_no_error),
        .h11 => connection_h11.shutdown(connection),
        // An open connection has a protocol.
        .none => unreachable,
    }
}

/// Whether this connection's request bodies may arrive in units, which decision 110 as amended
/// bounds the body rate by: over TLS, in h2, or while its first bytes may still choose h2. h11 in
/// cleartext reads a body byte by byte, so a connection that chose it keeps any rate.
pub fn whole_units(connection: *const Connection) bool {
    if (connection.config.tls != null) return true;
    return switch (connection.session) {
        .h2 => true,
        .h11 => false,
        .none => connection_config.whole_units(connection.config),
    };
}

/// Reads at most one event from the protocol's bytes, and the bytes before it that mean
/// nothing to the caller.
pub fn read_protocol(connection: *Connection, plaintext: []const u8, now_ns: u64) Error!ConnectionResult {
    if (connection.stopped) return .{ .consumed = 0, .event = null };
    return switch (connection.session) {
        .h2 => connection_h2.receive(connection, plaintext, now_ns),
        .h11 => |*session| {
            const reading_body = session.phase == .body or session.phase == .discard;
            const discarding = session.phase == .discard;
            // A call that discards the rest of a body may read the next request's head after it.
            const id = connection.current_id;
            const received = try connection_h11.receive(connection, plaintext);
            // Decision 110: the bytes h11 reads of a body, its framing included, are the
            // body's, and so are the bytes it discards (decision 160).
            if (reading_body) connection_bodies.count(connection, id, received.consumed);
            // Decision 160: h11 reports no end of a body it discards, so its deadlines end here.
            if (discarding and session.phase != .discard) connection_bodies.remove(connection, id);
            return received;
        },
        // `receive` reads the protocol only once the connection is open.
        .none => unreachable,
    };
}

/// Adds to the output `written` bytes that the protocol wrote on its own. When a WINDOW_UPDATE was
/// due, it is among them.
pub fn note_pending_write(connection: *Connection, written: usize, update_due: bool) void {
    wrote(connection, written);
    // Decision 110 as amended: a WINDOW_UPDATE written now is out once these bytes are.
    if (update_due and written > 0) connection.update_held_len = connection.output_len;
}

/// Ends the connection on a failure: nothing more is read, and what it has to send goes out.
pub fn fail(connection: *Connection) Error {
    connection.stopped = true;
    // RFC 9113 §5.4.1, RFC 9112 §9.6 and RFC 9846 §6: after a connection error nothing more is
    // read, and the connection closes once its unsent bytes are out.
    return error.ConnectionFailed;
}

/// Drops the first `written` bytes of `output`, which `send` has taken.
pub fn take_output(connection: *Connection, written: usize) void {
    assert(written <= connection.output_len);
    @memmove(connection.output[0 .. connection.output_len - written], connection.output[written..connection.output_len]);
    connection.output_len -= written;
    connection.records_len -= @min(connection.records_len, written);
    connection.update_held_len -= @min(connection.update_held_len, written);
}

/// Drops the protocol's bytes the last event pointed into.
pub fn drop_read_plaintext(connection: *Connection) void {
    const read = connection.plain_in_read;
    assert(read <= connection.plain_in_len);
    const plain_in = &connection.tls_session.?.plain_in;
    @memmove(plain_in[0 .. connection.plain_in_len - read], plain_in[read..connection.plain_in_len]);
    connection.plain_in_len -= read;
    connection.plain_in_read = 0;
}

/// Where a record's plaintext starts after the record's header (RFC 9846 §5.1), which the seal
/// writes in front of it.
const record_header_len = tls_provider.constants.protocol.record_header_len;

/// The space left in `output` for the protocol's bytes. Over TLS a send seals them where they lie,
/// after the records the output holds (decision 182). So the space is the plaintext whose records
/// still fit, with a KeyUpdate's record kept free (`space_end`).
pub fn space(connection: *Connection) []u8 {
    // Cleartext, and TLS before a protocol takes the connection, write after the output's bytes.
    if (connection.tls_session == null or connection.session == .none) return connection.output[connection.output_len..];
    const start = run_end(connection);
    const end = space_end(connection);
    if (end <= start) return connection.output[connection.output_len..connection.output_len];
    return connection.output[start..end];
}

/// Where the space over TLS ends: the most plaintext whose records fit after the records the
/// output holds, with a KeyUpdate's record kept free. The provider's answer moves as the records
/// do, so the connection asks it once for each length of them. The KeyUpdate's space covers the
/// one change a record read before the seal can make (RFC 9846 §4.7.3).
fn space_end(connection: *Connection) usize {
    if (connection.space_end_records_len == connection.records_len) return connection.space_end;
    const free = connection.output.len - connection.records_len;
    const kept = tls_provider.constants.protocol.key_update_record_len;
    const writable = if (free <= kept + record_header_len) 0 else record_provider(connection).?.writable_len(free - kept);
    connection.space_end = connection.records_len + record_header_len + writable;
    connection.space_end_records_len = connection.records_len;
    return connection.space_end;
}

/// Adds the `written` bytes that the protocol wrote at the front of `space` to the output. Over
/// TLS the first bytes of a run follow a record's header, which the seal writes (decision 182).
pub fn wrote(connection: *Connection, written: usize) void {
    if (written == 0) return;
    connection.output_len = run_end(connection) + written;
}

/// Where the next byte the protocol writes goes: after the output's bytes, and over TLS a
/// record's header past the records when no run of plaintext follows them.
fn run_end(connection: *const Connection) usize {
    if (connection.tls_session == null or connection.output_len > connection.records_len) return connection.output_len;
    return connection.records_len + record_header_len;
}

/// The bytes of plaintext that follow the records over TLS, which a send seals.
pub fn run_len(connection: *const Connection) usize {
    if (connection.output_len == connection.records_len) return 0;
    assert(connection.output_len > connection.records_len + record_header_len);
    return connection.output_len - connection.records_len - record_header_len;
}

/// The provider whose records carry the protocol's bytes, or null in cleartext and before a
/// protocol takes the connection.
fn record_provider(connection: *const Connection) ?tls_provider.Provider {
    return switch (connection.session) {
        .h2 => |*session| session.provider,
        .h11 => |*session| session.provider,
        .none => null,
    };
}

/// Writes the bytes that the protocol sends on its own, such as its preface, the acknowledgments
/// and a GOAWAY, after what `output` holds. Returns whether it wrote anything. `send` calls it
/// first.
pub fn write_pending(connection: *Connection, now_ns: u64) bool {
    if (connection.phase != .open) return false;
    const free = space(connection);
    const update_due = connection.session == .h2 and connection.session.h2.window_update_due();
    const written = switch (connection.session) {
        .h2 => connection.session.h2.write_pending(free, now_ns),
        .h11 => connection.session.h11.write_pending(free) catch 0,
        // An open connection has a protocol.
        .none => unreachable,
    };
    note_pending_write(connection, written, update_due);
    return written > 0;
}
