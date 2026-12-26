//! The handshake over CRYPTO frames (RFC 9001 §4.1.3), which is what step 9e is named for.
//!
//! Three things meet here and none of them owns the other two. `quic.crypto_stream` turns the
//! frames a peer sent into an in-order run of bytes per encryption level (RFC 9000 §19.6). The
//! caller's `tls_provider.QuicProvider` consumes that run and produces the bytes colibri sends back
//! (decision 8). And `quic.frame` writes those into CRYPTO frames. This file is the wiring, and
//! it holds no key: the secrets go from the provider to the caller's `crypto.Suite` without
//! passing through colibri ([decision 48](../../../docs/decisions.md)).
//!
//! **The transport parameters are part of the handshake, not something beside it.** RFC 9001
//! §8.2 carries them in a TLS extension, so colibri hands its own to the provider before the
//! handshake starts and reads the peer's out of the provider once the handshake has carried
//! them. `take_peer_parameters` is where the connection learns what it may spend.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const wire = @import("wire");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");
const error_code = @import("../error_code.zig");
const frame_module = @import("../frame/frame.zig");
const frame_stream = @import("../frame/frame_stream.zig");
const transport_parameters = @import("../transport_parameters.zig");
const transport_parameters_read = @import("../transport_parameters_read.zig");
const connection_module = @import("connection.zig");
const recovery_sent = @import("../recovery/recovery_sent.zig");
const space_module = @import("../space/space.zig");
const identity_module = @import("connection_identity.zig");
const connection_version = @import("connection_version.zig");

const Level = core.Level;
const Connection = connection_module.Connection;
const Record = recovery_sent.Record;
const Writer = core.Writer;

/// Why the handshake failed. Each one is a QUIC connection error, and `connection_error_code`
/// says which code the CONNECTION_CLOSE carries.
pub const Error = error{
    /// RFC 9000 §7.5: more out-of-order CRYPTO data than colibri buffers.
    CryptoBufferExceeded,
    /// RFC 9001 §4.8: the provider raised an alert, whose description the connection turns into
    /// a CRYPTO_ERROR code.
    TlsAlert,
    /// The provider failed and raised no alert colibri could read, which §4.8 still makes a
    /// connection error.
    TlsFailed,
    /// RFC 9000 §12.5: CRYPTO bytes at a level the provider is not reading.
    WrongLevel,
    /// RFC 9000 §7.4: the peer's transport parameters were refused.
    ParametersRefused,
    /// RFC 9001 §8.2: "endpoints that receive ClientHello or EncryptedExtensions messages without
    /// the quic_transport_parameters extension MUST close the connection".
    ParametersMissing,
    /// RFC 9000 §7.3: the peer's parameters do not authenticate the connection IDs its packets
    /// carried, and `connection_identity.Error` says which of §7.3's rules it broke.
    ConnectionIdsUnauthenticated,
    /// RFC 9368 §4: the version the peer chose is not the one in use, or not one this endpoint
    /// listed.
    VersionNegotiationFailed,
    /// One handshake message is larger than the provider's storage, or the output cannot hold
    /// what it has to write.
    NoSpaceLeft,
};

/// The code a CONNECTION_CLOSE carries for `failure`. A TLS alert is not among them: RFC 9001
/// §4.8 makes its code the description plus 0x0100, which `alert_error_code` computes from the
/// description the provider reported.
pub fn connection_error_code(failure: Error) u64 {
    return switch (failure) {
        // RFC 9000 §20.1: CRYPTO_BUFFER_EXCEEDED, which §7.5 names for exactly this.
        error.CryptoBufferExceeded => error_code.crypto_buffer_exceeded,
        // RFC 9000 §7.4: a parameter with an invalid value, or a missing extension (§8.2).
        error.ParametersRefused, error.ParametersMissing => error_code.transport_parameter_error,
        // RFC 9000 §7.3 names TRANSPORT_PARAMETER_ERROR for the absence of a connection ID
        // parameter, and permits it for every other rule the section states.
        error.ConnectionIdsUnauthenticated => error_code.transport_parameter_error,
        // RFC 9368 §4: a version negotiation error, which §10.2 names.
        error.VersionNegotiationFailed => error_code.version_negotiation_error,
        // RFC 9000 §12.5: bytes at the wrong encryption level violate the protocol.
        error.WrongLevel => error_code.protocol_violation,
        // RFC 9000 §11: an endpoint with no more specific code sends INTERNAL_ERROR.
        error.NoSpaceLeft, error.TlsFailed, error.TlsAlert => error_code.internal_error,
    };
}

/// The code a CONNECTION_CLOSE carries for `failure` on `connection`: an alert's own CRYPTO_ERROR
/// code when the provider raised one (RFC 9001 §4.8), and `connection_error_code` otherwise.
pub fn close_code(connection: *const Connection, failure: Error) u64 {
    if (failure == error.TlsAlert) {
        if (connection.tls_alert) |description| return alert_error_code(description);
    }
    return connection_error_code(failure);
}

/// The code a TLS alert closes the connection with (RFC 9001 §4.8): "The AlertDescription value
/// is added to 0x0100 to produce a QUIC error code from the range reserved for CRYPTO_ERROR."
pub fn alert_error_code(description: tls_provider.Alert) u64 {
    return error_code.crypto_error(@intFromEnum(description));
}

/// Takes one CRYPTO frame the peer sent at `level` (RFC 9000 §19.6). What it holds joins the
/// level's in-order run, and a retransmission of bytes already read changes nothing.
pub fn receive_crypto(connection: *Connection, level: Level, crypto: frame_stream.Crypto) Error!void {
    connection_module.crypto_at(connection, level).receive(crypto.offset, crypto.data) catch |failure| switch (failure) {
        error.CryptoBufferExceeded => return Error.CryptoBufferExceeded,
    };
    // RFC 9369 §4.1: a CRYPTO frame from the server fixes the negotiated version.
    connection_version.settle(connection);
}

/// Hands the provider every byte it can read now, at every level (RFC 9001 §4.1.3). A level with
/// nothing in order yet is skipped, and what the provider takes is forgotten.
pub fn provide_handshake(connection: *Connection, provider: tls_provider.QuicProvider) Error!void {
    // Bounded by the levels, of which RFC 9001 §4.1.4 names three.
    for (0..core.levels_count) |index| {
        const level: Level = @enumFromInt(index);
        const stream = connection_module.crypto_at(connection, level);
        const readable = stream.readable();
        if (readable.len == 0) continue;
        provider.provide_handshake(level, readable) catch |failure| return provider_failure(connection, provider, failure);
        // The provider took the whole run: RFC 9001 §4.1.3 gives it bytes and keeps no offset,
        // so a message it cannot finish yet is the provider's to hold, not colibri's.
        stream.consume(readable.len);
    }
}

/// Writes the handshake bytes the provider has to send at `level` into `output` as a CRYPTO frame,
/// and returns how many bytes of `output` the frame occupies. 0 means the provider has none there.
/// What one CRYPTO frame took, which the send path reports so RFC 9000 §13.3 can send the same
/// bytes again if the packet carrying them is lost.
pub const Written = struct {
    /// Bytes of `output` the frame occupies, its own header included.
    len: usize = 0,
    /// Where its payload sits in the level's flow (RFC 9000 §19.6).
    offset: u64 = 0,
    /// Bytes of that payload, which one packet bounds.
    payload_len: u16 = 0,
};

pub fn write_crypto(
    connection: *Connection,
    provider: tls_provider.QuicProvider,
    level: Level,
    output: []u8,
) Error!Written {
    assert(output.len > 0);
    const stream = connection_module.crypto_at(connection, level);
    // The provider gives its bytes up once, so they go into the level's own window before they
    // go into a packet: RFC 9000 §13.3 retransmits them and §17.2.5.3 repeats them after a Retry.
    if (stream.send_full()) stream.forget_acknowledged(lowest_in_flight(connection, level) orelse stream.sent_len);
    const capacity = stream.send_space();
    if (capacity.len > 0) {
        const produced = provider.write_handshake(level, capacity) catch |failure|
            return provider_failure(connection, provider, failure);
        stream.produced(produced);
    }
    if (stream.unsent().len == 0) repeat_for_probe(connection, level);
    const waiting = stream.unsent();
    if (waiting.len == 0) return .{};
    // The frame's own header costs bytes, so the payload cannot have all of `output`. The
    // Offset it reserves capacity for is the one `write_frame` will write: RFC 9000 §19.6 makes it
    // how many bytes colibri has sent at this level, which is a different number from how many
    // it has read out of the peer's flow at the same level.
    const header_len = crypto_frame_header_len(stream.sent_len, output.len);
    if (output.len <= header_len) return .{};
    const len = @min(waiting.len, output.len - header_len);
    const offset = stream.sent_len;
    return .{
        .len = try write_frame(connection, level, waiting[0..len], output),
        .offset = offset,
        .payload_len = @intCast(len),
    };
}

/// The lowest Offset of a CRYPTO frame at `level` in a packet still in flight, or null when no
/// such packet is. RFC 9000 §13.3 sends CRYPTO data again "until all data has been acknowledged",
/// so the peer may still need each byte from here up.
fn lowest_in_flight(connection: *Connection, level: Level) ?u64 {
    const kind: space_module.Kind = @enumFromInt(@intFromEnum(level));
    var lowest: ?u64 = null;
    var records = connection.recovery.table_of(kind).iterator();
    // Bounded by the table, which `constants.limits.sent_packets_max` sizes.
    while (records.next()) |record| {
        if (record.carries != .crypto) continue;
        lowest = @min(lowest orelse record.data_offset, record.data_offset);
    }
    return lowest;
}

/// What a lost flight amounted to (RFC 9000 §13.3).
pub const Lost = struct {
    /// How many of the lost packets carried CRYPTO bytes, which is what will be framed again.
    packets: usize = 0,
    /// Whether any of them sat below the level's send window, so its bytes are gone. The window
    /// forgets only what the peer acknowledged, so this is a broken window. §13.3 has no answer
    /// for that: the handshake cannot go on, and the caller ends the connection.
    forgotten: bool = false,
};

/// RFC 9000 §13.3's first rule over what RFC 9002's loss detection declared lost: "Data sent in
/// CRYPTO frames is retransmitted according to the rules in [QUIC-RECOVERY], until all data has
/// been acknowledged." The records are the caller's storage (decision 35), so they arrive as a
/// slice rather than being reached for.
///
/// §13.3 also says "Data in CRYPTO frames for Initial and Handshake packets is discarded when
/// keys for the corresponding packet number space are discarded", which is `Recovery.discard_space`
/// dropping the records before they can be reported here.
pub fn on_packets_lost(connection: *Connection, level: Level, lost: []const Record) Lost {
    var held: Lost = .{};
    // Bounded by the slice the caller placed, which `constants.limits.sent_packets_max` sizes.
    for (lost) |record| {
        if (record.carries != .crypto) continue;
        held.packets += 1;
        if (!connection_module.crypto_at(connection, level).on_lost(record.data_offset)) held.forgotten = true;
    }
    return held;
}

/// Decision 64 as amended: a PTO at a handshake level notes where its rewind left the level's
/// CRYPTO bytes, so a second probe with nothing else to carry carries them again. RFC 9002
/// §6.2.4 sends two datagrams "to avoid an expensive consecutive PTO expiration due to a single
/// lost datagram", and lets a probe carry "previously sent data". Called after the rewind.
pub fn on_probes_queued(connection: *Connection, level: Level) void {
    assert(level != .application);
    connection.crypto_probe_from[@intFromEnum(level)] = connection_module.crypto_at(connection, level).sent_len;
}

/// Frames the probe's CRYPTO bytes again while a probe is unsent at `level` and nothing else is
/// waiting there, which is the second of two probes the first one's bytes filled. RFC 9000
/// §2.2 has the peer discard bytes it already holds, and they do not change.
fn repeat_for_probe(connection: *Connection, level: Level) void {
    const at = @intFromEnum(level);
    if (connection.unsent_probe_count[at] == 0) return;
    const from = connection.crypto_probe_from[at] orelse return;
    // A window that has already forgotten those bytes, because the peer acknowledged them,
    // leaves the second probe a PING, as it was before.
    _ = connection_module.crypto_at(connection, level).on_lost(from);
}

/// Puts the bytes in a CRYPTO frame at the level's current offset, and advances it.
fn write_frame(connection: *Connection, level: Level, payload: []const u8, output: []u8) Error!usize {
    const stream = connection_module.crypto_at(connection, level);
    var writer = Writer.init(output);
    // RFC 9000 §19.6: the Offset is where these bytes sit in the level's own flow, which is how
    // many colibri has already sent on it.
    frame_stream.write_crypto(&writer, .{ .offset = stream.sent_len, .data = payload }) catch
        return Error.NoSpaceLeft;
    stream.framed(payload.len);
    return writer.written().len;
}

/// What a CRYPTO frame's type, offset and length cost before its payload (RFC 9000 §19.6). It is
/// an upper bound: the length is encoded for the whole of `capacity`, so the payload never overruns.
fn crypto_frame_header_len(offset: u64, capacity: usize) usize {
    return frame_type_len + wire.varint.encoded_len_minimal(offset) +
        wire.varint.encoded_len_minimal(capacity);
}

/// A CRYPTO frame's type is 0x06, one byte as a variable-length integer (RFC 9000 §19.6).
const frame_type_len: usize = 1;

/// Reads the peer's transport parameters out of the provider once the handshake has carried them
/// (RFC 9001 §8.2), and gives them to the connection. Answers false while they have not arrived.
pub fn take_peer_parameters(connection: *Connection, provider: tls_provider.QuicProvider) Error!bool {
    if (connection.peer_parameters != null) return true;
    const body = provider.peer_transport_params() orelse {
        // RFC 9001 §8.2 requires the extension, but a client has not read EncryptedExtensions
        // yet at this point in the handshake, so its absence is only fatal once the handshake
        // completes. `require_peer_parameters` is where that is decided.
        return false;
    };
    var reader = core.Reader.init(body);
    const peer = transport_parameters_read.read(&reader, connection.role.peer()) catch
        return Error.ParametersRefused;
    // RFC 9000 §7.3: "Endpoints MUST validate that received transport parameters match received
    // connection ID values." It runs before the limits are raised, so a peer that failed it never
    // widens what colibri may spend.
    identity_module.authenticate(&connection.identity, &peer, connection.role) catch
        return Error.ConnectionIdsUnauthenticated;
    // RFC 9368 §4: each endpoint checks the version its peer chose.
    const local = &connection.local_parameters.version_information.?;
    connection_version.check_information(connection.role, local, peer.version_information, connection_version.in_use(connection)) catch
        return Error.VersionNegotiationFailed;
    connection_module.apply_peer_parameters(connection, peer);
    return true;
}

/// RFC 9001 §8.2: a handshake that completed without the extension is a connection error.
pub fn require_peer_parameters(connection: *const Connection) Error!void {
    if (connection.peer_parameters == null) return Error.ParametersMissing;
}

/// Turns a provider's failure into the connection error RFC 9001 §4.8 makes it. The alert is
/// kept on the connection, so `close_code` can name its CRYPTO_ERROR code.
fn provider_failure(connection: *Connection, provider: tls_provider.QuicProvider, failure: anyerror) Error {
    return switch (failure) {
        error.WrongLevel => Error.WrongLevel,
        error.NoSpaceLeft => Error.NoSpaceLeft,
        // RFC 9001 §4.8: TLS generates an alert, and a QUIC endpoint treats every one as fatal.
        error.TlsFailed => {
            connection.tls_failed = true;
            connection.tls_alert = provider.take_alert();
            return if (connection.tls_alert != null) Error.TlsAlert else Error.TlsFailed;
        },
        else => Error.TlsFailed,
    };
}

test {
    _ = @import("connection_crypto_test.zig");
    _ = @import("connection_crypto_window_test.zig");
}
