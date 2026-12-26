//! The frames one packet carries, written into the caller's scratch before anything is sealed.
//! Split off `packet_build.zig` for length; `plan` is what calls it, once per packet.
//!
//! This file decides the order frames compete in for one packet's capacity. Each frame is written by
//! the piece that holds its information, which is what RFC 9000 §13.3 asks for: "the information
//! that might be carried in frames is sent again in new frames as needed". The order, and why:
//!
//! 1. A CONNECTION_CLOSE, alone, when one is queued (§10.2.1).
//! 2. An ACK, when due, and when the space has new ack-eliciting packets and anything else goes
//!    out with it (§13.2.1). A probe above the Initial level repeats the latest one (§13.2,
//!    decision 107). It goes first because it is due soonest.
//! 3. PATH_RESPONSE and PATH_CHALLENGE, which §8.2.2 says an endpoint "MUST NOT delay".
//! 4. HANDSHAKE_DONE, which a server sends "as soon as the handshake is complete" (RFC 9001
//!    §4.1.2).
//! 5. The limits this endpoint gives, then the BLOCKED frames, then RESET_STREAM and
//!    STOP_SENDING, then NEW_CONNECTION_ID and RETIRE_CONNECTION_ID: small frames a peer may be
//!    waiting on, ahead of any bytes.
//! 6. The bytes: one CRYPTO frame of the handshake's, or up to `stream_frames_per_packet_max`
//!    STREAM frames (decision 131). Lost stream bytes go before new ones (§13.3), and new ones go
//!    in the order RFC 9000 §2.3 sets. A second probe at a handshake level repeats the first one's
//!    CRYPTO bytes (decision 64 as amended).
//! 7. A PING, when a probe is due and nothing above elicits an acknowledgment (RFC 9002 §6.2.4).
//!
//! A packet the congestion window holds back carries the first two alone (`Capacity.in_flight_allowed`).
const std = @import("std");
const core = @import("core");
const tls_provider = @import("tls_provider");
const constants = @import("../../constants.zig");
const frame_module = @import("../../frame/frame.zig");
const connection_module = @import("../connection.zig");
const connection_crypto = @import("../connection_crypto.zig");
const connection_stream_send = @import("../connection_stream/connection_stream_send.zig");
const connection_stream_ranges = @import("../connection_stream/connection_stream_ranges.zig");
const StreamProvider = @import("../../stream/stream_provider.zig").StreamProvider;
const connection_close = @import("../connection_close.zig");
const connection_handshake = @import("../connection_handshake.zig");
const connection_flow = @import("../connection_flow.zig");
const connection_id_frames = @import("../connection_id_frames.zig");

const Level = core.Level;
const Writer = core.Writer;
const Connection = connection_module.Connection;
const Error = @import("packet_build.zig").Error;
const Carries = @import("../../recovery/recovery_sent.zig").Carries;

/// What one packet may hold. RFC 9002 §7 bounds the bytes in flight by the congestion window,
/// and §2 counts a packet of ACK frames alone as not in flight, so an endpoint the window holds
/// back still acknowledges.
pub const Capacity = struct {
    /// Bytes of the datagram the packet may occupy.
    len: usize,
    /// Whether the packet may count toward the bytes in flight. False admits only ACK and
    /// CONNECTION_CLOSE, neither of which elicits an acknowledgment (§2).
    in_flight_allowed: bool = true,
    /// Whether the packet carries probing frames alone (RFC 9000 §9.1), as a packet to the
    /// previously active path does: §9.3 sends every other frame to the peer's new address.
    probing_only: bool = false,
    /// Whether the packet carries ACK and path frames alone, as one to a path the peer moved to
    /// does until it is validated (decision 72). The ACK frames stay: a peer whose window is
    /// full of unacknowledged data could not send its PATH_RESPONSE without them.
    withholding_data: bool = false,
};

/// What went into the payload.
pub const Framed = struct {
    len: usize,
    ack_eliciting: bool,
    carries_close: bool = false,
    carries_ack: bool = false,
    path_challenge: ?[constants.protocol.path_challenge_len]u8 = null,
    carries_path_response: bool = false,
    /// Whether it carries a HANDSHAKE_DONE frame, whose packet number §13.3 needs.
    carries_handshake_done: bool = false,
    /// RFC 9000 §13.3: which bytes this packet carries and where they sit in their flow, so a
    /// lost packet can say which to send again (`recovery_sent.Record`).
    carries: Carries = .none,
    data_offset: u64 = 0,
    data_len: u16 = 0,
    stream_id: u64 = 0,
    /// The STREAM frames after the first, whose ranges went into the ring at the head the packet
    /// started at (decision 131).
    ranges_len: u8 = 0,
};

/// Writes the frames this packet carries, in the order this file's header gives. `number` is the
/// packet's, which the frames §13.3 sends again record.
pub fn write(
    connection: *Connection,
    provider: tls_provider.QuicProvider,
    stream_provider: StreamProvider,
    space: anytype,
    level: Level,
    number: u64,
    payload: []u8,
    capacity: Capacity,
    now_ns: u64,
) Error!Framed {
    const budget = @min(capacity.len, payload.len);
    // RFC 9000 §10.2.1: a closing endpoint "retains only enough information to generate a packet
    // containing a CONNECTION_CLOSE frame", so once one is queued it is the only frame written.
    // Nothing else would be read: §10.2.2 puts the peer into the draining state on reading it.
    if (connection_close.close_due(connection)) {
        const close_len = connection_close.write(connection, level, payload[0..budget]);
        // §13.2.1, Table 3's N marking: a CONNECTION_CLOSE elicits no acknowledgment, because
        // there is no longer a connection to acknowledge it on.
        return .{ .len = close_len, .ack_eliciting = false, .carries_close = close_len > 0 };
    }
    if (capacity.probing_only) return probing_packet(connection, level, payload[0..budget]);
    var writer = Writer.init(payload[0..budget]);
    const ack = write_ack(connection, space, &writer, now_ns, repeats_ack(connection, level, capacity));
    const written_ack = writer.written().len;
    // RFC 9002 §7: "An endpoint MUST NOT send a packet if it would cause bytes_in_flight ... to
    // be larger than the congestion window", and a packet of ACK frames alone adds nothing (§2).
    if (!capacity.in_flight_allowed) return acknowledgment_only(space, ack, written_ack);
    // RFC 9000 §8.2: the path frames go next. §8.2.2 says an endpoint "MUST NOT delay
    // transmission of a packet containing a PATH_RESPONSE frame unless constrained by congestion
    // control", so they are written before the handshake's bytes compete for the capacity.
    const path = write_path_frames(connection, level, &writer);
    if (capacity.withholding_data) return path_packet(space, ack, written_ack, writer.written().len, path);
    // RFC 9001 §4.1.2: "The server MUST send a HANDSHAKE_DONE frame as soon as the handshake is
    // complete", so it goes before any bytes compete for the capacity.
    const carries_handshake_done = connection_handshake.write_done(connection, level, &writer);
    // RFC 9000 §4.2: the limits the peer may use, before any bytes compete for the capacity, so a
    // peer waiting on credit is not kept waiting by this endpoint's own data.
    var carries_control = connection_flow.write_limits(connection, level, &writer, number, now_ns);
    // RFC 9000 §4.1, §4.6: what the peer's limits hold back, after the limits this endpoint gives.
    if (connection_flow.write_blocked(connection, level, &writer, number)) carries_control = true;
    // RFC 9000 §19.4, §19.5: the streams this endpoint ends, before any stream's bytes.
    if (connection_stream_send.write_endings(connection, level, &writer, number)) carries_control = true;
    // RFC 9000 §19.15, §19.16: the connection IDs this endpoint gives and retires.
    if (connection_id_frames.write(connection, level, &writer, number)) carries_control = true;
    const written_path = writer.written().len;
    const data = try write_data(connection, provider, stream_provider, level, payload[written_path..budget]);
    // RFC 9000 §13.2.1, Table 3's N marking: an ACK elicits nothing, and a CRYPTO or STREAM
    // frame does. Table 3 marks PATH_CHALLENGE and PATH_RESPONSE as eliciting one.
    const eliciting = data.len > 0 or path.carries_path_response or path.path_challenge != null or
        carries_handshake_done or carries_control;
    const riding_len = write_riding_count(connection, level, payload[written_path + data.len .. budget], number, now_ns, eliciting);
    const framed_len = written_path + data.len + riding_len;
    const ping_due = (!eliciting and ack.due and elicit_due(connection, level, now_ns)) or keep_alive_due(connection, level);
    const probe_len = write_probe(connection, level, payload[framed_len..budget], eliciting, ping_due);
    // RFC 9000 §13.2.1 asks for an ACK "with other frames": one written only because it was
    // pending, with nothing after it, does not go out, and the space is as it was.
    if (!ack.due and written_ack > 0 and framed_len + probe_len == written_ack) {
        space.restore_ack_pending(ack.pending);
        return .{ .len = 0, .ack_eliciting = false };
    }
    const ack_eliciting = eliciting or probe_len > 0;
    count_probe(connection, level, ack_eliciting);
    // RFC 9000 §10.1.2: any ack-eliciting packet keeps the connection from its idle timeout, so
    // it answers the keep-alive, PING or not.
    if (level == .application and ack_eliciting) connection.keep_alive_pending = false;
    return .{
        .len = framed_len + probe_len,
        .carries = data.carries,
        .data_offset = data.offset,
        .data_len = data.data_len,
        .stream_id = data.stream_id,
        .ranges_len = data.ranges_len,
        .ack_eliciting = ack_eliciting,
        .carries_handshake_done = carries_handshake_done,
        .carries_ack = written_ack > 0,
        .path_challenge = path.path_challenge,
        .carries_path_response = path.carries_path_response,
    };
}

/// Writes the unsent MAX_STREAMS frames after the STREAM frames, each of which carries its length
/// (RFC 9000 §19.8), when the packet already elicits an acknowledgment. So a frame that waits to be
/// sent while the peer still holds half its stream count rides in a packet that goes anyway
/// (decision 130 as amended). Returns the bytes written.
fn write_riding_count(connection: *Connection, level: Level, output: []u8, number: u64, now_ns: u64, eliciting: bool) usize {
    if (!eliciting) return 0;
    var writer = Writer.init(output);
    _ = connection_flow.write_count_credit(connection, level, &writer, number, now_ns);
    return writer.written().len;
}

/// A packet of the path frames alone, which RFC 9000 §9.1 counts as probing frames.
fn probing_packet(connection: *Connection, level: Level, payload: []u8) Framed {
    var writer = Writer.init(payload);
    const path = write_path_frames(connection, level, &writer);
    return .{
        .len = writer.written().len,
        // RFC 9000 §13.2.1, Table 3: PATH_CHALLENGE and PATH_RESPONSE elicit an acknowledgment.
        .ack_eliciting = path.path_challenge != null or path.carries_path_response,
        .path_challenge = path.path_challenge,
        .carries_path_response = path.carries_path_response,
    };
}

/// A packet of the ACK and path frames alone (decision 72). `write_ack` writes the latest ACK
/// whether or not anything new asks for one: if the first challenge's packet carried it and was
/// lost, a peer whose window is full of what that ACK covered cannot send its PATH_RESPONSE, and
/// ACK frames are never sent again as such (RFC 9000 §13.3). An ACK that is only pending goes
/// with a path frame or not at all, as `write` has it (RFC 9000 §13.2.1).
fn path_packet(space: anytype, ack: AckWritten, written_ack: usize, len: usize, path: PathFrames) Framed {
    // RFC 9000 §13.2.1, Table 3: PATH_CHALLENGE and PATH_RESPONSE elicit an acknowledgment.
    const eliciting = path.path_challenge != null or path.carries_path_response;
    if (!eliciting and !ack.due) return acknowledgment_only(space, ack, written_ack);
    return .{
        .len = len,
        .ack_eliciting = eliciting,
        .carries_ack = written_ack > 0,
        .path_challenge = path.path_challenge,
        .carries_path_response = path.carries_path_response,
    };
}

/// The packet `write` builds when nothing in flight may go: an ACK due in the space, or nothing.
/// One written only because it was pending is taken back, as `write` does (§13.2.1).
fn acknowledgment_only(space: anytype, ack: AckWritten, written_ack: usize) Framed {
    if (ack.due) return .{ .len = written_ack, .ack_eliciting = false, .carries_ack = written_ack > 0 };
    if (written_ack > 0) space.restore_ack_pending(ack.pending);
    return .{ .len = 0, .ack_eliciting = false };
}

/// Writes a PING when a probe is due at `level` and nothing already written elicits an
/// acknowledgment. RFC 9002 §6.2.4: "When there is no data to send, the sender SHOULD send a PING
/// or other ack-eliciting frame in a single packet". Returns the bytes written.
fn write_probe(connection: *const Connection, level: Level, output: []u8, eliciting: bool, ping_due: bool) usize {
    if (eliciting) return 0;
    if (connection.unsent_probe_count[@intFromEnum(level)] == 0 and !ping_due) return 0;
    var writer = Writer.init(output);
    frame_module.write(&writer, .ping) catch return 0;
    return writer.written().len;
}

/// RFC 9000 §13.2.4: "A receiver that sends only non-ack-eliciting packets, such as ACK frames,
/// might not receive an acknowledgment for a long period of time ... a receiver could send a PING
/// or other small ack-eliciting frame occasionally, such as once per round trip, to elicit an ACK
/// from the peer." Decision 73 has colibri do so at the application level once a smoothed round
/// trip has passed since its last ack-eliciting packet there, and once it has sent
/// `ack_only_packets_before_ping` packets of ACK frames alone since, so that the peer's answer to
/// the PING, one such packet, asks for no PING back.
fn elicit_due(connection: *const Connection, level: Level, now_ns: u64) bool {
    if (level != .application) return false;
    if (connection.ack_only_since_eliciting < constants.policy.ack_only_packets_before_ping) return false;
    const held = connection.recovery.timer.spaces[@intFromEnum(Level.application)];
    const last_ns = held.last_ack_eliciting_sent_at_ns orelse return false;
    return now_ns -| last_ns >= connection.recovery.rtt.smoothed_ns;
}

/// Whether the caller asked for a PING to keep the connection from its idle timeout, which goes
/// at the application level (RFC 9000 §10.1.2). `write_probe` writes it only when nothing else in
/// the packet elicits an acknowledgment.
fn keep_alive_due(connection: *const Connection, level: Level) bool {
    return level == .application and connection.keep_alive_pending;
}

/// Counts off one probe for an ack-eliciting packet at `level` (RFC 9002 §6.2.4: "All probe
/// packets sent on a PTO MUST be ack-eliciting").
fn count_probe(connection: *Connection, level: Level, ack_eliciting: bool) void {
    const unsent = &connection.unsent_probe_count[@intFromEnum(level)];
    if (unsent.* > 0 and ack_eliciting) unsent.* -= 1;
}

/// The CRYPTO frame or the STREAM frames a packet carries: the first range, which its record
/// keeps, and how many STREAM frames after it went into the ring.
const DataFrame = struct {
    len: usize = 0,
    carries: Carries = .none,
    offset: u64 = 0,
    data_len: u16 = 0,
    stream_id: u64 = 0,
    ranges_len: u8 = 0,
};

/// Writes the handshake's bytes when the provider has some to send at this level, and streams'
/// otherwise. Never both: CRYPTO bytes are one range in the record (decisions 56 and 57).
fn write_data(
    connection: *Connection,
    provider: tls_provider.QuicProvider,
    stream_provider: StreamProvider,
    level: Level,
    output: []u8,
) Error!DataFrame {
    // The frames before the data can fill a short capacity to its last byte. No CRYPTO or STREAM
    // frame fits in none, and the packet goes without one.
    if (output.len == 0) return .{};
    // RFC 9001 §4.1.3: the handshake's bytes, which `connection_crypto` puts in CRYPTO frames.
    const crypto = connection_crypto.write_crypto(connection, provider, level, output) catch
        return Error.Crypto;
    if (crypto.len > 0) {
        return .{ .len = crypto.len, .carries = .crypto, .offset = crypto.offset, .data_len = crypto.payload_len };
    }
    // RFC 9000 §12.4, Table 3: STREAM frames travel in 0-RTT and 1-RTT packets alone, and
    // decision 20 refuses 0-RTT.
    if (level != .application) return .{};
    const stream = connection_stream_send.write(connection, stream_provider, output);
    if (stream.len == 0) return .{};
    const extra = write_extra_streams(connection, stream_provider, output[stream.len..]);
    return .{
        .len = stream.len + extra.len,
        .carries = if (stream.fin) .stream_fin else .stream,
        .offset = stream.offset,
        .data_len = stream.data_len,
        .stream_id = stream.stream_id,
        .ranges_len = extra.count,
    };
}

/// What the STREAM frames after a packet's first took.
const Extras = struct {
    len: usize = 0,
    count: u8 = 0,
};

/// Writes more STREAM frames after a packet's first while the packet has capacity, the ring has capacity
/// for their ranges, and `stream_frames_per_packet_max` allows (decision 131). Each range goes
/// into the ring at its head, so the packet's record names them by the head it started at.
fn write_extra_streams(connection: *Connection, stream_provider: StreamProvider, output: []u8) Extras {
    const ring = &connection.stream_ranges;
    const tail = connection_stream_ranges.tail(connection);
    const allowed = @min(constants.limits.stream_frames_per_packet_max - 1, ring.capacity(tail));
    var extras: Extras = .{};
    // Bounded by `stream_frames_per_packet_max`.
    for (0..allowed) |_| {
        if (output.len - extras.len < constants.policy.stream_frame_space_min) break;
        const stream = connection_stream_send.write(connection, stream_provider, output[extras.len..]);
        if (stream.len == 0) break;
        ring.push(tail, .{ .stream_id = stream.stream_id, .offset = stream.offset, .len = stream.data_len, .fin = stream.fin });
        extras.len += stream.len;
        extras.count += 1;
    }
    return extras;
}

/// Whether this packet repeats the latest ACK although nothing new asks for one: a packet to a
/// path awaiting validation does (decision 72), and so does a probe above the Initial level.
/// RFC 9000 §13.2: "When sending a packet for any reason, an endpoint SHOULD attempt to include an
/// ACK frame if one has not been sent recently." A PTO fires when none of this endpoint's recent
/// packets was acknowledged, and the ACK frames it sent in them may be what the path lost, so a
/// probe repeats the latest one (decision 107). Not at the Initial level: RFC 9002 §5.3 lets the
/// peer ignore the ACK Delay of an Initial ACK, so an old one repeated gives it a round trip that
/// includes the whole wait, and a probe timeout that long.
fn repeats_ack(connection: *const Connection, level: Level, capacity: Capacity) bool {
    if (capacity.withholding_data) return true;
    return level != .initial and connection.unsent_probe_count[@intFromEnum(level)] > 0;
}

/// What `write_ack` did, so `write` can take back an ACK nothing else went out with.
const AckWritten = struct {
    due: bool,
    pending: @import("../../space/space.zig").Space.AckPending,
};

/// Writes an ACK when one is due in the space (RFC 9000 §13.2.1, §13.2.2), and when it has new
/// ack-eliciting packets to acknowledge, which §13.2.1 asks for "with other frames": whether any
/// follow is known only once they are written, so `write` takes back one that stood alone. It
/// goes first because it is the frame due soonest in a space.
/// `repeat` writes one although nothing new asks for it, which `repeats_ack` decides. A space that
/// has received nothing writes none.
fn write_ack(connection: *const Connection, space: anytype, writer: *Writer, now_ns: u64, repeat: bool) AckWritten {
    const held: AckWritten = .{ .due = space.ack_due(now_ns, connection_module.max_ack_delay_ns(connection)), .pending = space.ack_pending() };
    if (!held.due and !space.has_new_ack_eliciting() and !repeat) return held;
    // RFC 9000 §13.4.1: only an endpoint with "access to received ECN codepoints" reports ECN,
    // and decision 68 has the caller say whether it has.
    _ = space.write_ack(writer, now_ns, exponent_of(connection), connection.ecn_reads) catch {};
    return held;
}

/// What the path frames amount to in one packet.
const PathFrames = struct {
    path_challenge: ?[constants.protocol.path_challenge_len]u8 = null,
    carries_path_response: bool = false,
};

/// Writes the PATH_RESPONSE this endpoint has to send and the PATH_CHALLENGE it means to send,
/// when there is capacity for each (RFC 9000 §8.2.1, §8.2.2). A frame that does not fit stays unsent,
/// so the next packet carries it.
///
/// §12.5's Table 3 permits neither below the application level, so nothing is written there.
fn write_path_frames(connection: *Connection, level: Level, writer: *Writer) PathFrames {
    if (level != .application) return .{};
    var held: PathFrames = .{};
    if (connection.path.response_unsent) |data| {
        frame_module.write(writer, .{ .path_response = .{ .data = &data } }) catch return held;
        _ = connection.path.take_unsent_response();
        held.carries_path_response = true;
    }
    if (connection.path.challenge_unsent) |data| {
        // §8.2.1: "an endpoint SHOULD NOT send multiple PATH_CHALLENGE frames in a single
        // packet", and colibri holds one, so one is what goes out.
        frame_module.write(writer, .{ .path_challenge = .{ .data = &data } }) catch return held;
        _ = connection.path.take_unsent_challenge();
        held.path_challenge = data;
    }
    return held;
}

/// RFC 9000 §18.2: the exponent this endpoint advertised, which its own parameters hold.
fn exponent_of(connection: *const Connection) u6 {
    return @intCast(connection.local_parameters.ack_delay_exponent);
}
