//! What RFC 9002's loss recovery does to the rest of the connection (decision 59). Part of design
//! §8 step 9e.
//!
//! Recovery answers in packets: the ones an acknowledgment took out of flight and the ones it
//! declared lost, each a `recovery_sent.Record` naming what the packet carried. Every piece that
//! sends information RFC 9000 §13.3 repairs keeps its own record of it, so this file hands each
//! batch of packets to all of them. Which packets they are is `recovery_ack`'s and
//! `recovery_loss`'s to decide.
//!
//! It also runs the loss detection timer when `connection_timer.on_instant` finds it due, and
//! tells RFC 9002 Appendix A.8's timer the four facts it reads from the rest of the connection.
//! Each fact is state the connection already holds, so it is copied in before the timer is read
//! rather than recorded twice.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("../constants.zig");
const error_code = @import("../error_code.zig");
const frame_module = @import("../frame/frame.zig");
const space_module = @import("../space/space.zig");
const transport_parameters = @import("../transport_parameters.zig");
const recovery_sent = @import("../recovery/recovery_sent.zig");
const recovery_ack = @import("../recovery/recovery_ack.zig");
const recovery_congestion = @import("../recovery/recovery_congestion.zig");
const stream_module = @import("../stream/stream.zig");
const connection_module = @import("connection.zig");
const keys_module = @import("connection_keys.zig");
const connection_send = @import("connection_send.zig");
const connection_crypto = @import("connection_crypto.zig");
const connection_flow = @import("connection_flow.zig");
const connection_handshake = @import("connection_handshake.zig");
const connection_id_frames = @import("connection_id_frames.zig");
const connection_qlog = @import("connection_qlog.zig");
const stream_recovery = @import("connection_stream/connection_stream_recovery.zig");

const Level = core.Level;
const Connection = connection_module.Connection;
const Record = recovery_sent.Record;
const StreamId = stream_module.StreamId;

pub const Error = error{
    /// A lost packet carried CRYPTO bytes the level's send window has already forgotten, so they
    /// cannot be sent again (`connection_crypto.on_packets_lost`). §13.3 has no answer for that.
    CryptoForgotten,
    /// The table of lost stream ranges cannot hold one more (`stream_lost.Error.Full`).
    LostRangesFull,
};

/// RFC 9000 §20.1: the code each refusal closes the connection with. Both leave bytes the
/// connection can no longer send, and no code names that more closely than INTERNAL_ERROR.
pub fn connection_error_code(failure: Error) u64 {
    return switch (failure) {
        error.CryptoForgotten, error.LostRangesFull => error_code.internal_error,
    };
}

/// What the acknowledged packets finished: the streams that entered "Data Recvd" (RFC 9000
/// §3.1), whose bytes the caller may now drop (decision 57).
pub const Acknowledged = stream_recovery.Acknowledged;

/// Where one ACK frame's packets are written while it is taken: the ones it acknowledged, the
/// ones it revealed lost, and the streams they finished. The caller places it (decision 35) and
/// passes it with every packet `connection_frames.process` reads. Each list holds a whole table,
/// so nothing is left out.
pub const Scratch = struct {
    acknowledged: [constants.limits.sent_packets_max]Record,
    lost: [constants.limits.sent_packets_max]Record,
    completed: [constants.limits.streams_per_connection_max]StreamId,
};

/// RFC 9002 Appendix A.7's `OnAckReceived` for one ACK frame read at `level`, and what its
/// packets mean to the rest of the connection (decision 59). Returns how many streams it finished,
/// written into `scratch.completed` from `completed_from` on.
pub fn on_ack_received(
    connection: *Connection,
    level: Level,
    ack: frame_module.Ack,
    now_ns: u64,
    scratch: *Scratch,
    completed_from: usize,
) Error!usize {
    const kind: space_module.Kind = @enumFromInt(@intFromEnum(level));
    // RFC 9002 Appendix A.7 reads `PeerCompletedAddressValidation` and the handshake's state.
    sync_timer(connection);
    // draft-ietf-ccwg-bbr-06 §4.1.2.4: before the ACK changes the bytes in flight.
    check_application_limited(connection);
    // RFC 9002 Appendix A.7 asks `PeerCompletedAddressValidation` once the ACK is taken, and for
    // a client "has received Handshake ACK" is this ACK.
    if (level == .handshake) connection.recovery.timer.peer_completed_address_validation = true;
    const decoded: recovery_ack.Ack = .{ .ranges = ack.ranges, .delay_ns = ack_delay_ns(connection, level, ack.delay), .ecn = ack.ecn };
    const outcome = recovery_ack.on_ack_received(&connection.recovery, kind, decoded, utilization(connection), now_ns, &scratch.acknowledged, &scratch.lost);
    // Each list holds a whole table, so no packet is left unreported.
    assert(outcome.unwritten == 0 and outcome.lost.unwritten == 0);
    const acknowledged = on_packets_acknowledged(connection, level, scratch.acknowledged[0..outcome.written], scratch.completed[completed_from..]);
    const lost = scratch.lost[0..outcome.lost.written];
    // Either threshold of RFC 9002 §6.1 may have declared each of these, so no cause is logged.
    connection_qlog.on_packets_lost(connection, level, lost, null, now_ns);
    try on_packets_lost(connection, level, lost);
    return acknowledged.written;
}

/// The instant RFC 9002 Appendix A.8's loss detection timer is set for, or null when it is not
/// set. RFC 9000 §10.2.1: a closing endpoint "retains only enough information to generate a
/// packet containing a CONNECTION_CLOSE frame", so a connection that is no longer active sets none.
pub fn loss_deadline_ns(connection: *Connection) ?u64 {
    if (connection.termination.state != .active) return null;
    sync_timer(connection);
    const timer = connection.recovery.next_timer() orelse return null;
    return timer.at_ns;
}

/// RFC 9002 Appendix A.9's `OnLossDetectionTimeout`, when the timer is due at `now_ns`. Packets it
/// declares lost go to every piece that sends what they carried again; a Probe Timeout queues the
/// probes `send` builds (RFC 9002 §6.2.4). True when the timer was due.
pub fn on_loss_timer(connection: *Connection, now_ns: u64, scratch: *Scratch) Error!bool {
    const at_ns = loss_deadline_ns(connection) orelse return false;
    if (now_ns < at_ns) return false;
    // draft-ietf-ccwg-bbr-06 §4.1.2.4: at the start of a timer that may send.
    check_application_limited(connection);
    switch (connection.recovery.on_timeout(now_ns, &scratch.lost)) {
        .none => {},
        .lost => |lost| {
            // The list holds a whole table, so no packet is left unreported.
            assert(lost.found.unwritten == 0);
            const declared = scratch.lost[0..lost.found.written];
            // RFC 9002 §6.1.2: the timer was set for the time threshold.
            connection_qlog.on_packets_lost(connection, level_of(lost.space), declared, .time_threshold, now_ns);
            try on_packets_lost(connection, level_of(lost.space), declared);
        },
        .probe => |probe| try on_probe_timeout(connection, probe.space, probe.count, scratch, now_ns),
    }
    return true;
}

/// RFC 9002 §6.2.4's probes: `count` in the space whose timer expired, and one in each other
/// space with ack-eliciting packets in flight (decision 70), which `send` coalesces.
fn on_probe_timeout(connection: *Connection, kind: space_module.Kind, count: u8, scratch: *Scratch, now_ns: u64) Error!void {
    try queue_probes(connection, kind, count, scratch, now_ns);
    // Bounded by the three spaces of RFC 9000 §12.3.
    for (std.enums.values(space_module.Kind)) |other| {
        // RFC 9002 §6.2.4: "the sender SHOULD send ack-eliciting packets from other packet number
        // spaces with in-flight data, coalescing packets if possible."
        if (other == kind or connection.recovery.table_of(other).ack_eliciting_count() == 0) continue;
        try queue_probes(connection, other, 1, scratch, now_ns);
    }
}

/// Probes that carry what packets declared lost here held rather than a PING. At the Initial and
/// Handshake levels decision 64 declares every packet in flight lost, so the probes carry their
/// CRYPTO bytes, and as amended the second probe carries them again. At the application level
/// decision 66 declares the oldest ack-eliciting ones lost, one for each unsent probe.
fn queue_probes(connection: *Connection, kind: space_module.Kind, count: u8, scratch: *Scratch, now_ns: u64) Error!void {
    const level = level_of(kind);
    const lost_count = if (level == .application)
        connection.recovery.declare_oldest_lost(kind, count, &scratch.lost)
    else
        declare_all_lost(connection, kind, scratch);
    const lost = scratch.lost[0..lost_count];
    // RFC 9002 §6.2.4 lets a sender whose PTO expired "mark any packets still in flight as lost".
    connection_qlog.on_packets_lost(connection, level, lost, .pto_expired, now_ns);
    try on_packets_lost(connection, level, lost);
    if (level != .application) connection_crypto.on_probes_queued(connection, level);
    connection_send.queue_probes(connection, level, count);
}

/// Decision 64: every packet `kind` has in flight, written into `scratch.lost`.
fn declare_all_lost(connection: *Connection, kind: space_module.Kind, scratch: *Scratch) usize {
    const removed = connection.recovery.declare_in_flight_lost(kind, &scratch.lost);
    // The list holds a whole table, so no packet is left unreported.
    assert(removed.unwritten == 0);
    return removed.written;
}

/// RFC 9002 §6.2.3 for a server, after one Initial packet's frames are processed.
/// `received_len_before` is the Initial CRYPTO flow's `received_len` from before them. An
/// ack-eliciting packet that brought no new CRYPTO bytes shows the client lacks the server's
/// own: it repeats the ClientHello, or it is the padded Initial §6.2.2.1 has a client without
/// Handshake keys send. Decision 65 declares the server's Initial packets in flight lost, as
/// decision 64 does on a PTO, so the next datagram carries their CRYPTO bytes. `now_ns` is the
/// instant the packet arrived, which decision 71 spaces the resends by.
pub fn on_initial_processed(connection: *Connection, ack_eliciting: bool, received_len_before: u64, now_ns: u64, scratch: *Scratch) Error!void {
    if (connection.role != .server or !ack_eliciting) return;
    // New bytes are the client's own flight still arriving, which shows nothing about the
    // server's.
    if (connection_module.crypto_at(connection, .initial).received_len() != received_len_before) return;
    // RFC 9002 §6.2.3: "for a limited number of times per connection".
    if (connection.early_crypto_resends == constants.policy.early_crypto_resends_max) return;
    // RFC 9002 §6.2.3: what is sent early is "unacknowledged CRYPTO data", so without any there
    // is nothing to send and the limit is not spent.
    if (!crypto_in_flight(connection, .initial)) return;
    // Decision 71: a client's PTO sends its two probes at once, and a resend for each would put
    // both inside one burst of loss. The next waits a PTO, without backoff or max_ack_delay,
    // which RFC 9002 §6.2.1 leaves out at the Initial level.
    const spacing_ns = connection.recovery.rtt.probe_timeout_ns(false);
    if (connection.early_crypto_resends > 0 and now_ns -| connection.early_crypto_resent_at_ns < spacing_ns) return;
    connection.early_crypto_resends += 1;
    connection.early_crypto_resent_at_ns = now_ns;
    const removed = connection.recovery.declare_in_flight_lost(.initial, &scratch.lost);
    // The list holds a whole table, so no packet is left unreported.
    assert(removed.unwritten == 0);
    try on_packets_lost(connection, .initial, scratch.lost[0..removed.written]);
}

/// Whether a packet in flight in `kind`'s space carries CRYPTO bytes.
fn crypto_in_flight(connection: *Connection, kind: space_module.Kind) bool {
    var records = connection.recovery.table_of(kind).iterator();
    // Bounded by the table, which `constants.limits.sent_packets_max` sizes.
    while (records.next()) |record| {
        if (record.carries == .crypto) return true;
    }
    return false;
}

/// The encryption level whose packets fill `kind`'s space (RFC 9000 §12.3).
fn level_of(kind: space_module.Kind) Level {
    return @enumFromInt(@intFromEnum(kind));
}

/// Copies into `recovery.timer` what RFC 9002 Appendix A.8 reads from the rest of the connection.
fn sync_timer(connection: *Connection) void {
    const timer = &connection.recovery.timer;
    // RFC 9002 §6.2.1: "An endpoint MUST NOT set its PTO timer for the Application Data packet
    // number space until the handshake is confirmed."
    timer.handshake_confirmed = connection.handshake_confirmed;
    // RFC 9002 Appendix A.9: an anti-deadlock probe goes in a Handshake packet "if (has handshake
    // keys)", and in a padded Initial otherwise.
    timer.has_handshake_keys = keys_module.can_seal(connection, .handshake);
    timer.peer_completed_address_validation = peer_completed_address_validation(connection);
    // RFC 9002 Appendix A.8: "The server's timer is not set if nothing can be sent", which is
    // when `connection_send.send` would refuse any datagram (RFC 9000 §8.1).
    timer.at_anti_amplification_limit = connection.path.send_allowance() < constants.limits.packet_header_len_max;
}

/// RFC 9002 Appendix A.8's `PeerCompletedAddressValidation`.
fn peer_completed_address_validation(connection: *const Connection) bool {
    // RFC 9002 Appendix A.8: "Assume clients validate the server's address implicitly."
    if (connection.role == .server) return true;
    // RFC 9002 Appendix A.8: "has received Handshake ACK || handshake confirmed". A Handshake
    // ACK is what sets the space's largest acknowledged packet.
    const handshake_space = @intFromEnum(space_module.Kind.handshake);
    return connection.handshake_confirmed or connection.recovery.largest_acknowledged[handshake_space] != null;
}

/// RFC 9000 §19.3: the ACK Delay is in microseconds, scaled by 2 to the power of the peer's
/// ack_delay_exponent (§18.2). RFC 9002 §5.3: an endpoint "MAY ignore the acknowledgment delay for
/// Initial packets", which colibri does.
fn ack_delay_ns(connection: *const Connection, level: Level, delay: u64) u64 {
    if (level == .initial) return 0;
    const exponent = if (connection.peer_parameters) |peer| peer.ack_delay_exponent else transport_parameters.default_ack_delay_exponent;
    return (delay <<| @as(u6, @intCast(exponent))) *| constants.nanoseconds_per_microsecond;
}

/// RFC 9002 §7.8: an acknowledgment grows the window only when the window bounded what was sent,
/// which the send path records.
fn utilization(connection: *const Connection) recovery_congestion.Utilization {
    return if (connection.window_limited) .full else .limited;
}

/// What RFC 9002 §7's congestion window leaves one datagram `send` builds.
pub const Window = struct {
    /// Bytes the packets of the datagram may add to the bytes in flight.
    len: u64,
    /// Whether that is §7.3.2's one datagram past the window, which sending it spends.
    past_window: bool,
};

/// What the window and the pacer leave a datagram of at most `ceiling` bytes at `now_ns`, which
/// `send` asks first. A call to `send` is the application asking to send more, so it is also
/// where draft-ietf-ccwg-bbr-06 §4.1.2.4 checks for an application limit.
pub fn window_of(connection: *Connection, ceiling: usize, now_ns: u64) Window {
    check_application_limited(connection);
    const recovery = &connection.recovery;
    const datagram_len = @min(ceiling, recovery.congestion.max_datagram_len);
    const window_len = recovery.congestion.available_len(recovery.in_flight_len());
    // RFC 9002 §7.7: "A sender SHOULD pace sending of all in-flight packets based on input from
    // the congestion controller." The pacer's credit is brought up to this instant first.
    recovery.pacer.refill(now_ns, recovery.rate());
    const available_len = recovery.available_len();
    const congestion_limited = window_len < datagram_len;
    connection.pacing_limited = !congestion_limited and available_len < datagram_len;
    // RFC 9002 §7.8: the window is underused only when "sending is not pacing limited", so a
    // sender the pacer holds is using its window as fully as one the window holds.
    connection.window_limited = congestion_limited or connection.pacing_limited;
    // RFC 9002 §7.3.2: on entering recovery "a single packet can be sent prior to reduction".
    const past_window = congestion_limited and recovery.congestion.past_window_allowed;
    return .{ .len = if (past_window) datagram_len else available_len, .past_window = past_window };
}

/// What `send` notes once its datagram's packets are recorded, when `recorded` says any were.
/// RFC 9002 §7.3.2's one datagram past the window is spent, and the sender has data again.
pub fn on_datagram_recorded(connection: *Connection, window: Window, recorded: bool) void {
    if (!recorded) return;
    if (window.past_window) connection.recovery.congestion.past_window_allowed = false;
    connection.ran_out_of_data = false;
}

/// draft-ietf-ccwg-bbr-06 §4.1.2.4's `CheckIfApplicationLimited`. The draft runs it when the
/// application asks to send, at the start of ACK processing and at the start of a timer. colibri
/// holds no send buffer, so the connection reads whether its last `send` ran out of data.
fn check_application_limited(connection: *Connection) void {
    const recovery = &connection.recovery;
    recovery.delivery.check_application_limited(!connection.ran_out_of_data, recovery.in_flight_len(), recovery.congestion.window);
}

/// What `send` notes when it planned no packet: it ran out of data, unless a limit held it.
/// draft-ietf-ccwg-bbr-06 §4.1.1.3.1 treats a receiver's limit like the network's, so the peer's
/// connection credit holds the sender as the window does. A full table and §8's limit do too.
pub fn on_nothing_planned(connection: *Connection) void {
    const table_full = connection.recovery.table_of(.application).is_full();
    const at_amplification_limit = connection.path.send_allowance() < constants.limits.packet_header_len_max;
    const held = connection.window_limited or table_full or connection.send_flow.is_blocked() or at_amplification_limit;
    connection.ran_out_of_data = !held;
}

/// Hands the packets an acknowledgment took out of `level`'s space to every piece that keeps a
/// record of what it sent. `completed` receives the streams that finished.
pub fn on_packets_acknowledged(
    connection: *Connection,
    level: Level,
    acknowledged: []const Record,
    completed: []StreamId,
) Acknowledged {
    connection_handshake.on_packets_acknowledged(connection, level, acknowledged);
    connection_id_frames.on_packets_acknowledged(connection, level, acknowledged);
    return stream_recovery.on_packets_acknowledged(connection, level, acknowledged, completed);
}

/// Hands the packets declared lost in `level`'s space to every piece that sends what they carried
/// again (RFC 9000 §13.3).
pub fn on_packets_lost(connection: *Connection, level: Level, lost: []const Record) Error!void {
    const crypto = connection_crypto.on_packets_lost(connection, level, lost);
    if (crypto.forgotten) return Error.CryptoForgotten;
    stream_recovery.on_packets_lost(connection, level, lost) catch |failure| switch (failure) {
        error.Full => return Error.LostRangesFull,
    };
    connection_flow.on_packets_lost(connection, level, lost);
    connection_handshake.on_packets_lost(connection, level, lost);
    connection_id_frames.on_packets_lost(connection, level, lost);
}

test {
    _ = @import("connection_recovery_test.zig");
    _ = @import("connection_recovery_early_test.zig");
}
