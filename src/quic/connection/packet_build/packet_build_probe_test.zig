//! The tests of the probe packets RFC 9002 §6.2.4 asks for when a PTO fires: ack-eliciting,
//! carrying a PING when nothing else would elicit an acknowledgment, and counted off per packet at
//! the level they were queued at.
//!
//! The fixture is `packet_build_test.zig`'s, which builds through a connection pair and reads the
//! frames back.
const std = @import("std");
const core = @import("core");
const constants = @import("../../constants.zig");
const frames = @import("../connection_frames.zig");
const keys = @import("../connection_keys.zig");
const send = @import("../connection_send.zig");
const idle = @import("../connection_idle.zig");
const connection_module = @import("../connection.zig");
const fixture = @import("packet_build_test.zig");

const connection_recovery = @import("../connection_recovery.zig");
const packet_build = @import("packet_build.zig");
const space_module = @import("../../space/space.zig");
const Carries = @import("../../recovery/recovery_sent.zig").Carries;
const testing = std.testing;
const Connection = connection_module.Connection;
const test_now_ns: u64 = 1_000_000;
const challenge_octet: u8 = 0x3d;
const challenge_data: [constants.protocol.path_challenge_len]u8 = @splat(challenge_octet);
/// A handshake message that fits one packet, such as a client's Finished. Test-only.
const message_octet: u8 = 0x14;
const message_len: u16 = 36;
const message: [message_len]u8 = @splat(message_octet);
/// A flight longer than one packet, so one probe cannot carry all of it: two datagrams' worth.
/// Test-only.
const flight_len: usize = 2_400;
const flight: [flight_len]u8 = @splat(message_octet);

comptime {
    std.debug.assert(flight_len > constants.protocol.datagram_len_min);
}
const handshake_at = @intFromEnum(core.Level.handshake);

/// The fixture's pair with 1-RTT keys, the handshake complete and nothing to send.
fn open_application() void {
    fixture.open_connection();
    for ([_]*Connection{ &fixture.test_connection, &fixture.peer_connection }) |connection| {
        keys.on_keys_installed(connection, .application, .read);
        keys.on_keys_installed(connection, .application, .write);
        connection.handshake_complete = true;
    }
    fixture.fake = .{};
}

/// Reads a built packet back at the peer and returns what its frames amounted to.
fn read_back(built: anytype) !frames.Report {
    const opened = try fixture.walk_back(built);
    return frames.process(&fixture.peer_connection, opened, test_now_ns, &recovery_scratch, 0);
}

/// Where an ACK frame's packets go while RFC 9002 takes them (decision 59). Test-only.
var recovery_scratch: connection_recovery.Scratch align(@alignOf(connection_recovery.Scratch)) = undefined;

test "RFC 9002 §6.2.4: a probe with nothing to send is a PING, and each queued probe is one packet" {
    open_application();
    // Nothing waits to be sent, so nothing is built.
    try testing.expectEqual(null, try fixture.build_at(.application));
    send.queue_probes(&fixture.test_connection, .application, constants.recovery.probe_packets);
    for (0..constants.recovery.probe_packets) |_| {
        const built = (try fixture.build_at(.application)).?;
        // "All probe packets sent on a PTO MUST be ack-eliciting."
        try testing.expect(built.ack_eliciting);
        try testing.expect(built.in_flight);
        const report = try read_back(built);
        try testing.expectEqual(1, report.frames);
        try testing.expect(report.ack_eliciting);
    }
    try testing.expectEqual(null, try fixture.build_at(.application));
}

test "RFC 9002 §6.2.4: a probe carries what else waits to be sent, and a PING only when that elicits nothing" {
    open_application();
    send.queue_probes(&fixture.test_connection, .application, 1);
    // A frame that elicits an acknowledgment is the probe; no PING is added beside it.
    fixture.test_connection.path.queue_challenge(challenge_data);
    const built = (try fixture.build_at(.application)).?;
    try testing.expectEqual(1, (try read_back(built)).frames);
    try testing.expectEqual(0, fixture.test_connection.unsent_probe_count[@intFromEnum(core.Level.application)]);

    // A pending ACK elicits nothing, so a probe beside it carries a PING, and the ACK is not taken
    // back as one standing alone would be (RFC 9000 §13.2.1).
    _ = connection_module.space_at(&fixture.peer_connection, .application).next_number() catch unreachable;
    _ = connection_module.space_at(&fixture.test_connection, .application).receive(0, test_now_ns, true, .not_ect);
    send.queue_probes(&fixture.test_connection, .application, 1);
    const with_ack = (try fixture.build_at(.application)).?;
    try testing.expect(with_ack.ack_eliciting);
    try testing.expectEqual(2, (try read_back(with_ack)).frames);
}

test "RFC 9002 §6.2.4: a probe queued at one level is sent at that level alone" {
    open_application();
    send.queue_probes(&fixture.test_connection, .initial, 1);
    try testing.expectEqual(null, try fixture.build_at(.application));
    const built = (try fixture.build_at(.initial)).?;
    try testing.expect(built.ack_eliciting);
    try testing.expectEqual(core.Level.initial, built.level);
    // `queue_probes` with fewer than the queued count leaves the larger count.
    send.queue_probes(&fixture.test_connection, .application, constants.recovery.probe_packets);
    send.queue_probes(&fixture.test_connection, .application, 1);
    try testing.expectEqual(constants.recovery.probe_packets, fixture.test_connection.unsent_probe_count[@intFromEnum(core.Level.application)]);
}

/// Records `built` in flight at `sent_at_ns`, as `connection_send` does once it is sealed.
fn record(built: packet_build.Built, sent_at_ns: u64) !void {
    const kind: space_module.Kind = @enumFromInt(@intFromEnum(built.level));
    try fixture.test_connection.recovery.on_packet_sent(kind, .{
        .number = built.packet_number,
        .sent_at_ns = sent_at_ns,
        .sent_len = @intCast(built.len),
        .ack_eliciting = built.ack_eliciting,
        .in_flight = built.in_flight,
        .carries = built.carries,
        .data_offset = built.data_offset,
        .data_len = built.data_len,
    }, sent_at_ns);
}

/// Fires the connection's Probe Timeout, which decision 64 answers by declaring the level's
/// packets in flight lost, so the probes carry their CRYPTO bytes.
fn fire_probe_timeout() !void {
    const at_ns = connection_recovery.loss_deadline_ns(&fixture.test_connection).?;
    try testing.expect(try connection_recovery.on_loss_timer(&fixture.test_connection, at_ns, &recovery_scratch));
}

test "decision 64 as amended: the second probe repeats the first one's CRYPTO octets" {
    fixture.open_connection();
    // The first message was acknowledged and left the table, so the second is all in flight.
    fixture.fake = .{ .unsent_handshake = &message, .unsent_handshake_level = .handshake };
    _ = (try fixture.build_at(.handshake)).?;
    fixture.fake = .{ .unsent_handshake = &message, .unsent_handshake_level = .handshake };
    try record((try fixture.build_at(.handshake)).?, test_now_ns);
    try fire_probe_timeout();
    try testing.expectEqual(constants.recovery.probe_packets, fixture.test_connection.unsent_probe_count[handshake_at]);
    // RFC 9002 §6.2.4: "Previously sent data MAY be sent", so both probes carry the message the
    // PTO declared lost, and either one arriving delivers it.
    for (0..constants.recovery.probe_packets) |_| {
        const probe = (try fixture.build_at(.handshake)).?;
        try testing.expectEqual(Carries.crypto, probe.carries);
        try testing.expectEqual(message_len, probe.data_offset);
        try testing.expectEqual(message_len, probe.data_len);
    }
    // No probe is queued after the second, so nothing more is sent.
    try testing.expectEqual(null, try fixture.build_at(.handshake));
}

test "decision 64 as amended: a flight longer than one probe sends its next octets, not a repeat" {
    fixture.open_connection();
    fixture.fake = .{ .unsent_handshake = &flight, .unsent_handshake_level = .handshake };
    // Bounded by the flight, which a few packets carry.
    while (try fixture.build_at(.handshake)) |built| try record(built, test_now_ns);
    try fire_probe_timeout();
    const first = (try fixture.build_at(.handshake)).?;
    try testing.expectEqual(0, first.data_offset);
    // RFC 9002 §6.2.4: "An endpoint SHOULD include new data in packets that are sent on PTO
    // expiration", and bytes still waiting come before a repeat.
    const second = (try fixture.build_at(.handshake)).?;
    try testing.expectEqual(first.data_len, second.data_offset);
}

test "decision 64 as amended: a lone probe carries its level's octets once" {
    fixture.open_connection();
    fixture.fake = .{ .unsent_handshake = &message, .unsent_handshake_level = .initial };
    try record((try fixture.build_at(.initial)).?, test_now_ns);
    fixture.fake = .{ .unsent_handshake = &message, .unsent_handshake_level = .handshake };
    try record((try fixture.build_at(.handshake)).?, test_now_ns + 1);
    // The Initial PTO fires first, and decision 70 queues one probe at the Handshake level too.
    try fire_probe_timeout();
    try testing.expectEqual(1, fixture.test_connection.unsent_probe_count[handshake_at]);
    const probe = (try fixture.build_at(.handshake)).?;
    try testing.expectEqual(Carries.crypto, probe.carries);
    // With no probe queued at that level, its bytes are not sent a second time.
    try testing.expectEqual(null, try fixture.build_at(.handshake));
}

test "RFC 9000 §10.1.2: a keep-alive is one PING at the application level, and nothing more" {
    open_application();
    idle.queue_keep_alive(&fixture.test_connection);
    // The Initial level carries none of it.
    try testing.expectEqual(null, try fixture.build_at(.initial));
    const built = (try fixture.build_at(.application)).?;
    try testing.expect(built.ack_eliciting);
    const report = try read_back(built);
    try testing.expectEqual(1, report.frames);
    try testing.expect(report.ack_eliciting);
    try testing.expect(!idle.has_unsent_keep_alive(&fixture.test_connection));
    try testing.expectEqual(null, try fixture.build_at(.application));
}

test "RFC 9000 §10.1.2: a packet that elicits an acknowledgment anyway answers the keep-alive" {
    open_application();
    idle.queue_keep_alive(&fixture.test_connection);
    fixture.test_connection.path.queue_challenge(challenge_data);
    const built = (try fixture.build_at(.application)).?;
    // The PATH_CHALLENGE alone: no PING beside a frame that elicits an acknowledgment.
    try testing.expectEqual(1, (try read_back(built)).frames);
    try testing.expect(!idle.has_unsent_keep_alive(&fixture.test_connection));
}

test "RFC 9000 §13.2: a probe repeats the latest ACK, whose own packet the path lost" {
    open_application();
    // The peer's packet 0 arrived. The peer sent it, so §13.1 admits an ACK naming it.
    _ = try connection_module.space_at(&fixture.peer_connection, .application).next_number();
    _ = connection_module.space_at(&fixture.test_connection, .application).receive(0, test_now_ns, true, .not_ect);
    // Its ACK goes out alone once max_ack_delay has passed, and the path loses that packet.
    const later_ns = test_now_ns + connection_module.max_ack_delay_ns(&fixture.test_connection);
    const lost = (try fixture.build_at_instant(.application, later_ns)).?;
    try testing.expect(!lost.ack_eliciting);
    try testing.expect(!connection_module.space_at(&fixture.test_connection, .application).has_new_ack_eliciting());
    try testing.expectEqual(null, try fixture.build_at_instant(.application, later_ns));
    // A PTO fires. The probe carries the ACK again beside its PING, though nothing new asks for
    // one, and the peer learns its packet 0 arrived.
    send.queue_probes(&fixture.test_connection, .application, 1);
    const probe = (try fixture.build_at_instant(.application, later_ns)).?;
    try testing.expect(probe.ack_eliciting);
    const report = try read_back(probe);
    try testing.expectEqual(2, report.frames);
    try testing.expectEqual(0, connection_module.space_at(&fixture.peer_connection, .application).largest_acknowledged.?);
}

test "RFC 9000 §13.2: a Handshake probe repeats the latest ACK too" {
    fixture.open_connection();
    // The peer's Handshake packet 0 arrived, and §13.2.1 sends its ACK at once, in a packet the
    // path loses.
    _ = try connection_module.space_at(&fixture.peer_connection, .handshake).next_number();
    _ = connection_module.space_at(&fixture.test_connection, .handshake).receive(0, test_now_ns, true, .not_ect);
    const lost = (try fixture.build_at(.handshake)).?;
    try testing.expect(!lost.ack_eliciting);
    try testing.expectEqual(null, try fixture.build_at(.handshake));
    send.queue_probes(&fixture.test_connection, .handshake, 1);
    const probe = (try fixture.build_at(.handshake)).?;
    try testing.expect(probe.ack_eliciting);
    const report = try read_back(probe);
    try testing.expectEqual(2, report.frames);
    try testing.expectEqual(0, connection_module.space_at(&fixture.peer_connection, .handshake).largest_acknowledged.?);
}

test "decision 107: an Initial probe does not repeat an ACK already sent" {
    fixture.open_connection();
    // The peer's Initial packet 0 arrived, and its ACK went out at once in a packet the path lost.
    _ = try connection_module.space_at(&fixture.peer_connection, .initial).next_number();
    _ = connection_module.space_at(&fixture.test_connection, .initial).receive(0, test_now_ns, true, .not_ect);
    const lost = (try fixture.build_at(.initial)).?;
    try testing.expect(!lost.ack_eliciting);
    // RFC 9002 §5.3 lets the peer ignore an Initial ACK's delay, so the probe carries no old ACK.
    send.queue_probes(&fixture.test_connection, .initial, 1);
    const probe = (try fixture.build_at(.initial)).?;
    try testing.expect(probe.ack_eliciting);
    _ = try read_back(probe);
    try testing.expectEqual(null, connection_module.space_at(&fixture.peer_connection, .initial).largest_acknowledged);
}

test "RFC 9001 §5.7: queue_keep_alive before the handshake completes, or on a closed connection, queues nothing" {
    fixture.open_connection();
    try testing.expect(!fixture.test_connection.handshake_complete);
    idle.queue_keep_alive(&fixture.test_connection);
    try testing.expect(!idle.has_unsent_keep_alive(&fixture.test_connection));
    open_application();
    // RFC 9000 §10.1: a connection that is no longer active has no idle timer to restart.
    fixture.test_connection.termination.state = .closed;
    idle.queue_keep_alive(&fixture.test_connection);
    try testing.expect(!idle.has_unsent_keep_alive(&fixture.test_connection));
}
