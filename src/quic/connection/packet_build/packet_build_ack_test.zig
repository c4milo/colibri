//! The tests of what a packet carries when its space has an acknowledgment due (RFC 9000 §13.2.1):
//! one that must go out at once, and one that may wait for max_ack_delay.
//!
//! The fixture is `packet_build_test.zig`'s, because these build through the same connection pair
//! and read the frames back with the same walk; split off that file for length.
const std = @import("std");
const core = @import("core");
const constants = @import("../../constants.zig");
const frames = @import("../connection_frames.zig");
const keys = @import("../connection_keys.zig");
const connection_module = @import("../connection.zig");
const fixture = @import("packet_build_test.zig");

const connection_recovery = @import("../connection_recovery.zig");
const testing = std.testing;
const Connection = connection_module.Connection;
const test_now_ns: u64 = 1_000_000;

/// Where an ACK frame's packets go while RFC 9002 takes them (decision 59). Test-only.
var recovery_scratch: connection_recovery.Scratch align(@alignOf(connection_recovery.Scratch)) = undefined;

test "RFC 9000 §13.2.1: an acknowledgment goes out and elicits nothing" {
    fixture.open_connection();
    // One ack-eliciting Initial arrived, which §13.2.1 says must be acknowledged immediately.
    _ = connection_module.space_at(&fixture.test_connection, .initial).receive(0, test_now_ns, true, .not_ect);
    try testing.expect(connection_module.space_at(&fixture.test_connection, .initial).ack_due(test_now_ns, connection_module.max_ack_delay_ns(&fixture.test_connection)));
    const built = (try fixture.build_at(.initial)).?;
    // Table 3 marks ACK with N, so a packet of only ACK frames is not ack-eliciting, and
    // RFC 9002 §2 keeps it out of the bytes in flight.
    try testing.expect(!built.ack_eliciting);
    try testing.expect(!built.in_flight);

    // It reads back as an ACK naming the packet that arrived. The peer must have sent that
    // packet for §13.1 to admit the acknowledgment, so its space is advanced first.
    _ = try connection_module.space_at(&fixture.peer_connection, .initial).next_number();
    const opened = try fixture.walk_back(built);
    const report = try frames.process(&fixture.peer_connection, opened, test_now_ns, &recovery_scratch, 0);
    try testing.expectEqual(1, report.frames);
    try testing.expect(!report.ack_eliciting);
    try testing.expectEqual(0, connection_module.space_at(&fixture.peer_connection, .initial).largest_acknowledged.?);
}

test "RFC 9000 §13.2.1: an ACK goes out once max_ack_delay has passed" {
    fixture.open_connection();
    for ([_]*Connection{ &fixture.test_connection, &fixture.peer_connection }) |connection| {
        keys.on_keys_installed(connection, .application, .read);
        keys.on_keys_installed(connection, .application, .write);
        connection.handshake_complete = true;
    }
    // The peer has sent one packet, so an ACK naming number 0 is not §13.1's acknowledgment of a
    // packet that was never sent when it reads the frame back.
    _ = connection_module.space_at(&fixture.peer_connection, .application).next_number() catch unreachable;
    // One in-order ack-eliciting 1-RTT packet, which §13.2.2's count of two does not cover.
    _ = connection_module.space_at(&fixture.test_connection, .application).receive(0, test_now_ns, true, .not_ect);
    fixture.fake = .{};

    // Before the delay runs out nothing is due, so there is nothing to build.
    const deadline_ns = test_now_ns + connection_module.max_ack_delay_ns(&fixture.test_connection);
    try testing.expectEqual(null, try fixture.build_at_instant(.application, deadline_ns - 1));

    // "ack-eliciting packets MUST be acknowledged at least once within the maximum delay an
    // endpoint communicated using the max_ack_delay transport parameter."
    const built = (try fixture.build_at_instant(.application, deadline_ns)).?;
    const opened = try fixture.walk_back(built);
    const report = try frames.process(&fixture.peer_connection, opened, test_now_ns, &recovery_scratch, 0);
    try testing.expectEqual(1, report.frames);
    // Table 3 marks ACK N, so the packet that carries one elicits nothing itself.
    try testing.expect(!report.ack_eliciting);
}

/// A PATH_CHALLENGE's data, which gives a packet a frame of its own. Test-only.
const challenge_octet: u8 = 0x5c;
const challenge_data: [constants.protocol.path_challenge_len]u8 = @splat(challenge_octet);

test "RFC 9000 §13.2.1: an ACK not yet due goes out with other frames, and only then" {
    fixture.open_connection();
    for ([_]*Connection{ &fixture.test_connection, &fixture.peer_connection }) |connection| {
        keys.on_keys_installed(connection, .application, .read);
        keys.on_keys_installed(connection, .application, .write);
        connection.handshake_complete = true;
    }
    _ = connection_module.space_at(&fixture.peer_connection, .application).next_number() catch unreachable;
    const space = connection_module.space_at(&fixture.test_connection, .application);
    _ = space.receive(0, test_now_ns, true, .not_ect);
    try testing.expect(!space.ack_due(test_now_ns, connection_module.max_ack_delay_ns(&fixture.test_connection)));
    fixture.fake = .{};

    // "An endpoint SHOULD send an ACK frame with other frames when there are new ack-eliciting
    // packets to acknowledge": a packet going out anyway carries it, before its deadline.
    fixture.test_connection.path.queue_challenge(challenge_data);
    const built = (try fixture.build_at_instant(.application, test_now_ns)).?;
    try testing.expect(!space.has_new_ack_eliciting());
    const opened = try fixture.walk_back(built);
    const report = try frames.process(&fixture.peer_connection, opened, test_now_ns, &recovery_scratch, 0);
    try testing.expectEqual(2, report.frames);
    try testing.expectEqual(0, connection_module.space_at(&fixture.peer_connection, .application).largest_acknowledged.?);

    // With nothing new to acknowledge, the next packet's other frame goes alone.
    fixture.test_connection.path.queue_challenge(challenge_data);
    const next = (try fixture.build_at_instant(.application, test_now_ns)).?;
    const next_opened = try fixture.walk_back(next);
    try testing.expectEqual(1, (try frames.process(&fixture.peer_connection, next_opened, test_now_ns, &recovery_scratch, 0)).frames);
}

test "RFC 9000 §13.2.2: an ACK taken back leaves the count, so the second packet still earns one" {
    fixture.open_connection();
    keys.on_keys_installed(&fixture.test_connection, .application, .read);
    keys.on_keys_installed(&fixture.test_connection, .application, .write);
    fixture.test_connection.handshake_complete = true;
    fixture.fake = .{};
    const space = connection_module.space_at(&fixture.test_connection, .application);
    _ = space.receive(0, test_now_ns, true, .not_ect);
    // The ACK is pending and would stand alone, so it is taken back.
    try testing.expectEqual(null, try fixture.build_at_instant(.application, test_now_ns));
    // §13.2.2: a receiver sends one "after receiving at least two ack-eliciting packets".
    _ = space.receive(1, test_now_ns, true, .not_ect);
    try testing.expect(space.ack_due(test_now_ns, connection_module.max_ack_delay_ns(&fixture.test_connection)));
}

/// Opens the fixture's pair at the application level, with `sent_at_ns` the instant the tested
/// endpoint last sent an ack-eliciting 1-RTT packet. Test-only.
fn open_application(sent_at_ns: u64) void {
    fixture.open_connection();
    for ([_]*Connection{ &fixture.test_connection, &fixture.peer_connection }) |connection| {
        keys.on_keys_installed(connection, .application, .read);
        keys.on_keys_installed(connection, .application, .write);
        connection.handshake_complete = true;
    }
    fixture.fake = .{};
    fixture.test_connection.recovery.timer.spaces[@intFromEnum(core.Level.application)].last_ack_eliciting_sent_at_ns = sent_at_ns;
    fixture.test_connection.ack_only_since_eliciting = constants.policy.ack_only_packets_before_ping;
}

/// The ack-eliciting 1-RTT packets §13.2.2 acknowledges at once. Test-only.
const packets_before_ack: usize = 2;

/// That many ack-eliciting 1-RTT packets from the peer. Test-only.
fn receive_two() void {
    // Bounded by the count.
    for (0..packets_before_ack) |_| {
        const number = connection_module.space_at(&fixture.peer_connection, .application).next_number() catch unreachable;
        _ = connection_module.space_at(&fixture.test_connection, .application).receive(number, test_now_ns, true, .not_ect);
    }
}

test "RFC 9000 §13.2.4: an endpoint that only acknowledges adds a PING once a round trip has passed" {
    open_application(test_now_ns);
    receive_two();
    const round_trip_ns = fixture.test_connection.recovery.rtt.smoothed_ns;
    const early = (try fixture.build_at_instant(.application, test_now_ns + round_trip_ns - 1)).?;
    try testing.expect(!early.ack_eliciting);

    open_application(test_now_ns);
    receive_two();
    const late = (try fixture.build_at_instant(.application, test_now_ns + round_trip_ns)).?;
    try testing.expect(late.ack_eliciting);
    const report = try frames.process(&fixture.peer_connection, try fixture.walk_back(late), test_now_ns, &recovery_scratch, 0);
    try testing.expectEqual(2, report.frames);

    // An endpoint that has not yet sent enough packets of ACK frames alone adds none: that is
    // the peer answering a PING, and asking for an answer back would never end.
    open_application(test_now_ns);
    fixture.test_connection.ack_only_since_eliciting = constants.policy.ack_only_packets_before_ping - 1;
    receive_two();
    try testing.expect(!(try fixture.build_at_instant(.application, test_now_ns + round_trip_ns)).?.ack_eliciting);

    // An endpoint that has sent nothing ack-eliciting at this level has no round trip to count.
    fixture.open_connection();
    open_application(test_now_ns);
    fixture.test_connection.recovery.timer.spaces[@intFromEnum(core.Level.application)].last_ack_eliciting_sent_at_ns = null;
    receive_two();
    try testing.expect(!(try fixture.build_at_instant(.application, test_now_ns + round_trip_ns)).?.ack_eliciting);
}

test "decision 73: the packets of ACK frames alone are counted, and a PING starts the count again" {
    open_application(test_now_ns);
    fixture.test_connection.ack_only_since_eliciting = 0;
    const at_ns = test_now_ns + fixture.test_connection.recovery.rtt.smoothed_ns;
    // Bounded by the threshold, a named limit.
    for (0..constants.policy.ack_only_packets_before_ping) |_| {
        receive_two();
        try testing.expect(!(try fixture.build_at_instant(.application, at_ns)).?.ack_eliciting);
    }
    receive_two();
    try testing.expect((try fixture.build_at_instant(.application, at_ns)).?.ack_eliciting);
    try testing.expectEqual(0, fixture.test_connection.ack_only_since_eliciting);
}

/// A round trip shorter than max_ack_delay, so a PING could be due while an ACK may still wait.
/// Test-only.
const short_round_trip_ns: u64 = 1_000_000;

test "decision 73: the PING joins an ACK the space has to send, and never forces one out" {
    open_application(test_now_ns);
    fixture.test_connection.recovery.rtt.smoothed_ns = short_round_trip_ns;
    // One in-order ack-eliciting packet, whose ACK may wait for max_ack_delay (§13.2.1).
    const number = try connection_module.space_at(&fixture.peer_connection, .application).next_number();
    _ = connection_module.space_at(&fixture.test_connection, .application).receive(number, test_now_ns, true, .not_ect);
    try testing.expectEqual(null, try fixture.build_at_instant(.application, test_now_ns + short_round_trip_ns));
}
