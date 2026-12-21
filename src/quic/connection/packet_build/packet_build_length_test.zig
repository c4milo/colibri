//! The tests of the Length field a long header packet carries (RFC 9000 §17.2), in rooms that
//! are a few dozen bytes: what a server's anti-amplification allowance leaves (§8), what a
//! datagram leaves after another packet (§12.2), and what a caller's buffer holds.
//!
//! The fixture is `packet_build_test.zig`'s.
const std = @import("std");
const core = @import("core");
const constants = @import("../../constants.zig");
const frames = @import("../connection_frames.zig");
const connection_recovery = @import("../connection_recovery.zig");
const StreamProvider = @import("../../stream/stream_provider.zig").StreamProvider;
const packet_build = @import("packet_build.zig");
const fixture = @import("packet_build_test.zig");

const testing = std.testing;
const Level = core.Level;

/// Where an ACK frame's packets go while RFC 9002 takes them (decision 59). Test-only.
var recovery_scratch: connection_recovery.Scratch align(@alignOf(connection_recovery.Scratch)) = undefined;
var scratch: packet_build.DefaultScratch align(@alignOf(packet_build.DefaultScratch)) = .{};

/// The rooms the tests build into: from one too small for a long header to one whose Length
/// takes two bytes with any payload. Test-only.
const room_first: usize = 24;
const room_last: usize = 160;
/// The fewest of those rooms that hold a packet of either long header. Test-only.
const rooms_built_min: usize = 120;
/// A CRYPTO frame keeps room for the widest Length of its own (RFC 9000 §19.6). So where that
/// Length takes one byte less, the packet ends one byte before its room does. Test-only.
const frame_slack_max: usize = 1;
/// A long header of the fixture's connection IDs, of four bytes each, less its Length and its
/// number (RFC 9000 §17.2): byte 0, the Version, and each ID with its length byte. Test-only.
const handshake_fixed_len: usize = 1 + @sizeOf(u32) + 1 + fixture_id_len + 1 + fixture_id_len;
const fixture_id_len: usize = 4;
/// RFC 9000 §16: the largest value that a varint of one byte holds. Test-only.
const one_byte_max: usize = 63;
/// A flight shorter than the widest room, and longer than the payload a Length of one byte
/// counts beside a number and a tag. Test-only.
const short_flight_len: usize = 56;
const short_flight: [short_flight_len]u8 = @splat(flight_octet);
const flight_octet: u8 = 0x6d;

fn build_into(level: Level, room_len: usize) packet_build.Error!?packet_build.Built {
    return packet_build.build(
        &fixture.test_connection,
        fixture.round_trip.suite(),
        fixture.fake.provider(),
        StreamProvider.none(),
        level,
        &scratch,
        fixture.datagram[0..room_len],
        fixture.test_now_ns,
    );
}

/// Builds one packet of `flight` at `level` into each room, and has the peer read it back.
fn build_in_each_room(level: Level, flight: []const u8, fills: bool) !usize {
    var built_count: usize = 0;
    for (room_first..room_last + 1) |room_len| {
        fixture.open_connection();
        fixture.fake = .{ .unsent_handshake = flight, .unsent_handshake_level = level };
        const built = build_into(level, room_len) catch |failure| {
            // A room that holds no packet is a refusal, and never a halt.
            try testing.expectEqual(error.NoSpaceLeft, failure);
            continue;
        } orelse continue;
        built_count += 1;
        try testing.expect(built.len <= room_len);
        if (fills) try testing.expect(room_len - built.len <= frame_slack_max);
        // RFC 9000 §17.2: the peer finds the packet's end by its Length, and reads its frame.
        const opened = try fixture.walk_back(built);
        const report = try frames.process(&fixture.peer_connection, opened, fixture.test_now_ns, &recovery_scratch, 0);
        try testing.expectEqual(1, report.frames);
    }
    return built_count;
}

test "RFC 9000 §17.2: a long flight fills each small room, and its Length names the packet's end" {
    // A flight longer than the room: the packet takes the room, less one byte at most.
    for ([_]Level{ .handshake, .initial }) |level| {
        const built = try build_in_each_room(level, &fixture.long_flight, true);
        // The first few rooms hold no header, tag and frame. Each other room holds a packet.
        try testing.expect(built >= rooms_built_min);
    }
}

test "RFC 9000 §17.2: a short flight in each small room carries a Length that its field holds" {
    for ([_]Level{ .handshake, .initial }) |level| {
        const built = try build_in_each_room(level, &short_flight, false);
        try testing.expect(built >= rooms_built_min);
    }
}

test "RFC 9000 §16, §17.2: the Length takes one byte up to the last room whose packet it counts" {
    // The Length counts the number, of one byte here, and each byte after it. So it is the
    // room less the header's other fields and the Length's own byte.
    const widest = handshake_fixed_len + 1 + one_byte_max;
    for ([_]usize{ widest, widest + 1 }) |room_len| {
        fixture.open_connection();
        fixture.fake = .{ .unsent_handshake = &fixture.long_flight, .unsent_handshake_level = .handshake };
        const built = (try build_into(.handshake, room_len)).?;
        try testing.expectEqual(room_len, built.len);
        // RFC 9000 §16: the two high bits of a varint's first byte give its width.
        const length_octet = fixture.datagram[handshake_fixed_len];
        const two_bytes = length_octet >> varint_prefix_shift == 1;
        try testing.expectEqual(room_len > widest, two_bytes);
    }
}

/// RFC 9000 §16: where the two bits of a varint's length sit in its first byte. Test-only.
const varint_prefix_shift: u3 = 6;
