//! The round trip of one h2 connection, which the growth of its receive windows reads (decision
//! 179). colibri measures it once, with no frame of its own: its preface carries a SETTINGS frame,
//! which the peer MUST acknowledge (RFC 9113 §6.5.3), and `settings.Pending` keeps the instant it
//! was written. The first acknowledgment sets the round trip from the two instants that the caller
//! passes. colibri reads no clock. A peer that never acknowledges leaves the round trip at 0, which
//! grows nothing, and fails on the SETTINGS deadline anyway.
const std = @import("std");
const assert = std.debug.assert;
const window = @import("../window.zig");

/// What the connection knows of its round trip.
pub const RoundTrip = struct {
    /// The round trip colibri measured, in nanoseconds, or 0 before it has one.
    measured_ns: u64 = 0,
    /// The instant of the last `receive`. Credit that the caller gives back between two calls of
    /// `receive` takes it as its instant (`release_stream`).
    received_at_ns: u64 = 0,

    /// The instant and the round trip a release of credit at `now_ns` reads.
    pub fn timing(round_trip: *const RoundTrip, now_ns: u64) window.Timing {
        return .{ .now_ns = now_ns, .round_trip_ns = round_trip.measured_ns };
    }

    /// Reads the acknowledgment, at `now_ns`, of a SETTINGS frame colibri wrote at `sent_at_ns`.
    /// The first one sets the round trip, at least 1 ns, so a peer that answers within the same
    /// instant still counts as measured. Later ones change nothing: one sample a connection.
    pub fn on_settings_acknowledged(round_trip: *RoundTrip, sent_at_ns: u64, now_ns: u64) void {
        if (round_trip.measured_ns > 0) return;
        round_trip.measured_ns = @max(now_ns -| sent_at_ns, 1);
        assert(round_trip.measured_ns > 0);
    }
};

const testing = std.testing;

test "decision 179: the first SETTINGS acknowledgment sets the round trip from the two instants" {
    var round_trip: RoundTrip = .{};
    try testing.expectEqual(0, round_trip.timing(2_000).round_trip_ns);
    round_trip.on_settings_acknowledged(1_000, 51_000);
    try testing.expectEqual(50_000, round_trip.measured_ns);
    try testing.expectEqual(50_000, round_trip.timing(60_000).round_trip_ns);
    try testing.expectEqual(60_000, round_trip.timing(60_000).now_ns);
    // One sample a connection: a later acknowledgment changes nothing.
    round_trip.on_settings_acknowledged(60_000, 900_000);
    try testing.expectEqual(50_000, round_trip.measured_ns);
}

test "decision 179: an acknowledgment within the instant the SETTINGS went out counts as 1 ns" {
    var round_trip: RoundTrip = .{};
    round_trip.on_settings_acknowledged(7, 7);
    try testing.expectEqual(1, round_trip.measured_ns);
}
