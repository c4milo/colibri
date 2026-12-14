//! The slots of the peer's QUIC stream table that the driver of the h3 hostile check keeps for
//! colibri's streams (`h3_hostile_world.zig`, design §8 step 118).
//!
//! `quic` holds the streams of each type in one table of `streams_per_connection_max` slots, and
//! keeps no slot for a stream that its peer may open. A stream count that an endpoint advertises
//! (RFC 9000 §4.6) is a promise of the caller of `quic`: `quic` closes the connection with
//! INTERNAL_ERROR when a stream under that count finds no slot. The driver is the caller of the
//! peer's `quic`. So it opens a stream of the peer only while the table keeps a slot for each
//! stream that colibri's h3 may still open.
const std = @import("std");
const quic = @import("quic");

const Role = quic.connection.Role;

/// The streams of one kind that colibri may still open on the peer's `quic`. `count` is the
/// peer's count of that kind, a `flow.Receiver` of `quic`. A stream of colibri's that closed
/// gives its count back in a MAX_STREAMS frame (decision 130), and the peer owes its slot from
/// the close, before the frame goes. So this is the window, less the streams that are open, and
/// never `count.limit - count.used`, which leaves the closed streams out until the frame goes.
pub fn still_owed(count: anytype) u64 {
    return count.consumed + count.window - count.used;
}

/// How many more streams colibri's h3 may open on the peer's `quic`. `unidirectional` and
/// `bidirectional` are what `still_owed` gives for each kind. A server's h3 opens no
/// bidirectional stream (RFC 9114 §6.1), so the peer keeps no slot for one.
pub fn promised(colibri: Role, unidirectional: u64, bidirectional: u64) u64 {
    return switch (colibri) {
        .client => unidirectional + bidirectional,
        .server => unidirectional,
    };
}

/// Whether a table of `held` streams takes one more stream of the peer's own and still keeps a
/// slot for each of the `promised_count` streams.
pub fn spare(held: u64, promised_count: u64) bool {
    return held + promised_count < quic.constants.limits.streams_per_connection_max;
}

const testing = std.testing;

/// The counts the tests pass. Test-only.
const test_unidirectional: u64 = 3;
const test_bidirectional: u64 = 100;
const test_window: u64 = 8;

test "decision 130: the peer owes a closed stream's slot before its MAX_STREAMS frame goes" {
    // The peer advertised 8 streams. colibri opened 3, and one of them closed. No MAX_STREAMS
    // frame went, so the limit is still 8, and colibri may open 6 more in the end.
    const count = .{ .limit = test_window, .window = test_window, .consumed = 1, .used = test_unidirectional };
    try testing.expectEqual(test_window - test_unidirectional + 1, still_owed(count));
    // With no stream closed, it is the count less the streams that are open.
    const untouched = .{ .limit = test_window, .window = test_window, .consumed = 0, .used = test_unidirectional };
    try testing.expectEqual(test_window - test_unidirectional, still_owed(untouched));
}

test "h3 hostile check: the peer's table keeps a slot for each stream colibri may still open" {
    const slots: u64 = quic.constants.limits.streams_per_connection_max;
    // The last slot beyond the promised ones takes the peer's stream, and a promised slot does
    // not.
    try testing.expect(spare(slots - test_unidirectional - 1, test_unidirectional));
    try testing.expect(!spare(slots - test_unidirectional, test_unidirectional));
    try testing.expect(spare(0, slots - 1));
    try testing.expect(!spare(0, slots));
    try testing.expect(spare(slots - 1, 0));
    try testing.expect(!spare(slots, 0));
}

test "RFC 9114 §6.1: the peer keeps a slot for a bidirectional stream of a client's h3 alone" {
    const both = test_unidirectional + test_bidirectional;
    try testing.expectEqual(both, promised(.client, test_unidirectional, test_bidirectional));
    try testing.expectEqual(test_unidirectional, promised(.server, test_unidirectional, test_bidirectional));
}
