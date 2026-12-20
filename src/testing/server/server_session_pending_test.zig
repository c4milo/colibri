//! The tests of the order in which a worker takes a session's pending entries (design §8 step
//! 137). They read the set of pending entries alone, so no engine starts.
const std = @import("std");
const session_module = @import("server_session.zig");

const testing = std.testing;

/// A session of four entries, whose engine the tests never start.
const Session = session_module.Session(entries);
const entries = 4;

var test_session: Session align(@alignOf(Session)) = undefined;

test "a worker takes the pending entry at its start or after it, and else the first" {
    test_session.pending = .initEmpty();
    test_session.mark(0);
    test_session.mark(2);
    // From entry 1, entry 2 comes first, and entry 0 after the set wraps.
    try testing.expectEqual(@as(?usize, 2), test_session.next_pending_from(1));
    try testing.expectEqual(@as(?usize, 0), test_session.next_pending_from(3));
    try testing.expectEqual(null, test_session.next_pending_from(1));
}

test "a worker that starts at an entry takes that entry first" {
    test_session.pending = .initEmpty();
    test_session.mark(1);
    test_session.mark(3);
    try testing.expectEqual(@as(?usize, 3), test_session.next_pending_from(3));
    try testing.expectEqual(@as(?usize, 1), test_session.next_pending_from(0));
    try testing.expectEqual(null, test_session.next_pending_from(0));
}
