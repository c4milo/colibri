//! The `done` events a server connection has not reported (decision 103): the requests whose
//! responses were made whole, in the order they were, until `receive` reports each.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");
const event = @import("event.zig");

const Number = event.Number;

pub const Unreported = struct {
    ids: [constants.limits.done_unreported_max]Number = undefined,
    first: usize = 0,
    len: usize = 0,

    /// Queues a `done` event for `id`. A connection holds `done_unreported_max` requests at most,
    /// and `receive` reports every unreported event before it reads another request, so the ring
    /// never fills.
    pub fn push(unreported: *Unreported, id: Number) void {
        assert(id != 0);
        assert(unreported.len < unreported.ids.len);
        unreported.ids[(unreported.first + unreported.len) % unreported.ids.len] = id;
        unreported.len += 1;
    }

    /// The oldest unreported `done` event, which the call takes, or null.
    pub fn take(unreported: *Unreported) ?Number {
        if (unreported.len == 0) return null;
        const id = unreported.ids[unreported.first];
        unreported.first = (unreported.first + 1) % unreported.ids.len;
        unreported.len -= 1;
        return id;
    }

    /// Drops every unreported event: the connection reads and writes nothing again.
    pub fn clear(unreported: *Unreported) void {
        unreported.first = 0;
        unreported.len = 0;
    }
};

const testing = std.testing;

test "decision 103: done events come out in the order the responses were made whole, once each" {
    var unreported: Unreported = .{};
    try testing.expectEqual(null, unreported.take());
    // Past the ring's end and around it.
    for (0..constants.limits.done_unreported_max) |index| unreported.push(index + 1);
    for (0..constants.limits.done_unreported_max) |index| try testing.expectEqual(index + 1, unreported.take().?);
    unreported.push(7);
    unreported.push(9);
    try testing.expectEqual(7, unreported.take().?);
    unreported.clear();
    try testing.expectEqual(null, unreported.take());
}
