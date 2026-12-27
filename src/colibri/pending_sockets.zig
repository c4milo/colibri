//! The sockets that wait for a step of the driver, and how many of them one turn steps.
//! `server_loop.zig` and `client_tcp.zig` name a socket in `pending` when a completion or the
//! protocol leaves work for it.
//!
//! - On `.private` and `.hosted`, a turn steps each socket until none waits. Nothing else runs on
//!   the thread of `.private`, and a host decides how it uses its own.
//! - On `.attached`, other parts of the program wait for the turn's end, so a turn steps
//!   `sockets_per_turn_max` sockets at most, and each half of it handles `events_per_half_turn_max`
//!   events (decision 205). It goes in rounds: a round holds the sockets that waited when it began,
//!   and one that asks again waits for the next round. So a busy socket at a low index never holds
//!   back the ones after it.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");

/// Whether a turn of an object of the type `State` has a bound, as on `.attached`. An object with none
/// holds no round.
pub fn is_bounded(comptime State: type) bool {
    return @FieldType(State, "round") != void;
}

/// Empties the round. The caller empties `pending`.
pub fn reset(state: anytype) void {
    if (comptime is_bounded(@TypeOf(state.*))) state.round = .initEmpty();
}

/// The steps of one turn at most.
pub fn steps_max(state: anytype) usize {
    if (comptime is_bounded(@TypeOf(state.*))) return constants.limits.sockets_per_turn_max;
    return state.sockets.len * constants.limits.events_per_step_max;
}

/// Starts a half of a turn, which handles `events_per_half_turn_max` events at most where the turn has
/// a bound. The driver counts each event that it handles in `events_left`.
pub fn allow_events(state: anytype) void {
    state.events_left = if (comptime is_bounded(@TypeOf(state.*))) constants.limits.events_per_half_turn_max else std.math.maxInt(usize);
}

/// Takes the next socket to step, or null when none waits.
pub fn next(state: anytype) ?usize {
    if (comptime !is_bounded(@TypeOf(state.*))) return state.pending.toggleFirstSet();
    if (state.round.toggleFirstSet()) |index| return index;
    state.round = state.pending;
    state.pending = .initEmpty();
    return state.round.toggleFirstSet();
}

/// Whether the socket at `index` still waits for a step.
pub fn waits(state: anytype, index: usize) bool {
    if (state.pending.isSet(index)) return true;
    return if (comptime is_bounded(@TypeOf(state.*))) state.round.isSet(index) else false;
}

/// Whether a socket still waits for a step.
pub fn left(state: anytype) bool {
    if (state.pending.count() > 0) return true;
    return if (comptime is_bounded(@TypeOf(state.*))) state.round.count() > 0 else false;
}

const testing = std.testing;

/// The fields this file reads, for an object with a bound and for one with none. Test-only.
fn Waiting(comptime Round: type) type {
    return struct {
        sockets: [sockets]void = @splat({}),
        pending: Bits = .initEmpty(),
        round: Round,
        events_left: usize = 0,
    };
}
const sockets = 3;
const Bits = std.bit_set.IntegerBitSet(sockets);

test "decision 205: a socket that asks again waits until each other one had its step" {
    var state: Waiting(Bits) = .{ .round = .initEmpty() };
    for (0..sockets) |index| state.pending.set(index);
    // Socket 0 always has more work.
    for ([_]usize{ 0, 1, 2, 0 }) |expected| {
        try testing.expectEqual(expected, next(&state).?);
        state.pending.set(0);
        try testing.expect(left(&state));
    }
    state.pending.unset(0);
    try testing.expectEqual(null, next(&state));
    try testing.expect(!left(&state));
}

test "decision 205: only an object on the program's reactor bounds its turn" {
    var bounded: Waiting(Bits) = .{ .round = .initEmpty() };
    try testing.expectEqual(constants.limits.sockets_per_turn_max, steps_max(&bounded));
    allow_events(&bounded);
    try testing.expectEqual(constants.limits.events_per_half_turn_max, bounded.events_left);
    // A round that a turn left is work, so the next turn comes at once.
    bounded.round.set(1);
    try testing.expect(left(&bounded));
    reset(&bounded);
    try testing.expect(!left(&bounded));
    var other: Waiting(void) = .{ .round = {} };
    try testing.expectEqual(sockets * constants.limits.events_per_step_max, steps_max(&other));
    allow_events(&other);
    try testing.expectEqual(std.math.maxInt(usize), other.events_left);
    other.pending.set(2);
    try testing.expectEqual(2, next(&other).?);
    try testing.expect(!left(&other));
}
