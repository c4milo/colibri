//! colibri's receive side of one flow-control window, connection or stream (RFC 9113 §6.9): the
//! window it advertised to the peer, the bytes received that the application has not yet consumed,
//! and the credit the application freed that colibri has not yet sent back in a WINDOW_UPDATE. The
//! connection owns one for the connection window and one per stream. Split off `window.zig`, which
//! holds the counter, `Window`.
//!
//! The window grows (decision 179). When the freed credit is worth a WINDOW_UPDATE, colibri asks
//! how long ago it last gave credit on this window. Less than `window_tune_round_trips` round
//! trips says the window and not the path limits the transfer, so `size` doubles, up to
//! `window_grown_max`, and the increment carries the growth. Decision 49 rules the same for QUIC.
//! A round trip of 0, before colibri has measured one, grows nothing.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");
const window = @import("window.zig");

const Window = window.Window;

/// The largest window, as the signed quantity the counter holds (RFC 9113 §6.9.1).
const available_max: i64 = constants.protocol.window_max;

/// The instant colibri gives credit back, and the connection's round trip, which the growth reads
/// (decision 179). A round trip of 0 grows nothing.
pub const Timing = struct {
    now_ns: u64,
    round_trip_ns: u64,
};

/// The receive side of one window. Its `size` is at least `window_credit_fraction` bytes, at `init`
/// and after it grows, so the freed credit always reaches the part that makes a WINDOW_UPDATE due.
/// A smaller window could fill without the credit ever reaching it, so no WINDOW_UPDATE would go
/// out and the peer would stall at a zero window, because WINDOW_UPDATE frames are what let a
/// sender resume (§6.9.3).
pub const Receiver = struct {
    /// The space the peer may still fill.
    window: Window,
    /// Bytes received and charged to the window that the application has not yet consumed.
    unreleased: u32,
    /// Bytes the application consumed since the last WINDOW_UPDATE, not yet credited back.
    released: u32,
    /// The window colibri advertises now: the size `init` gave it, doubled each time it grew, up to
    /// `window_grown_max` (decision 179). It is not the initial window a reader of SETTINGS would
    /// expect once it grew.
    size: u32,
    /// The instant colibri last gave credit back on this window, or null before it has.
    credited_at_ns: ?u64,

    /// A receiver whose window holds `initial` bytes and whose application has freed nothing.
    /// `initial` is at least `window_credit_fraction`, as the type's comment explains.
    pub fn init(initial: u32) Receiver {
        assert(initial >= constants.policy.window_credit_fraction);
        assert(initial <= constants.protocol.window_max);
        const receiver: Receiver = .{
            .window = Window.init(initial),
            .unreleased = 0,
            .released = 0,
            .size = initial,
            .credited_at_ns = null,
        };
        assert(receiver.in_range());
        return receiver;
    }

    /// Whether the window is within invariant 15's range and the three counts add up to at most
    /// the window colibri advertises: every byte of it is either still available, held by the
    /// application, or freed and waiting to be credited back. The sum is smaller after a reduction
    /// of the initial window under §6.9.3, which takes from what is available.
    pub fn in_range(receiver: *const Receiver) bool {
        const advertised = @as(i64, receiver.unreleased) + receiver.released +
            receiver.window.available;
        return receiver.window.in_range() and advertised >= 0 and advertised <= receiver.size and
            receiver.size <= available_max;
    }

    /// Charges a DATA payload the peer sent against the window. The connection calls this on the
    /// connection window for every flow-controlled frame, even one in error, unless it treats the
    /// frame as a connection error (RFC 9113 §6.9). `error.Exceeded` means the peer sent past the
    /// limit colibri imposed, which a sender MUST respect (§5.2.1): the connection answers with
    /// FLOW_CONTROL_ERROR (§7). The connection decides one exception: on a stream window
    /// colibri itself reduced, the peer may have sent the data before it processed the SETTINGS
    /// frame, and §6.9.3 lets the connection either keep processing the stream or reset it with
    /// FLOW_CONTROL_ERROR. The window does not move on `error.Exceeded` either way.
    pub fn receive(receiver: *Receiver, len: u32) error{Exceeded}!void {
        assert(receiver.in_range());
        try receiver.window.consume(len);
        receiver.unreleased += len;
        assert(receiver.in_range());
    }

    /// Whether the credit the application freed is worth a WINDOW_UPDATE: one part in
    /// `window_credit_fraction` of the window (RFC 9113 §6.9.1 advises against very small
    /// increments; the fraction is colibri's, decision 179).
    pub fn credit_due(receiver: *const Receiver) bool {
        return receiver.released >= receiver.size / constants.policy.window_credit_fraction;
    }

    /// The application consumed `len` bytes, at most the `unreleased` bytes it was given. The
    /// credit accumulates in `released` until `credit_due`, then goes back into the window with the
    /// growth `tune` gives, and comes back as the increment the connection must send in a
    /// WINDOW_UPDATE. Before that, null.
    pub fn release(receiver: *Receiver, len: u32, timing: Timing) ?u32 {
        assert(receiver.in_range());
        assert(len <= receiver.unreleased);
        receiver.unreleased -= len;
        receiver.released += len;
        if (!receiver.credit_due()) {
            assert(receiver.in_range());
            return null;
        }
        const increment = receiver.released + receiver.tune(timing);
        assert(increment >= 1 and increment <= constants.protocol.window_max);
        // `in_range` held on entry, and the growth went into `size` too, so the credit fits back
        // into the window: no overflow.
        receiver.window.add(increment) catch unreachable;
        receiver.released = 0;
        receiver.credited_at_ns = timing.now_ns;
        assert(receiver.in_range());
        return increment;
    }

    /// Widens the window to `to` bytes, at most `window_grown_max`, and returns the bytes it grew
    /// by, which the connection then has to send the peer in a WINDOW_UPDATE (RFC 9113 §6.9.1,
    /// decision 179 as amended). A window that is already as wide grows by 0.
    pub fn widen(receiver: *Receiver, to: u64) u32 {
        assert(receiver.in_range());
        const target = @min(to, constants.policy.window_grown_max);
        if (target <= receiver.size) return 0;
        const growth: u32 = @intCast(target - receiver.size);
        // `in_range` held, and `size` grows with the credit, so the credit fits: no overflow.
        receiver.window.add(growth) catch unreachable;
        receiver.size = @intCast(target);
        assert(receiver.in_range());
        return growth;
    }

    /// The application consumed `len` bytes, as `release` counts them, but the credit stays in
    /// `released`, whatever its size, until a later `release` gives it back. The connection calls
    /// it when it has no space to queue the WINDOW_UPDATE now.
    pub fn release_later(receiver: *Receiver, len: u32) void {
        assert(receiver.in_range());
        assert(len <= receiver.unreleased);
        receiver.unreleased -= len;
        receiver.released += len;
        assert(receiver.in_range());
    }

    /// Doubles `size`, up to `window_grown_max`, when colibri gives credit back less than
    /// `window_tune_round_trips` round trips after it last did, and returns the bytes it grew by
    /// (decision 179). The peer learns of new credit a round trip after it goes out, so credit
    /// due again inside a few of them says the application drains the window faster than that.
    fn tune(receiver: *Receiver, timing: Timing) u32 {
        const previous_ns = receiver.credited_at_ns orelse return 0;
        // An instant earlier than the last credit measures no interval, so the size stays.
        if (timing.now_ns < previous_ns) return 0;
        if (timing.now_ns - previous_ns >= timing.round_trip_ns *| constants.policy.window_tune_round_trips) return 0;
        const grown = @min(@as(u64, receiver.size) * constants.policy.window_growth, constants.policy.window_grown_max);
        if (grown <= receiver.size) return 0;
        const growth: u32 = @intCast(grown - receiver.size);
        receiver.size = @intCast(grown);
        assert(receiver.size <= constants.policy.window_grown_max);
        return growth;
    }
};

const testing = std.testing;

/// No round trip measured, which grows nothing. Test-only.
const no_round_trip: Timing = .{ .now_ns = 0, .round_trip_ns = 0 };

/// A round trip of 50 ms, and an instant inside two of them and one at two of them. Test-only.
const test_round_trip_ns: u64 = 50_000_000;
const inside_ns: u64 = 10_000_000;
const outside_ns: u64 = constants.policy.window_tune_round_trips * test_round_trip_ns;

/// A receiver of the initial window that has received all of it, and freed its first half at
/// instant 0, which gave credit back once and grew nothing. Test-only.
fn credited_once() !Receiver {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_initial);
    const threshold = constants.policy.window_update_threshold;
    try testing.expectEqual(threshold, receiver.release(threshold, .{ .now_ns = 0, .round_trip_ns = test_round_trip_ns }).?);
    return receiver;
}

test "a receiver charges each DATA payload, and one past the window is Exceeded" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_update_threshold);
    const rest = constants.policy.window_initial - constants.policy.window_update_threshold;
    try testing.expectEqual(rest, receiver.window.available);
    try receiver.receive(rest);
    try testing.expectError(error.Exceeded, receiver.receive(1));
    try testing.expectEqual(0, receiver.window.available);
    try receiver.receive(0);
    try testing.expectEqual(constants.policy.window_initial, receiver.unreleased);
    try testing.expectEqual(0, receiver.released);
}

test "a receive window reduced under RFC 9113 §6.9.3 goes negative and comes back on release" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_initial);
    const reduced = constants.policy.window_update_threshold;
    try receiver.window.adjust(window.initial_window_delta(constants.policy.window_initial, reduced));
    const negative = @as(i64, reduced) - @as(i64, constants.policy.window_initial);
    try testing.expectEqual(negative, receiver.window.available);
    try testing.expect(receiver.in_range());
    try receiver.receive(0);
    try testing.expectError(error.Exceeded, receiver.receive(1));
    try testing.expectEqual(negative, receiver.window.available);
    try testing.expectEqual(constants.policy.window_initial, receiver.release(constants.policy.window_initial, no_round_trip));
    try testing.expectEqual(reduced, receiver.window.available);
    try testing.expectEqual(0, receiver.unreleased);
}

test "released credit below the threshold accumulates and sends no WINDOW_UPDATE" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_update_threshold);
    try testing.expectEqual(null, receiver.release(1, no_round_trip));
    try testing.expectEqual(null, receiver.release(constants.policy.window_update_threshold - 2, no_round_trip));
    try testing.expectEqual(constants.policy.window_update_threshold - 1, receiver.released);
    try testing.expectEqual(1, receiver.unreleased);
    const charged = constants.policy.window_initial - constants.policy.window_update_threshold;
    try testing.expectEqual(charged, receiver.window.available);
}

test "released credit at the threshold goes back into the window and out as a WINDOW_UPDATE" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_update_threshold);
    try testing.expectEqual(null, receiver.release(constants.policy.window_update_threshold - 1, no_round_trip));
    try testing.expectEqual(constants.policy.window_update_threshold, receiver.release(1, no_round_trip));
    try testing.expectEqual(0, receiver.released);
    try testing.expectEqual(0, receiver.unreleased);
    try testing.expectEqual(constants.policy.window_initial, receiver.window.available);
}

test "after a WINDOW_UPDATE the next release starts a new count" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_initial);
    const threshold = constants.policy.window_update_threshold;
    try testing.expectEqual(threshold, receiver.release(threshold, no_round_trip));
    try testing.expectEqual(null, receiver.release(1, no_round_trip));
    try testing.expectEqual(1, receiver.released);
    try testing.expectEqual(constants.policy.window_update_threshold, receiver.window.available);
}

test "a release past the threshold returns all of the credit, not just the threshold" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_initial);
    try testing.expectEqual(constants.policy.window_initial, receiver.release(constants.policy.window_initial, no_round_trip));
    try testing.expectEqual(0, receiver.released);
    try testing.expectEqual(constants.policy.window_initial, receiver.window.available);
}

test "the smallest window the contract admits makes a WINDOW_UPDATE due for each part freed" {
    const smallest = constants.policy.window_credit_fraction;
    var receiver = Receiver.init(smallest);
    try receiver.receive(smallest);
    try testing.expectEqual(0, receiver.window.available);
    const part = smallest / constants.policy.window_credit_fraction;
    try testing.expectEqual(part, receiver.release(part, no_round_trip).?);
    try testing.expectEqual(part, receiver.window.available);
}

test "credit released later stays in released, and the next release gives all of it back" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_update_threshold + 1);
    receiver.release_later(constants.policy.window_update_threshold);
    try testing.expectEqual(constants.policy.window_update_threshold, receiver.released);
    try testing.expectEqual(1, receiver.unreleased);
    try testing.expectEqual(constants.policy.window_update_threshold + 1, receiver.release(1, no_round_trip).?);
    try testing.expectEqual(0, receiver.released);
    try testing.expectEqual(constants.policy.window_initial, receiver.window.available);
}

test "decision 179: credit due again inside two round trips doubles the window, and the increment carries it" {
    var receiver = try credited_once();
    const rest = constants.policy.window_initial - constants.policy.window_update_threshold;
    const increment = receiver.release(rest, .{ .now_ns = inside_ns, .round_trip_ns = test_round_trip_ns }).?;
    const doubled = constants.policy.window_initial * constants.policy.window_growth;
    try testing.expectEqual(rest + (doubled - constants.policy.window_initial), increment);
    try testing.expectEqual(doubled, receiver.size);
    try testing.expectEqual(doubled, receiver.window.available);
    try testing.expectEqual(inside_ns, receiver.credited_at_ns.?);
}

test "decision 179: credit due at two round trips or later leaves the window's size" {
    var receiver = try credited_once();
    const rest = constants.policy.window_initial - constants.policy.window_update_threshold;
    try testing.expectEqual(rest, receiver.release(rest, .{ .now_ns = outside_ns, .round_trip_ns = test_round_trip_ns }).?);
    try testing.expectEqual(constants.policy.window_initial, receiver.size);
    try testing.expectEqual(constants.policy.window_initial, receiver.window.available);
}

test "decision 179: with no round trip measured, or an earlier instant, the window keeps its size" {
    var unmeasured = try credited_once();
    const rest = constants.policy.window_initial - constants.policy.window_update_threshold;
    try testing.expectEqual(rest, unmeasured.release(rest, no_round_trip).?);
    try testing.expectEqual(constants.policy.window_initial, unmeasured.size);
    var earlier = try credited_once();
    earlier.credited_at_ns = inside_ns;
    try testing.expectEqual(rest, earlier.release(rest, .{ .now_ns = 0, .round_trip_ns = test_round_trip_ns }).?);
    try testing.expectEqual(constants.policy.window_initial, earlier.size);
}

test "decision 179: the first credit on a window grows nothing, since no interval is known" {
    var receiver = Receiver.init(constants.policy.window_initial);
    try receiver.receive(constants.policy.window_initial);
    const timing: Timing = .{ .now_ns = inside_ns, .round_trip_ns = test_round_trip_ns };
    try testing.expectEqual(constants.policy.window_initial, receiver.release(constants.policy.window_initial, timing).?);
    try testing.expectEqual(constants.policy.window_initial, receiver.size);
}

test "decision 179: a grown window makes its WINDOW_UPDATE due at half of its own size" {
    var receiver = try credited_once();
    const rest = constants.policy.window_initial - constants.policy.window_update_threshold;
    _ = receiver.release(rest, .{ .now_ns = inside_ns, .round_trip_ns = test_round_trip_ns }).?;
    const half = receiver.size / constants.policy.window_credit_fraction;
    try receiver.receive(half);
    try testing.expectEqual(null, receiver.release(half - 1, no_round_trip));
    try testing.expectEqual(half, receiver.release(1, no_round_trip).?);
}

test "decision 179: a window grows to window_grown_max and no further" {
    var receiver = Receiver.init(constants.policy.window_initial);
    var now_ns: u64 = 0;
    // Each round frees a whole window at once, one nanosecond after the last, so each one grows
    // it. 65,535 bytes reach 16 MiB in nine doublings; the loop runs more to show the cap holds.
    const rounds_max = 12;
    for (0..rounds_max) |_| {
        const size = receiver.size;
        try receiver.receive(size);
        _ = receiver.release(size, .{ .now_ns = now_ns, .round_trip_ns = test_round_trip_ns }).?;
        now_ns += 1;
    }
    try testing.expectEqual(constants.policy.window_grown_max, receiver.size);
    try testing.expectEqual(constants.policy.window_grown_max, receiver.window.available);
}
