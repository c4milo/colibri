//! The flow-control window of RFC 9113 §5.2 and §6.9: a credit counter in bytes, kept once for
//! the connection and once per stream, in each direction (decision 13). The connection owns every
//! window. Nothing in this file depends on streams or frames.
//!
//! `Window` is the counter. On the send side it holds the space the peer advertised: DATA payloads
//! consume it, the peer's WINDOW_UPDATE frames add to it, and a change to the peer's
//! SETTINGS_INITIAL_WINDOW_SIZE adjusts every stream window by the difference (§6.9.2). On the
//! receive side it holds the space colibri advertised, with the roles mirrored. `Receiver`, in
//! `window_receiver.zig`, wraps the receive side, decides when the credit the application freed is
//! worth a WINDOW_UPDATE, and grows the window (decision 179).
//!
//! The counter is signed (invariant 15). A send window goes below zero when a reduction in the
//! peer's SETTINGS_INITIAL_WINDOW_SIZE outruns data already sent (§6.9.2), and a receive window
//! goes below zero for the mirror reason (§6.9.3). Every operation asserts the counter stays in
//! `[-window_max, window_max]`. That assertion checks colibri's own arithmetic: a peer's number is
//! refused with an error before the counter moves, so a failed call changes nothing.
//!
//! Each operation makes one check, then moves the counter:
//!   1. `consume`: the payload fits the space available, or `error.Exceeded` (§6.9.1).
//!   2. `add` and `adjust`: the result is at most `window_max`, or `error.Overflow` (§6.9.1,
//!      §6.9.2).
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");
const window_receiver = @import("window_receiver.zig");

/// The largest window, as the signed quantity the counter holds (RFC 9113 §6.9.1).
const available_max: i64 = constants.protocol.window_max;

/// The floor of invariant 15's range. A window drops by at most the initial window it once held,
/// so it never goes below minus `window_max` (RFC 9113 §6.9.2).
const available_min: i64 = -available_max;

/// One flow-control window, connection or stream, in one direction: the credit a sender may still
/// spend on DATA payloads (RFC 9113 §6.9.1). On the send side the peer advertised it; on the
/// receive side colibri did, and `Receiver` wraps it.
pub const Window = struct {
    /// Bytes the sender may still send. Negative after a reduction of the initial window that
    /// outran data already sent (RFC 9113 §6.9.2).
    available: i64,

    /// A window holding `initial` bytes of credit. `initial` is at most `window_max`: the
    /// settings codec refuses a larger SETTINGS_INITIAL_WINDOW_SIZE (RFC 9113 §6.5.2) before a
    /// window is made from it.
    pub fn init(initial: u32) Window {
        assert(initial <= constants.protocol.window_max);
        const window: Window = .{ .available = initial };
        assert(window.in_range());
        return window;
    }

    /// Whether `available` is within invariant 15's range.
    pub fn in_range(window: *const Window) bool {
        return window.available >= available_min and window.available <= available_max;
    }

    /// The bytes a flow-controlled frame may carry now: `available`, or 0 while the window is not
    /// positive.
    pub fn sendable(window: *const Window) u32 {
        assert(window.in_range());
        // RFC 9113 §6.9.2: a sender MUST NOT send new flow-controlled frames until the window
        // becomes positive.
        if (window.available <= 0) return 0;
        return @intCast(window.available);
    }

    /// Subtracts a flow-controlled payload of `len` bytes. On the send side colibri calls this
    /// before sending, and `error.Exceeded` means the frame waits (RFC 9113 §6.9.1). On the
    /// receive side `Receiver.receive` calls it and names what `error.Exceeded` means there.
    ///
    /// An empty payload always fits, even on a negative window: an empty DATA frame carrying
    /// END_STREAM may be sent with no space available (§6.9.1). Without END_STREAM, an empty DATA
    /// frame on a window that is not positive is a new flow-controlled frame §6.9.2 forbids, and
    /// the connection refuses it, because this function does not see the flag.
    pub fn consume(window: *Window, len: u32) error{Exceeded}!void {
        assert(window.in_range());
        // RFC 9113 §6.9.1: the sender MUST NOT send a flow-controlled frame with a length that
        // exceeds the space available in either of the flow-control windows.
        if (len > window.sendable()) return error.Exceeded;
        window.available -= len;
        assert(len == 0 or window.available >= 0);
        assert(window.in_range());
    }

    /// Adds the increment of a WINDOW_UPDATE frame (RFC 9113 §6.9). The frame codec refuses an
    /// increment of 0 and masks the reserved bit before it gets here, so `increment` is in the
    /// legal range 1 to `window_max` (§6.9). `error.Overflow` means the increment pushed the
    /// window past `window_max`, and colibri terminates the stream with RST_STREAM or the
    /// connection with GOAWAY, either carrying FLOW_CONTROL_ERROR (§6.9.1).
    pub fn add(window: *Window, increment: u32) error{Overflow}!void {
        assert(window.in_range());
        assert(increment >= 1 and increment <= constants.protocol.window_max);
        // RFC 9113 §6.9.1: a sender MUST NOT allow a flow-control window to exceed 2^31-1 bytes.
        if (window.available + increment > available_max) return error.Overflow;
        window.available += increment;
        assert(window.in_range());
    }

    /// Adds the difference a change to SETTINGS_INITIAL_WINDOW_SIZE makes, from
    /// `initial_window_delta`, to one stream window (RFC 9113 §6.9.2). The window may end below
    /// zero. `error.Overflow` means the change pushed the window past `window_max`, a connection
    /// error of FLOW_CONTROL_ERROR (§6.9.2).
    pub fn adjust(window: *Window, delta: i64) error{Overflow}!void {
        assert(window.in_range());
        assert(delta >= available_min and delta <= available_max);
        // RFC 9113 §6.9.2: a change to SETTINGS_INITIAL_WINDOW_SIZE that causes any flow-control
        // window to exceed the maximum size is a connection error of type FLOW_CONTROL_ERROR.
        if (window.available + delta > available_max) return error.Overflow;
        window.available += delta;
        assert(window.in_range());
    }
};

/// The amount RFC 9113 §6.9.2 adds to every stream window when SETTINGS_INITIAL_WINDOW_SIZE
/// changes from `old` to `new`: `new - old`, negative when the window shrank. Both values are at
/// most `window_max`, which the settings codec checks (§6.5.2).
pub fn initial_window_delta(old: u32, new: u32) i64 {
    assert(old <= constants.protocol.window_max and new <= constants.protocol.window_max);
    const delta = @as(i64, new) - @as(i64, old);
    assert(delta >= available_min and delta <= available_max);
    return delta;
}

/// colibri's receive side of one window, which grows (decision 179), and the instant and round
/// trip its growth reads. `window_receiver.zig` holds them.
pub const Receiver = window_receiver.Receiver;
pub const Timing = window_receiver.Timing;

// Tests.

const testing = std.testing;

test "a window consumes down to zero, and one octet more is Exceeded" {
    var window = Window.init(10);
    try window.consume(4);
    try window.consume(6);
    try testing.expectEqual(0, window.available);
    try testing.expectEqual(0, window.sendable());
    try testing.expectError(error.Exceeded, window.consume(1));
    try testing.expectEqual(0, window.available);
}

test "a payload longer than the space available is Exceeded and the window does not move" {
    var window = Window.init(constants.policy.window_initial);
    try testing.expectEqual(constants.policy.window_initial, window.sendable());
    try testing.expectError(error.Exceeded, window.consume(constants.policy.window_initial + 1));
    try testing.expectEqual(constants.policy.window_initial, window.available);
}

test "a WINDOW_UPDATE may fill the window to exactly window_max" {
    var window = Window.init(1);
    try window.add(constants.protocol.window_max - 1);
    try testing.expectEqual(constants.protocol.window_max, window.available);
    try testing.expectEqual(constants.protocol.window_max, window.sendable());
}

test "a WINDOW_UPDATE that would exceed window_max is Overflow and the window does not move" {
    var window = Window.init(2);
    try testing.expectError(error.Overflow, window.add(constants.protocol.window_max - 1));
    try testing.expectEqual(2, window.available);
    var full = Window.init(constants.protocol.window_max);
    try testing.expectError(error.Overflow, full.add(1));
    try testing.expectEqual(constants.protocol.window_max, full.available);
}

test "RFC 9113 §6.9.2's example: 60 KB sent, then an initial window of 16 KB, leaves -44 KB" {
    var window = Window.init(constants.protocol.initial_window_size_initial);
    try window.consume(60 * 1024);
    try window.adjust(initial_window_delta(constants.protocol.initial_window_size_initial, 16 * 1024));
    try testing.expectEqual(-44 * 1024, window.available);
    try testing.expectEqual(0, window.sendable());
    try testing.expectError(error.Exceeded, window.consume(1));
    try testing.expectEqual(-44 * 1024, window.available);
}

test "a negative window takes an empty payload, which an empty DATA frame with END_STREAM carries" {
    var window = Window.init(0);
    try window.adjust(-1);
    try window.consume(0);
    try testing.expectEqual(-1, window.available);
}

test "WINDOW_UPDATE frames bring a negative window back above zero, and sending resumes" {
    var window = Window.init(100);
    try window.consume(100);
    try window.adjust(-50);
    try testing.expectEqual(-50, window.available);
    try testing.expectEqual(0, window.sendable());
    try window.add(50);
    try testing.expectEqual(0, window.available);
    try testing.expectEqual(0, window.sendable());
    try window.add(30);
    try testing.expectEqual(30, window.sendable());
    try window.consume(30);
    try testing.expectEqual(0, window.available);
}

test "the largest window fully sent, then an initial window of 0, reaches the floor -window_max" {
    var window = Window.init(constants.protocol.window_max);
    try window.consume(constants.protocol.window_max);
    try window.adjust(initial_window_delta(constants.protocol.window_max, 0));
    try testing.expectEqual(-@as(i64, constants.protocol.window_max), window.available);
    try testing.expect(window.in_range());
    try testing.expectEqual(0, window.sendable());
    try window.add(constants.protocol.window_max);
    try testing.expectEqual(0, window.available);
}

test "a settings change past window_max is Overflow and the window does not move" {
    var window = Window.init(constants.policy.window_initial);
    try testing.expectError(error.Overflow, window.adjust(constants.protocol.window_max));
    try testing.expectEqual(constants.policy.window_initial, window.available);
    try window.adjust(initial_window_delta(constants.policy.window_initial, constants.protocol.window_max));
    try testing.expectEqual(constants.protocol.window_max, window.available);
    try testing.expectError(error.Overflow, window.adjust(1));
    try testing.expectEqual(constants.protocol.window_max, window.available);
}

test "the initial-window delta is the new value minus the old, in both directions" {
    try testing.expectEqual(-49_151, initial_window_delta(65_535, 16_384));
    try testing.expectEqual(49_151, initial_window_delta(16_384, 65_535));
    try testing.expectEqual(0, initial_window_delta(65_535, 65_535));
    const largest_drop = -@as(i64, constants.protocol.window_max);
    try testing.expectEqual(largest_drop, initial_window_delta(constants.protocol.window_max, 0));
}
