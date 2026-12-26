//! Flow control (RFC 9000 §4.1) and stream concurrency (§4.6). Part of design §8 step 9c.
//!
//! Both are the same shape: a limit the peer advertises, a total this endpoint has used against
//! it, and a rule that a larger limit replaces a smaller one while a smaller one is ignored.
//! §4.1 states that for data — "Once a receiver advertises a limit for the connection or a
//! stream, it is not an error to advertise a smaller limit, but the smaller limit has no effect"
//! — and §4.6 states the same for streams. So one type serves the sending side of all four
//! counters a connection has: its own data, each stream's data, and the two stream counts.
//!
//! The receiving side is the other half of each pair and is a different question, because a peer
//! that passes a limit is an error rather than a wait: §4.1 makes it FLOW_CONTROL_ERROR and §4.6
//! makes it STREAM_LIMIT_ERROR. `Receiver` answers that, and says when it is worth telling the
//! peer about more capacity.
//!
//! A receiver's window grows ([decision 49](../../docs/decisions.md)). A window that never
//! grows caps one stream at `window / round trip` whatever the path can carry, because a sender
//! that fills it waits a round trip to learn of more credit. So when credit goes out, the
//! receiver asks how long since it last sent some: less than a few round trips means the
//! application drained the window faster than the peer could learn of new capacity, and the window
//! doubles, up to a cap.
//!
//! Nothing here reads a clock or holds a byte. The instant and the round trip are parameters,
//! because colibri reads no clock (design §4.2) and RFC 9002 computes the round trip in step 10.
//! A sender asks how much it may send and a receiver says whether what arrived was permitted;
//! the buffering is the caller's.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");
const error_code = @import("error_code.zig");

/// What this endpoint may send against a limit the peer set (RFC 9000 §4.1, §4.6).
pub const Sender = struct {
    /// The largest total the peer has permitted.
    limit: u64,
    /// The total already spent against it: bytes for data, streams opened for a count.
    used: u64,
    /// The limit this endpoint last told the peer it was blocked at, so the frame RFC 9000 §4.1
    /// and §4.6 ask for goes out once per limit and not once per attempt. A limit only rises,
    /// so a raise needs no clearing here: the next one reached is a value never reported.
    blocked_reported_at: ?u64,

    pub fn init(limit: u64) Sender {
        return .{ .limit = limit, .used = 0, .blocked_reported_at = null };
    }

    /// Raises the limit. RFC 9000 §4.1, §4.6: a frame that does not increase the limit MUST be
    /// ignored, so a smaller value returns false and changes nothing.
    pub fn raise(sender: *Sender, limit: u64) bool {
        if (limit <= sender.limit) return false;
        sender.limit = limit;
        return true;
    }

    /// What is left before the limit (RFC 9000 §4.1).
    pub fn available(sender: *const Sender) u64 {
        assert(sender.used <= sender.limit);
        return sender.limit - sender.used;
    }

    pub fn is_blocked(sender: *const Sender) bool {
        return sender.available() == 0;
    }

    /// Spends `amount` against the limit. RFC 9000 §4.1: a sender MUST NOT send data in excess
    /// of either limit, so a caller asks `available` first and this asserts what it was told.
    pub fn spend(sender: *Sender, amount: u64) void {
        assert(amount <= sender.available());
        sender.used += amount;
    }

    /// The limit to name in a STREAM_DATA_BLOCKED, DATA_BLOCKED or STREAMS_BLOCKED frame, or
    /// null when none is due. RFC 9000 §4.1: a sender SHOULD send one to say it has data to
    /// write and is blocked; §4.6 asks the same of stream counts. One per limit is enough,
    /// because a peer that raises the limit learns nothing from a second.
    pub fn blocked_frame_limit(sender: *Sender) ?u64 {
        if (!sender.is_blocked()) return null;
        if (sender.blocked_reported_at) |reported| {
            if (reported == sender.limit) return null;
        }
        sender.blocked_reported_at = sender.limit;
        return sender.limit;
    }
};

/// Why a peer's use of a limit was refused.
pub const Error = error{
    /// RFC 9000 §4.1: the sender violated the advertised connection or stream data limit, which
    /// a receiver MUST close the connection for.
    FlowControlExceeded,
    /// RFC 9000 §4.6: a stream ID past the limit this endpoint advertised.
    StreamLimitExceeded,
};

/// RFC 9000 §20.1: the code each refusal closes the connection with.
pub fn connection_error_code(failure: Error) u64 {
    return switch (failure) {
        error.FlowControlExceeded => error_code.flow_control_error,
        error.StreamLimitExceeded => error_code.stream_limit_error,
    };
}

/// What a peer may send against a limit this endpoint set (RFC 9000 §4.1, §4.6).
pub const Receiver = struct {
    /// The largest total this endpoint has advertised.
    limit: u64,
    /// The largest total the peer has reached, which for data is one past its highest offset
    /// (§4.5) and for streams is the count it has opened.
    used: u64,
    /// The part of `used` the application has taken, which is what the next limit is measured
    /// from: §4.1 says a receiver could determine the offset to advertise from the data
    /// consumed.
    consumed: u64,
    /// How far ahead of what was consumed this endpoint keeps the limit. It grows, so it is not
    /// the transport parameter a reader might expect (decision 49).
    window: u64,
    /// The largest the window grows to, which is what bounds the memory a connection commits
    /// (decision 35).
    window_max: u64,
    /// The instant credit last went out, or null before any has.
    credited_at_ns: ?u64,

    pub fn init(window: u64, window_max: u64) Receiver {
        assert(window > 0 and window_max >= window);
        return .{
            .limit = window,
            .used = 0,
            .consumed = 0,
            .window = window,
            .window_max = window_max,
            .credited_at_ns = null,
        };
    }

    /// A receiver that admits nothing. RFC 9000 §18.2 says of the stream data limits that a
    /// parameter "absent or zero" means the peer may send none, which `init` cannot express: a
    /// window of zero would leave nothing for decision 49 to grow and its assertion refuses one.
    /// This is that state named, so a legal zero limit needs no weakening of the assertion.
    pub fn none() Receiver {
        return .{
            .limit = 0,
            .used = 0,
            .consumed = 0,
            .window = 0,
            .window_max = 0,
            .credited_at_ns = null,
        };
    }

    /// Takes a peer's use of the limit: an offset one past its data for §4.1, or a count for
    /// §4.6. It is a high-water mark, so a retransmission that reaches less far is no error.
    pub fn use(receiver: *Receiver, reached: u64, failure: Error) Error!void {
        // RFC 9000 §4.1, §4.6: passing the limit this endpoint advertised ends the connection.
        if (reached > receiver.limit) return failure;
        receiver.used = @max(receiver.used, reached);
    }

    /// Records what the application took, which is what new credit is measured from (§4.1).
    pub fn consume(receiver: *Receiver, amount: u64) void {
        assert(receiver.consumed + amount <= receiver.used);
        receiver.consumed += amount;
    }

    /// The limit to advertise in a MAX_DATA, MAX_STREAM_DATA or MAX_STREAMS frame, or null when
    /// it is not worth one. RFC 9000 §4.2 leaves the timing to the implementation; colibri
    /// sends when the peer has used enough of its window that a round trip of silence would
    /// block it, which is `window / flow_credit_fraction`, and grows the window first when the
    /// window is what held the transfer back (decision 49).
    ///
    /// `round_trip_ns` is the connection's current estimate, which RFC 9002 computes in step 10.
    /// A caller with none passes 0, which grows nothing: every interval is then at least as long
    /// as the test, so the window stays where it started.
    pub fn credit_frame_limit(receiver: *Receiver, now_ns: u64, round_trip_ns: u64) ?u64 {
        return receiver.credit_frame_limit_below(now_ns, round_trip_ns, 0);
    }

    /// `credit_frame_limit`, with one more reason for a frame: the credit left to the peer is
    /// below `credit_floor` (`credit_due_below`). The new limit is the same, what was consumed
    /// plus the window, so it never passes what the receiver holds.
    pub fn credit_frame_limit_below(receiver: *Receiver, now_ns: u64, round_trip_ns: u64, credit_floor: u64) ?u64 {
        if (!receiver.credit_due_below(credit_floor)) return null;
        receiver.tune(now_ns, round_trip_ns);
        return receiver.advance(now_ns);
    }

    /// The limit to advertise in a MAX_STREAMS frame, or null when no stream closed since the last
    /// one. A stream count never grows, and it has credit to send as each stream the peer opened
    /// closes. §4.6: "Implementations might choose to increase limits as streams are closed, to
    /// keep the number of streams available to peers roughly consistent." A peer whose streams all
    /// wait for credit then waits one round trip, not for half the count (decision 130).
    pub fn count_frame_limit(receiver: *Receiver, now_ns: u64) ?u64 {
        if (!receiver.count_credit_due()) return null;
        return receiver.advance(now_ns);
    }

    /// Whether a stream the peer opened closed since the limit last rose (decision 130).
    pub fn count_credit_due(receiver: *const Receiver) bool {
        return receiver.consumed + receiver.window > receiver.limit;
    }

    /// Whether a MAX_STREAMS frame is due and the peer holds `window / flow_credit_fraction` of
    /// its stream count unused, or less. Such a frame goes out at once, in a packet of its own when
    /// no other packet goes. One due while the peer holds more waits for a packet that goes out
    /// for another reason, since a packet of it alone costs that packet and the peer's
    /// acknowledgment of it (decision 130 as amended, https://github.com/c4milo/colibri/issues/139).
    /// RFC 9000 §4.6 leaves to the receiver "when and how many streams should be advertised".
    pub fn count_credit_low(receiver: *const Receiver) bool {
        return receiver.count_credit_due() and
            receiver.available() <= receiver.window / constants.policy.flow_credit_fraction;
    }

    fn advance(receiver: *Receiver, now_ns: u64) u64 {
        receiver.credited_at_ns = now_ns;
        receiver.limit = receiver.consumed + receiver.window;
        return receiver.limit;
    }

    /// Whether new credit is worth a frame, which `credit_frame_limit` then gives: the peer has
    /// used `window / flow_credit_fraction` of its window. It changes nothing, so a caller may ask
    /// at any time whether credit waits to be sent.
    pub fn credit_due(receiver: *const Receiver) bool {
        return receiver.credit_due_below(0);
    }

    /// `credit_due`, or the credit left to the peer is below `credit_floor` and the
    /// application consumed at least one byte since the limit last rose (decision 49 as
    /// amended). RFC 9000 §4.2 leaves the timing to the receiver, and a connection whose held
    /// stream keeps bytes in the pool gives the other streams credit this way.
    pub fn credit_due_below(receiver: *const Receiver, credit_floor: u64) bool {
        const gain = receiver.consumed + receiver.window - receiver.limit;
        // RFC 9000 §4.1: a limit that does not rise "has no effect", so it is never worth a frame.
        // A window of 0 or 1 makes the fraction below 0, which alone would offer one every call.
        if (gain == 0) return false;
        // RFC 9000 §4.2: "Implementations decide when and how much credit to advertise". Below
        // the floor, a held stream keeps the peer's credit, so the other streams get it now.
        if (receiver.available() < credit_floor) return true;
        return gain >= receiver.window / constants.policy.flow_credit_fraction;
    }

    /// Grows the window when this endpoint is crediting faster than the peer can learn of it,
    /// which means the window and not the path is what limits the transfer (decision 49).
    fn tune(receiver: *Receiver, now_ns: u64, round_trip_ns: u64) void {
        const previous_ns = receiver.credited_at_ns orelse return;
        assert(now_ns >= previous_ns);
        // The peer learns of new credit a round trip after it goes out, so crediting again
        // inside a few of them says the application is draining faster than that.
        if (now_ns - previous_ns >= round_trip_ns *| constants.policy.flow_tune_round_trips) return;
        receiver.window = @min(receiver.window *| constants.policy.flow_window_growth, receiver.window_max);
    }

    /// What the peer may still send before it is blocked.
    pub fn available(receiver: *const Receiver) u64 {
        assert(receiver.used <= receiver.limit);
        return receiver.limit - receiver.used;
    }
};

const testing = std.testing;

/// A window the tests measure credit against, and a fraction of it. Test-only.
const test_window = 1000;
const half_window = test_window / constants.policy.flow_credit_fraction;
/// The cap a tuned window grows to, and a round trip to measure against. Test-only.
const test_window_doublings = 3;
const test_window_max = (1 << test_window_doublings) * test_window;
const test_round_trip_ns = 50_000_000;

test "§4.1: a sender spends against the limit and is blocked at it" {
    var sender = Sender.init(test_window);
    try testing.expectEqual(test_window, sender.available());
    try testing.expect(!sender.is_blocked());
    sender.spend(600);
    try testing.expectEqual(400, sender.available());
    sender.spend(400);
    try testing.expect(sender.is_blocked());
    try testing.expectEqual(0, sender.available());
}

test "§4.1, §4.6: a larger limit takes effect and a smaller one is ignored" {
    var sender = Sender.init(test_window);
    sender.spend(test_window);
    // RFC 9000 §4.1: a frame that does not increase the limit MUST be ignored.
    try testing.expect(!sender.raise(test_window));
    try testing.expect(!sender.raise(test_window - 1));
    try testing.expectEqual(0, sender.available());
    try testing.expect(sender.raise(test_window + 500));
    try testing.expectEqual(500, sender.available());
    try testing.expect(!sender.is_blocked());
}

test "§4.1: a blocked sender says so once per limit" {
    var sender = Sender.init(test_window);
    // RFC 9000 §4.1: the frame says the sender has data to write and is blocked, so it is due
    // only once it actually is.
    try testing.expectEqual(null, sender.blocked_frame_limit());
    sender.spend(test_window);
    try testing.expectEqual(test_window, sender.blocked_frame_limit().?);
    // A second attempt at the same limit tells the peer nothing it does not know.
    try testing.expectEqual(null, sender.blocked_frame_limit());
    // A raised limit that is reached again is worth a new frame.
    try testing.expect(sender.raise(test_window + 100));
    try testing.expectEqual(null, sender.blocked_frame_limit());
    sender.spend(100);
    try testing.expectEqual(test_window + 100, sender.blocked_frame_limit().?);
    try testing.expectEqual(null, sender.blocked_frame_limit());
}

test "§4.1: a peer that passes the limit ends the connection, and one that does not may retry" {
    var receiver = Receiver.init(test_window, test_window_max);
    try receiver.use(400, error.FlowControlExceeded);
    // A retransmission reaching less far is no error and lowers no mark.
    try receiver.use(100, error.FlowControlExceeded);
    try testing.expectEqual(400, receiver.used);
    try receiver.use(test_window, error.FlowControlExceeded);
    try testing.expectEqual(0, receiver.available());
    // RFC 9000 §4.1: one byte past the advertised limit is FLOW_CONTROL_ERROR.
    try testing.expectError(error.FlowControlExceeded, receiver.use(test_window + 1, error.FlowControlExceeded));
    // RFC 9000 §4.6 uses the same counter and its own code.
    var streams = Receiver.init(3, 3);
    try streams.use(3, error.StreamLimitExceeded);
    try testing.expectError(error.StreamLimitExceeded, streams.use(4, error.StreamLimitExceeded));
    // RFC 9000 §20.1: FLOW_CONTROL_ERROR is 0x03 and STREAM_LIMIT_ERROR is 0x04.
    try testing.expectEqual(0x03, connection_error_code(error.FlowControlExceeded));
    try testing.expectEqual(0x04, connection_error_code(error.StreamLimitExceeded));
}

test "decision 49 as amended: credit left below the floor is worth a frame once one octet is consumed" {
    var receiver = Receiver.init(test_window, test_window_max);
    const credit_floor = half_window;
    // The peer leaves less than the floor of its credit, and the application read nothing.
    try receiver.use(test_window - credit_floor + 1, error.FlowControlExceeded);
    try testing.expect(!receiver.credit_due_below(credit_floor));
    try testing.expectEqual(null, receiver.credit_frame_limit_below(0, 0, credit_floor));
    // One byte read is far less than the fraction, and below the floor it is worth a frame.
    receiver.consume(1);
    try testing.expect(!receiver.credit_due());
    try testing.expectEqual(test_window + 1, receiver.credit_frame_limit_below(0, 0, credit_floor).?);
    // The credit left is at the floor now, so the next byte waits for the fraction.
    receiver.consume(1);
    try testing.expect(!receiver.credit_due_below(credit_floor));
}

test "§4.1, §4.2: credit follows what the application took, not what arrived" {
    var receiver = Receiver.init(test_window, test_window_max);
    try receiver.use(test_window, error.FlowControlExceeded);
    // Everything arrived but nothing was read, so there is no more capacity to offer.
    try testing.expectEqual(null, receiver.credit_frame_limit(0, 0));
    // Reading less than the fraction is not yet worth a frame.
    receiver.consume(half_window - 1);
    try testing.expect(!receiver.credit_due());
    try testing.expectEqual(null, receiver.credit_frame_limit(0, 0));
    receiver.consume(1);
    try testing.expect(receiver.credit_due());
    try testing.expectEqual(test_window + half_window, receiver.credit_frame_limit(0, 0).?);
    // The limit moved, so the same read is not offered twice.
    try testing.expect(!receiver.credit_due());
    try testing.expectEqual(null, receiver.credit_frame_limit(0, 0));
    try testing.expectEqual(half_window, receiver.available());
}

test "§4.6, decision 130: a stream count has credit to send as each stream closes" {
    const count = 32;
    var streams = Receiver.init(count, count);
    try streams.use(count, error.StreamLimitExceeded);
    try testing.expect(!streams.count_credit_due());
    try testing.expectEqual(null, streams.count_frame_limit(0));
    streams.consume(1);
    try testing.expect(streams.count_credit_due());
    try testing.expectEqual(count + 1, streams.count_frame_limit(0).?);
    try testing.expect(!streams.count_credit_due());
    try testing.expectEqual(null, streams.count_frame_limit(0));
    // Data of the same window still waits for half of it.
    streams.consume(1);
    try testing.expect(!streams.credit_due());
}

test "decision 130 as amended: a due stream count is low once the peer holds half its count or less" {
    const count = 32;
    var streams = Receiver.init(count, count);
    // The peer opened 16 of 32 streams and holds 16 unused, half the count.
    try streams.use(count / 2, error.StreamLimitExceeded);
    try testing.expect(!streams.count_credit_low());
    streams.consume(1);
    try testing.expect(streams.count_credit_due());
    try testing.expect(streams.count_credit_low());
    // One more unused stream: the frame is due, and waits for a packet that goes anyway.
    var more = Receiver.init(count, count);
    try more.use(count / 2 - 1, error.StreamLimitExceeded);
    more.consume(1);
    try testing.expect(more.count_credit_due());
    try testing.expect(!more.count_credit_low());
}

test "§4.1: a limit that would not rise is never offered, whatever the window" {
    // A window of one makes the fraction zero, which is where offering every call would start.
    var single = Receiver.init(1, 1);
    try testing.expectEqual(null, single.credit_frame_limit(0, 0));
    try single.use(1, error.StreamLimitExceeded);
    single.consume(1);
    try testing.expectEqual(2, single.credit_frame_limit(0, 0).?);
    try testing.expectEqual(null, single.credit_frame_limit(0, 0));
    // A receiver that admits nothing never offers anything.
    var none = Receiver.none();
    try testing.expectEqual(null, none.credit_frame_limit(0, 0));
}

test "§4.1: the window is what the limit stays ahead of, however much was read at once" {
    var receiver = Receiver.init(test_window, test_window_max);
    try receiver.use(test_window, error.FlowControlExceeded);
    // The application reads everything at once, so the limit jumps a whole window past it.
    receiver.consume(test_window);
    try testing.expectEqual(2 * test_window, receiver.credit_frame_limit(0, 0).?);
    try testing.expectEqual(test_window, receiver.available());
    try receiver.use(2 * test_window, error.FlowControlExceeded);
    try testing.expectError(error.FlowControlExceeded, receiver.use(2 * test_window + 1, error.FlowControlExceeded));
}

test "decision 49: the window doubles while the application drains it inside a few round trips" {
    var receiver = Receiver.init(test_window, test_window_max);
    const inside = test_round_trip_ns;
    // The first credit has nothing to measure against, so the window stays where it started.
    try receiver.use(test_window, error.FlowControlExceeded);
    receiver.consume(test_window);
    try testing.expectEqual(2 * test_window, receiver.credit_frame_limit(0, test_round_trip_ns).?);
    try testing.expectEqual(test_window, receiver.window);
    // Draining another window inside two round trips says the window is the limit.
    try receiver.use(2 * test_window, error.FlowControlExceeded);
    receiver.consume(test_window);
    const limit = receiver.credit_frame_limit(inside, test_round_trip_ns).?;
    try testing.expectEqual(2 * test_window, receiver.window);
    try testing.expectEqual(2 * test_window + 2 * test_window, limit);
}

test "decision 49: a window that took longer than the test does not grow" {
    var receiver = Receiver.init(test_window, test_window_max);
    try receiver.use(test_window, error.FlowControlExceeded);
    receiver.consume(test_window);
    _ = receiver.credit_frame_limit(0, test_round_trip_ns).?;
    // Exactly the interval the rule tests against is not inside it.
    const outside = constants.policy.flow_tune_round_trips * test_round_trip_ns;
    try receiver.use(2 * test_window, error.FlowControlExceeded);
    receiver.consume(test_window);
    _ = receiver.credit_frame_limit(outside, test_round_trip_ns).?;
    try testing.expectEqual(test_window, receiver.window);
    // A caller with no round trip estimate passes 0, which grows nothing however fast it reads.
    var without = Receiver.init(test_window, test_window_max);
    for (0..4) |_| {
        try without.use(without.limit, error.FlowControlExceeded);
        without.consume(test_window);
        _ = without.credit_frame_limit(0, 0);
    }
    try testing.expectEqual(test_window, without.window);
}

test "decision 49, decision 35: the window stops at the cap, which bounds the memory" {
    var receiver = Receiver.init(test_window, test_window_max);
    var now_ns: u64 = 0;
    // Drain a window every round trip, which is inside the test every time.
    for (0..10) |_| {
        try receiver.use(receiver.limit, error.FlowControlExceeded);
        receiver.consume(receiver.window);
        _ = receiver.credit_frame_limit(now_ns, test_round_trip_ns).?;
        now_ns += test_round_trip_ns;
        try testing.expect(receiver.window <= test_window_max);
    }
    try testing.expectEqual(test_window_max, receiver.window);
    // A receiver whose cap is its window never grows at all, which is what a stream count uses.
    var fixed = Receiver.init(test_window, test_window);
    try fixed.use(test_window, error.FlowControlExceeded);
    fixed.consume(test_window);
    _ = fixed.credit_frame_limit(0, test_round_trip_ns).?;
    try fixed.use(2 * test_window, error.FlowControlExceeded);
    fixed.consume(test_window);
    _ = fixed.credit_frame_limit(1, test_round_trip_ns).?;
    try testing.expectEqual(test_window, fixed.window);
}

test "§4.1: a grown window never advertises a smaller limit than before" {
    var receiver = Receiver.init(test_window, test_window_max);
    var now_ns: u64 = 0;
    var previous: u64 = receiver.limit;
    for (0..8) |_| {
        try receiver.use(receiver.limit, error.FlowControlExceeded);
        receiver.consume(receiver.window / constants.policy.flow_credit_fraction);
        const limit = receiver.credit_frame_limit(now_ns, test_round_trip_ns) orelse continue;
        // RFC 9000 §4.1: a smaller limit has no effect, and a growing window produces none.
        try testing.expect(limit > previous);
        previous = limit;
        now_ns += test_round_trip_ns / 2;
    }
}
