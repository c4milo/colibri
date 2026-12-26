//! The choice between QUIC and TCP for one origin (decision 100, design §8 step 17d), and of the
//! TCP slot a pool opens next (decision 125), as spec/tla/client_exchanges models it (decision
//! 105): which connection the client opens next, and when it gives up on the exchanges waiting for
//! one. It reads a view of the pool and changes nothing.
const std = @import("std");
const assert = std.debug.assert;

pub const Transport = enum(u1) { quic, tcp };

/// A slot's connection, as the model's `phase` names it.
pub const Phase = enum {
    /// No connection was opened.
    none,
    /// The caller was asked to open the transport, and its handshake runs.
    handshake,
    /// Its handshake completed, and it takes exchanges.
    open,
    /// It takes no new exchange and carries those it holds: the server sent a GOAWAY, the client
    /// was shut down, or a connection of the other transport completed its handshake first.
    draining,
    /// It failed, or the client abandoned its handshake, and each exchange it held ended.
    failed,
    /// Its transport closed, and another connection may open in its slot.
    closed,

    /// Whether the slot has no connection.
    pub fn idle(phase: Phase) bool {
        return phase == .none or phase == .closed;
    }
};

/// What the choice reads of the pool at one instant.
pub const View = struct {
    /// The QUIC slot's phase, and whether this attempt opened it.
    quic: Phase,
    quic_tried: bool,
    /// The QUIC connection carries an exchange that has not ended. One that drains and carries
    /// none only waits out its closing period (RFC 9000 §10.2).
    quic_carries: bool,
    /// QUIC may carry the pool's exchanges: h3 is offered, and known or tried first.
    quic_allowed: bool,
    /// TCP may carry them: the client speaks h11 or h2 (RFC 9114 §3.1, decision 117).
    tcp_allowed: bool,
    /// The transport the pool opens first (decision 117 as amended), and whether this attempt
    /// opened a TCP slot.
    prefer: Transport,
    tcp_tried: bool,
    /// A TCP slot with no connection, which this attempt has not opened, or null.
    tcp_free: ?u32,
    /// The TCP slots whose handshake runs, and whether a TCP connection is open.
    tcp_opening: u32,
    tcp_open: bool,
    /// The exchanges that wait, and whether an open connection has space for one.
    waiting: u32,
    space: bool,
    /// The fallback delay passed while QUIC ran its handshake.
    fallback: bool,
    /// No slot has a connection.
    all_idle: bool,
};

/// The connection the client opens: QUIC's, or the one of a TCP slot.
pub const Choice = union(enum) {
    quic,
    tcp: u32,
};

/// The connection the client opens next, or null for none: the model's CanOpenQuic, then its
/// CanOpenTcp.
pub fn next_open(view: *const View) ?Choice {
    if (!wanted(view)) return null;
    if (can_open_quic(view)) return .quic;
    if (can_open_tcp(view)) |slot| return .{ .tcp = slot };
    return null;
}

/// Whether the client gives up on the waiting exchanges, the model's GiveUp: no connection is left
/// to take them, and the attempt may open no other.
pub fn give_up(view: *const View) bool {
    if (view.waiting == 0 or !view.all_idle) return false;
    return next_open(view) == null;
}

/// Whether the attempt is over with no exchange left in it, the model's EndAttempt: no exchange
/// waits and no slot has a connection. The caller cancelled each exchange the attempt was for, so
/// the next exchange starts another attempt (https://github.com/c4milo/colibri/issues/100).
pub fn attempt_over(view: *const View) bool {
    return view.waiting == 0 and view.all_idle;
}

/// An exchange waits, and no open connection has space for it.
fn wanted(view: *const View) bool {
    return view.waiting > 0 and !view.space;
}

/// TCP carries the exchanges: a TCP connection is open, and the QUIC connection is not.
fn tcp_carries(view: *const View) bool {
    return view.tcp_open and view.quic != .open;
}

/// QUIC opens when it is allowed (RFC 9114 §3.1), once an attempt, and not beside a TCP
/// connection that runs. Under `.quic` it goes first, and under `.tcp` it waits for TCP.
fn can_open_quic(view: *const View) bool {
    if (!view.quic_allowed or view.quic_tried) return false;
    if (!view.quic.idle() or view.tcp_open or view.tcp_opening > 0) return false;
    return view.prefer == .quic or after_tcp(view);
}

/// Whether TCP leaves QUIC to carry the exchanges under `.tcp` (decision 117 as amended): TCP is
/// not allowed, or this attempt's TCP failed. A TCP connection that still ends is no failure, so
/// QUIC waits for its slot to close, and TCP opens in it again.
fn after_tcp(view: *const View) bool {
    return !view.tcp_allowed or view.tcp_tried;
}

/// A TCP slot opens once an attempt, and only when TCP is allowed. Under `.tcp` it opens first,
/// and not while QUIC's handshake runs. Under `.quic` it opens when QUIC is not allowed, when the
/// fallback delay passed during QUIC's handshake, when this attempt's QUIC failed, or when a QUIC
/// connection still ends with exchanges in it. Under each, it opens when TCP carries the exchanges and they need
/// another connection: an h11 one with no space (decision 125). RFC 9114 §3.1: a client that cannot establish QUIC "SHOULD
/// attempt to use TCP-based versions", and a client that speaks h3 alone has none (the model's
/// TcpWhenAllowed). Until TCP carries the exchanges, one TCP handshake runs at a time, so the pool
/// learns whether ALPN picks h2 before it opens a second connection.
fn can_open_tcp(view: *const View) ?u32 {
    if (!view.tcp_allowed) return null;
    const slot = view.tcp_free orelse return null;
    const grows = tcp_carries(view);
    if (view.tcp_opening > 0 and !grows) return null;
    // Decision 125: no more handshakes run than exchanges wait.
    if (view.tcp_opening >= view.waiting) return null;
    if (grows) return slot;
    const first = switch (view.prefer) {
        .tcp => view.quic != .handshake,
        .quic => after_quic(view),
    };
    return if (first) slot else null;
}

/// Whether QUIC leaves TCP to carry the exchanges: QUIC is not allowed, the fallback delay passed
/// during its handshake, this attempt's QUIC failed, or a QUIC connection still ends with
/// exchanges in it.
fn after_quic(view: *const View) bool {
    if (!view.quic_allowed) return true;
    if (view.quic == .handshake) return view.fallback;
    if (view.quic_tried) return true;
    // Decision 117 as amended on 2026-11-13: a QUIC connection that drains and holds no exchange
    // only waits out its closing period (RFC 9000 §10.2), about three PTOs. It did not fail, so
    // the exchange waits for its slot, and QUIC opens again. One that drains after a GOAWAY with
    // exchanges in it may last as long as they do, so TCP opens.
    if (view.quic == .draining and !view.quic_carries) return false;
    return !view.quic.idle();
}

const testing = std.testing;

/// A view with an exchange waiting, both transports allowed, QUIC preferred, and nothing
/// opened. Test-only.
fn fresh() View {
    return .{
        .quic = .none,
        .quic_tried = false,
        .quic_carries = false,
        .quic_allowed = true,
        .tcp_allowed = true,
        .prefer = .quic,
        .tcp_tried = false,
        .tcp_free = 0,
        .tcp_opening = 0,
        .tcp_open = false,
        .waiting = 1,
        .space = false,
        .fallback = false,
        .all_idle = true,
    };
}

test "RFC 9114 §3.1: QUIC opens first when it is allowed, and TCP first when it is not" {
    var view = fresh();
    try testing.expectEqual(Choice.quic, next_open(&view).?);
    view.quic_allowed = false;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
    // Nothing opens without an exchange waiting, or beside an open connection with space.
    view.waiting = 0;
    try testing.expectEqual(null, next_open(&view));
    view = fresh();
    view.tcp_open = true;
    view.space = true;
    try testing.expectEqual(null, next_open(&view));
    view = fresh();
    view.quic = .open;
    view.space = true;
    try testing.expectEqual(null, next_open(&view));
}

test "RFC 9114 §3.1: TCP waits while QUIC's handshake runs, and opens once the fallback delay passes" {
    var view = fresh();
    view.quic = .handshake;
    view.quic_tried = true;
    try testing.expectEqual(null, next_open(&view));
    view.fallback = true;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
}

test "RFC 9114 §3.1: TCP opens once this attempt's QUIC failed, or while QUIC ends with exchanges" {
    var view = fresh();
    view.quic = .failed;
    view.quic_tried = true;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
    view.quic = .closed;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
    // A QUIC connection that drains after a GOAWAY with exchanges in it leaves TCP to carry the
    // waiting ones. A QUIC connection of an earlier attempt that failed does too.
    view = fresh();
    view.quic = .draining;
    view.quic_carries = true;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
    view = fresh();
    view.quic = .failed;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
}

test "decision 117 as amended: under .quic TCP waits for a QUIC connection that only closes" {
    // RFC 9000 §10.2: the QUIC connection holds no exchange and waits out its closing period. It
    // did not fail, so neither transport opens, and the exchange waits for its slot.
    var view = fresh();
    view.quic = .draining;
    view.all_idle = false;
    try testing.expectEqual(null, next_open(&view));
    try testing.expect(!give_up(&view));
    // The slot closed, and QUIC opens again in it.
    view.quic = .closed;
    view.all_idle = true;
    try testing.expectEqual(Choice.quic, next_open(&view).?);
    // This attempt's QUIC drained in the call that completed its handshake: TCP opens.
    view = fresh();
    view.quic = .draining;
    view.quic_tried = true;
    view.all_idle = false;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
}

test "each slot opens once an attempt, and QUIC not beside a TCP handshake" {
    var view = fresh();
    view.quic_tried = true;
    view.tcp_free = null;
    try testing.expectEqual(null, next_open(&view));
    view = fresh();
    view.tcp_opening = 1;
    view.tcp_free = 1;
    try testing.expectEqual(null, next_open(&view));
    // A slot whose connection still runs is not free.
    view = fresh();
    view.quic_allowed = false;
    view.tcp_free = null;
    try testing.expectEqual(null, next_open(&view));
}

test "decision 125: TCP grows while it carries the exchanges in h11 and an exchange waits" {
    var view = fresh();
    view.quic_allowed = false;
    view.tcp_open = true;
    view.tcp_free = 1;
    view.waiting = 2;
    view.all_idle = false;
    try testing.expectEqual(Choice{ .tcp = 1 }, next_open(&view).?);
    // Beside one handshake that runs, another opens only while more requests wait.
    view.tcp_opening = 1;
    try testing.expectEqual(Choice{ .tcp = 1 }, next_open(&view).?);
    view.waiting = 1;
    try testing.expectEqual(null, next_open(&view));
    // QUIC never opens beside an open TCP connection.
    view.tcp_opening = 0;
    view.quic_allowed = true;
    try testing.expectEqual(Choice{ .tcp = 1 }, next_open(&view).?);
    // An open connection with space, as an h2 one always has (RFC 9113 §9.1), opens nothing.
    view.space = true;
    try testing.expectEqual(null, next_open(&view));
    // Until TCP carries the exchanges, one TCP handshake runs at a time.
    view = fresh();
    view.quic_allowed = false;
    view.tcp_opening = 1;
    view.tcp_free = 1;
    view.waiting = 2;
    view.all_idle = false;
    try testing.expectEqual(null, next_open(&view));
}

test "the client gives up once no connection is left and the attempt may open none" {
    var view = fresh();
    view.quic_tried = true;
    view.quic = .closed;
    view.tcp_free = null;
    try testing.expect(give_up(&view));
    // Not while a connection still ends, whose slot may carry the exchanges once it closes.
    view.all_idle = false;
    try testing.expect(!give_up(&view));
    // Not while a slot may still open, nor with no exchange waiting.
    view = fresh();
    try testing.expect(!give_up(&view));
    view.quic_tried = true;
    view.tcp_free = null;
    view.waiting = 0;
    try testing.expect(!give_up(&view));
}

test "an attempt is over once no exchange waits and no connection runs" {
    var view = fresh();
    view.quic_tried = true;
    view.quic = .closed;
    view.waiting = 0;
    try testing.expect(attempt_over(&view));
    // Not while an exchange waits, which the attempt still serves or gives up on.
    view.waiting = 1;
    try testing.expect(!attempt_over(&view));
    // Not while a connection runs, whose handshake may still carry the next exchange.
    view.waiting = 0;
    view.quic = .handshake;
    view.all_idle = false;
    try testing.expect(!attempt_over(&view));
}

test "RFC 9114 §3.1: a client that speaks h3 alone opens no TCP, and gives up once QUIC failed" {
    var view = fresh();
    view.tcp_allowed = false;
    try testing.expectEqual(Choice.quic, next_open(&view).?);
    // Neither the fallback delay nor a failed QUIC connection opens TCP.
    view.quic = .handshake;
    view.quic_tried = true;
    view.fallback = true;
    view.all_idle = false;
    try testing.expectEqual(null, next_open(&view));
    view.quic = .failed;
    try testing.expectEqual(null, next_open(&view));
    try testing.expect(!give_up(&view));
    view.quic = .closed;
    view.all_idle = true;
    try testing.expectEqual(null, next_open(&view));
    try testing.expect(give_up(&view));
    // With QUIC not allowed either, the attempt opens nothing and ends at once.
    view = fresh();
    view.tcp_allowed = false;
    view.quic_allowed = false;
    try testing.expectEqual(null, next_open(&view));
    try testing.expect(give_up(&view));
}

test "decision 117 as amended: under .tcp TCP opens first, and QUIC only once TCP fails" {
    var view = fresh();
    view.prefer = .tcp;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
    // TCP's handshake runs, so QUIC waits for it and no fallback delay opens QUIC.
    view.tcp_free = null;
    view.tcp_opening = 1;
    view.tcp_tried = true;
    view.fallback = true;
    view.all_idle = false;
    try testing.expectEqual(null, next_open(&view));
    // This attempt's TCP failed, so QUIC opens, though another TCP slot is free.
    view.tcp_opening = 0;
    view.tcp_free = 1;
    try testing.expectEqual(Choice.quic, next_open(&view).?);
    // While QUIC's handshake runs, no TCP slot opens beside it.
    view.quic = .handshake;
    view.quic_tried = true;
    try testing.expectEqual(null, next_open(&view));
    // Once QUIC failed too, the free TCP slot opens.
    view.quic = .failed;
    try testing.expectEqual(Choice{ .tcp = 1 }, next_open(&view).?);
}

test "decision 117 as amended: under .tcp QUIC waits for a TCP connection that still ends" {
    var view = fresh();
    view.prefer = .tcp;
    // A TCP connection of an earlier attempt drains after a GOAWAY in the one slot. It did not
    // fail, so QUIC does not open, and the exchange waits for the slot.
    view.tcp_free = null;
    view.all_idle = false;
    try testing.expectEqual(null, next_open(&view));
    try testing.expect(!give_up(&view));
    // The connection closed, and TCP opens again in its slot.
    view.tcp_free = 0;
    view.all_idle = true;
    try testing.expectEqual(Choice{ .tcp = 0 }, next_open(&view).?);
}

test "decision 117 as amended: under .tcp QUIC opens first when TCP is not allowed" {
    // RFC 9114 §3.1: a client that speaks h3 alone opens QUIC first.
    var view = fresh();
    view.prefer = .tcp;
    view.tcp_allowed = false;
    try testing.expectEqual(Choice.quic, next_open(&view).?);
    // QUIC never opens beside an open TCP connection.
    view = fresh();
    view.prefer = .tcp;
    view.tcp_tried = true;
    view.tcp_open = true;
    view.tcp_free = null;
    view.all_idle = false;
    try testing.expectEqual(null, next_open(&view));
}

test "a slot is idle with no connection, and not while one runs" {
    try testing.expect(Phase.none.idle() and Phase.closed.idle() and !Phase.failed.idle());
    assert(!Phase.open.idle());
}
