//! The tests of a request's timer (`engine_state_events.zig`, decision 192, design §8 step 125):
//! `set_timer` sets one timer for a request, whose span runs from the engine's last `receive`.
//! The engine counts it in `deadline_ns` and reports it once as `timer`. Over h11, h2 and h3.
const std = @import("std");
const http = @import("http");
const support = @import("engine_tcp_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");
const quic_support = @import("../quic/quic_test_support.zig");
const server_constants = @import("../constants.zig");
const event = @import("../event.zig");
const quic_internal = @import("../quic/quic_connection_internal.zig");

const testing = std.testing;
const engine = &support.engine;
const quic_engine = &quic_support.engine_support.engine;

const ok: http.Status = .ok;
const second_ns: u64 = server_constants.nanoseconds_per_second;
/// The span of each test's timer: sooner than a deadline of decision 110, 10 s at the least.
const span_ns: u64 = span_seconds * second_ns;
const span_seconds = 3;
/// The words the tests' program sets for its requests.
const word: usize = 0x71e2;
const other_word: usize = 0x0b17;
/// The stream ids of an h2 client's first two requests (RFC 9113 §5.1.1).
const first_stream: u32 = 1;
const second_stream: u32 = 3;
/// The timers the last test waits for.
const both = 2;

/// An h11 GET that the engine reported, with `word` set for it.
fn open_h11() !event.RequestId {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.set_user_data(id, word);
    return id;
}

/// Moves the fixture's clock to `at_ns`, fires the deadlines that it reached, and keeps each
/// event, as a program's loop does at the instant `deadline_ns` named.
fn move_to(at_ns: u64) void {
    support.instant_ns = at_ns;
    engine.on_instant(at_ns);
    support.collect();
}

test "decision 192: a request's timer passes once, at its span after the engine's last receive" {
    const id = try open_h11();
    // `set_timer` takes no instant: the span runs from the engine's last `receive`, a second
    // after the request here.
    support.instant_ns = support.now_ns + second_ns;
    support.collect();
    try testing.expectEqual(null, engine.deadline_ns());
    try engine.set_timer(id, span_ns);
    const at_ns = support.now_ns + second_ns + span_ns;
    // The engine counts the timer at once, with no call between.
    try testing.expectEqual(at_ns, engine.deadline_ns().?);
    // Decision 110: a deadline passes at its instant, and not a nanosecond sooner.
    move_to(at_ns - 1);
    try testing.expectEqual(null, support.nth(.timer, 0));
    try testing.expectEqual(at_ns, engine.deadline_ns().?);
    move_to(at_ns);
    const timer = support.nth(.timer, 0).?;
    try testing.expectEqual(id.number, timer.number);
    try testing.expectEqual(id.connection, timer.connection);
    try testing.expectEqual(word, timer.user_data);
    // The timer passed once: the engine counts it no more, and reports it no more.
    try testing.expectEqual(null, engine.deadline_ns());
    move_to(at_ns + span_ns);
    try testing.expectEqual(null, support.nth(.timer, 1));
    // The request stays open, and takes its response.
    try engine.respond(id, .{ .status = ok, .end = true });
    support.collect();
    try testing.expectEqual(word, support.nth(.done, 0).?.user_data);
}

test "decision 192: a second set_timer replaces a request's timer, and null drops it" {
    const id = try open_h11();
    try engine.set_timer(id, span_ns);
    try testing.expectEqual(support.now_ns + span_ns, engine.deadline_ns().?);
    // A second timer starts again, from the receive before its call.
    move_to(support.now_ns + second_ns);
    try engine.set_timer(id, span_ns);
    const at_ns = support.now_ns + second_ns + span_ns;
    try testing.expectEqual(at_ns, engine.deadline_ns().?);
    move_to(support.now_ns + span_ns);
    try testing.expectEqual(null, support.nth(.timer, 0));
    move_to(at_ns);
    try testing.expect(support.nth(.timer, 0) != null);
    // Null drops a timer that started: no deadline is left, and no `timer` comes.
    try engine.set_timer(id, span_ns);
    try testing.expectEqual(at_ns + span_ns, engine.deadline_ns().?);
    try engine.set_timer(id, null);
    try testing.expectEqual(null, engine.deadline_ns());
    move_to(at_ns + span_ns);
    try testing.expectEqual(null, support.nth(.timer, 1));
}

test "decision 192: a timer ends with its request, and a request that ended takes none" {
    const id = try open_h11();
    try engine.set_timer(id, span_ns);
    support.collect();
    try engine.respond(id, .{ .status = ok, .end = true });
    support.collect();
    try testing.expect(support.nth(.done, 0) != null);
    move_to(support.now_ns + span_ns);
    try testing.expectEqual(null, support.nth(.timer, 0));
    try testing.expectError(error.RequestUnknown, engine.set_timer(id, span_ns));
}

test "decision 192: a request that the program cancelled reports no timer" {
    const id = try open_h11();
    try engine.set_timer(id, span_ns);
    support.collect();
    engine.cancel(id);
    // The cancel's `finished` is unreported, and the request takes no timer from here.
    try testing.expectError(error.RequestUnknown, engine.set_timer(id, span_ns));
    move_to(support.now_ns + span_ns);
    try testing.expect(support.nth(.cancelled, 0) != null);
    try testing.expectEqual(null, support.nth(.timer, 0));
}

test "decision 192: a span past the end of the clock passes at no instant" {
    const id = try open_h11();
    // The sum saturates at the last instant of the clock, which no call reaches: no timer.
    try engine.set_timer(id, std.math.maxInt(u64));
    try testing.expectEqual(null, engine.deadline_ns());
    move_to(support.now_ns + span_ns);
    try testing.expectEqual(null, support.nth(.timer, 0));
}

test "decision 192: each request of an h2 connection has a timer of its own" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, h2_support.client_preface);
    _ = support.give(handle, try h2_support.request_frame(first_stream, "/", true));
    _ = support.give(handle, try h2_support.request_frame(second_stream, "/", true));
    const first = support.id_of(handle, first_stream);
    const second = support.id_of(handle, second_stream);
    try engine.set_user_data(first, word);
    try engine.set_user_data(second, other_word);
    try engine.set_timer(first, both * span_ns);
    try engine.set_timer(second, span_ns);
    support.collect();
    // The engine's deadline is the sooner timer, and its `timer` names that request alone.
    try testing.expectEqual(support.now_ns + span_ns, engine.deadline_ns().?);
    move_to(support.now_ns + span_ns);
    try testing.expectEqual(other_word, support.nth(.timer, 0).?.user_data);
    try testing.expectEqual(null, support.nth(.timer, 1));
    try testing.expectEqual(support.now_ns + both * span_ns, engine.deadline_ns().?);
    // Two timers that pass at one instant are two events.
    try engine.set_timer(second, span_ns);
    support.collect();
    move_to(support.now_ns + both * span_ns);
    try testing.expect(support.nth(.timer, both) != null);
    try testing.expectEqual(null, support.nth(.timer, both + 1));
    try testing.expectEqual(word, support.nth(.timer, 1).?.user_data);
    try testing.expectEqual(other_word, support.nth(.timer, both).?.user_data);
}

test "decision 192: an h3 request's timer passes once, at its span after the engine's last receive" {
    try quic_support.start_engine(null);
    try quic_support.connect();
    const fetch = try quic_support.request("GET", "/", "");
    try quic_support.pump(quic_support.rounds_default);
    const id = quic_support.engine_support.id_of(fetch.id);
    try quic_engine.set_user_data(id, word);
    try quic_engine.set_timer(id, span_ns);
    quic_support.collect();
    const at_ns = quic_support.now_ns + span_ns;
    // The connection that settled waits for its idle timeout alone, which comes later, so the
    // engine's deadline is the timer's instant.
    const own_ns = quic_internal.deadline_ns(quic_support.engine_support.live_connection().?);
    try testing.expect(own_ns == null or own_ns.? > at_ns);
    try testing.expectEqual(at_ns, quic_engine.deadline_ns().?);
    // Bounded: each round moves the clock by `round_ns`, up to the round before the instant.
    for (0..span_ns / quic_support.round_ns - 1) |_| try quic_support.pump(1);
    try testing.expect(quic_support.now_ns < at_ns);
    try testing.expectEqual(null, quic_support.nth(.timer, 0));
    try quic_support.pump(1);
    try testing.expect(quic_support.now_ns >= at_ns);
    const timer = quic_support.nth(.timer, 0).?;
    try testing.expectEqual(id.number, timer.id);
    try testing.expectEqual(word, timer.user_data);
    try quic_support.pump(quic_support.rounds_default);
    try testing.expectEqual(null, quic_support.nth(.timer, 1));
    // The request stays open, and takes its response.
    try quic_engine.respond(id, .{ .status = ok, .end = true });
    try quic_support.pump(quic_support.rounds_default);
    try testing.expectEqual(word, quic_support.nth(.done, 0).?.user_data);
}
