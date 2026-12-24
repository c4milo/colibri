//! The tests of the poll that `output_stream` notes as empty (decision 176 as amended a second
//! time, design §8 step 140): a send that began on an h11 connection in cleartext, with nothing
//! more to report at its instant, notes that instant, and the slot's poll at that instant reports
//! nothing without reading the connection. A call that changes the connection drops the note,
//! and a poll at a later instant reads the connection as before.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const support = @import("engine_tcp_test_support.zig");

const testing = std.testing;
const engine = &support.engine;

const ok: http.Status = .ok;
const get_kept = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
/// How much later than the request each test's writes come, and how much later again the poll
/// of a later instant comes: a millisecond.
const later_ns: u64 = 1_000_000;
/// The span of a test's timer, in units of `later_ns`.
const span_ns: u64 = span_units * later_ns;
const span_units = 3;

/// An h11 connection in cleartext with an open GET, at an instant `later_ns` after the engine read
/// the request. The fixture keeps each event and answers no `send`.
fn open_get() !event.RequestId {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    support.flushing = false;
    _ = support.give(handle, get_kept);
    support.instant_ns = support.now_ns + later_ns;
    return support.id_of(handle, support.nth(.request, 0).?.number);
}

/// Writes the head of a 200 and part of its body: the response stays open.
fn write_part(id: event.RequestId) !void {
    try engine.respond(id, .{ .status = ok, .end = false });
    _ = try engine.write_body(id, .{ .bytes = "part", .end = false });
}

/// How many events of `kind` the engine reported.
fn count(kind: support.Kind) usize {
    var counted: usize = 0;
    while (support.nth(kind, counted) != null) counted += 1;
    return counted;
}

test "decision 176 as amended a second time: a send with nothing to report notes its instant, and the poll at it reads nothing" {
    const id = try open_get();
    const slot = id.connection.slot;
    try write_part(id);
    // The writes dropped the note of an empty read, so a poll would read the connection.
    try testing.expectEqual(null, engine.state.empty_read_ns[slot]);
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    try testing.expectEqual(support.instant_ns, engine.state.empty_poll_ns[slot].?);
    const seen = support.seen_len;
    support.collect();
    // The poll reported nothing, and read nothing: a read with no bytes would note it.
    try testing.expectEqual(seen, support.seen_len);
    try testing.expectEqual(null, engine.state.empty_read_ns[slot]);
}

test "decision 176 as amended a second time: a poll at a later instant reads the connection that output_stream queued" {
    const id = try open_get();
    const slot = id.connection.slot;
    try write_part(id);
    // The program takes the `send` and empties the ring, then begins the send: only
    // `output_stream` queues the slot.
    support.collect();
    try testing.expectEqual(1, count(.send));
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    // A program that asks for no event at the send's instant asks at a later one. That poll reads
    // the connection, and would fire the deadlines that instant reached.
    support.instant_ns += later_ns;
    support.collect();
    try testing.expectEqual(support.instant_ns, engine.state.empty_read_ns[slot].?);
}

test "decision 176 as amended a second time: a write after the send began brings its send at that instant" {
    const id = try open_get();
    try write_part(id);
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    try testing.expect(engine.state.empty_poll_ns[id.connection.slot] != null);
    _ = try engine.write_body(id, .{ .bytes = "more", .end = false });
    support.collect();
    try testing.expectEqual(1, count(.send));
}

test "decision 176 as amended a second time: a timer set after the send began passes at that instant" {
    const id = try open_get();
    try write_part(id);
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    try testing.expect(engine.state.empty_poll_ns[id.connection.slot] != null);
    // Decision 192: the span runs from the engine's last `receive`, which read the request
    // before this instant, so a timer of no span has passed.
    try engine.set_timer(id, 0);
    support.collect();
    try testing.expectEqual(id.number, support.nth(.timer, 0).?.number);
}

test "decision 176 as amended a second time: a timer that passed before the send began passes at its instant" {
    const id = try open_get();
    try engine.set_timer(id, span_ns);
    // The timer's instant comes, and the program writes before it asks for an event.
    support.instant_ns = support.now_ns + span_ns;
    try write_part(id);
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    try testing.expectEqual(null, engine.state.empty_poll_ns[id.connection.slot]);
    support.collect();
    try testing.expectEqual(id.number, support.nth(.timer, 0).?.number);
}

test "decision 199: a wake asked for before the send began comes at its instant" {
    const id = try open_get();
    try write_part(id);
    // The program wakes the request, and then begins the send before it asks for an event.
    try engine.wake(id);
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    try testing.expectEqual(null, engine.state.empty_poll_ns[id.connection.slot]);
    support.collect();
    try testing.expectEqual(id.number, support.nth(.wake, 0).?.number);
}

test "decision 199: a wake asked for after the send began comes at that instant" {
    const id = try open_get();
    try write_part(id);
    try testing.expect(engine.output_stream(id.connection, support.instant_ns).len > 0);
    try testing.expect(engine.state.empty_poll_ns[id.connection.slot] != null);
    try engine.wake(id);
    support.collect();
    try testing.expectEqual(id.number, support.nth(.wake, 0).?.number);
}
