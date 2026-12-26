//! The tests of content that a program writes where a TCP connection's next bytes go, through the
//! engine's state (decision 195, design §8 step 135): the state finds the request's connection, and
//! the slot has a `send` to report once the bytes are counted. `engine_state_test.zig` holds the
//! test of a request over QUIC, which gets no space.
const std = @import("std");
const http = @import("http");
const support = @import("engine_tcp_test_support.zig");

const testing = std.testing;
const engine = &support.engine;

const ok: http.Status = .ok;
const get_request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
const length = [_]http.Field{.{ .name = "content-length", .value = "5" }};
const answered = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n";

test "decision 195: the state gives a request the space of its TCP connection, and the slot sends the bytes placed" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, get_request);
    const id = support.id_of(handle, 1);
    try engine.respond(id, .{ .status = ok, .headers = &length, .end = false });
    support.collect();
    support.flush(handle);
    try testing.expectEqualStrings(answered, support.sent_of(handle.slot));
    // The engine finds no event more, so the slot has left the ring of those it asks.
    support.collect();
    const sends_before = sends();
    const space = engine.state.place_body(id, 1).?;
    try testing.expectEqual(engine.state.tcp[handle.slot].output.len, space.len);
    @memcpy(space[0..5], "hello");
    try engine.state.placed_body(id, 5);
    // The slot has a `send` to report, as after `write_body`.
    support.collect();
    try testing.expectEqual(sends_before + 1, sends());
    support.flush(handle);
    try testing.expectEqualStrings(answered ++ "hello", support.sent_of(handle.slot));
    _ = try engine.write_body(id, .{ .bytes = "", .end = true });
    support.collect();
    try testing.expect(support.nth(.done, 0) != null);
}

test "RFC 9110 §3.4: the state gives no space to a request it does not hold, and counts no byte for it" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, get_request);
    const id = support.id_of(handle, 1);
    try engine.respond(id, .{ .status = ok, .headers = &length, .end = false });
    // Another request of the connection, and a request of a slot with no connection.
    const other = support.id_of(handle, 2);
    try testing.expectEqual(null, engine.state.place_body(other, 1));
    try testing.expectError(error.RequestUnknown, engine.state.placed_body(other, 1));
    const free_slot = support.id_of(.{ .slot = handle.slot + 1, .generation = handle.generation }, 1);
    try testing.expectEqual(null, engine.state.place_body(free_slot, 1));
    try testing.expectError(error.RequestUnknown, engine.state.placed_body(free_slot, 1));
    // The request that the connection answers has space.
    try testing.expect(engine.state.place_body(id, 1) != null);
}

/// How many `send` events the engine reported.
fn sends() usize {
    var count: usize = 0;
    while (support.nth(.send, count) != null) count += 1;
    return count;
}
