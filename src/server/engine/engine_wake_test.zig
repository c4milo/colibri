//! The tests of a request's wake (`engine_state_events.zig`, decision 199, design §8 step 144):
//! `wake` asks for one `wake` of a request, which a later `receive` reports. Over h11, h2 and h3.
const std = @import("std");
const http = @import("http");
const support = @import("engine_tcp_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");
const quic_support = @import("../quic/quic_test_support.zig");
const server_constants = @import("../constants.zig");
const event = @import("../event.zig");

const testing = std.testing;
const engine = &support.engine;
const quic_engine = &quic_support.engine_support.engine;

const ok: http.Status = .ok;
const second_ns: u64 = server_constants.nanoseconds_per_second;
/// The words the tests' program sets for its requests.
const word: usize = 0x71e2;
const other_word: usize = 0x0b17;
/// The stream ids of an h2 client's first two requests (RFC 9113 §5.1.1).
const first_stream: u32 = 1;
const second_stream: u32 = 3;

/// An h11 GET that the engine reported, with `word` set for it.
fn open_h11() !event.RequestId {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.set_user_data(id, word);
    return id;
}

test "decision 199: the calls of wake before a receive bring one wake, and a later call another" {
    const id = try open_h11();
    support.collect();
    try testing.expectEqual(null, support.nth(.wake, 0));
    try engine.wake(id);
    try engine.wake(id);
    support.collect();
    const wake = support.nth(.wake, 0).?;
    try testing.expectEqual(id.number, wake.number);
    try testing.expectEqual(id.connection, wake.connection);
    try testing.expectEqual(word, wake.user_data);
    try testing.expectEqual(null, support.nth(.wake, 1));
    // The connection reported nothing at this instant, and a wake still comes (decision 176).
    try engine.wake(id);
    support.collect();
    try testing.expect(support.nth(.wake, 1) != null);
    // The request stays open, and takes its response.
    try engine.respond(id, .{ .status = ok, .end = true });
    support.collect();
    try testing.expectEqual(word, support.nth(.done, 0).?.user_data);
}

test "decision 199: a wake names no instant, so the engine's deadline stays" {
    const id = try open_h11();
    try engine.set_timer(id, second_ns);
    support.collect();
    const deadline = engine.deadline_ns();
    try engine.wake(id);
    try testing.expectEqual(deadline, engine.deadline_ns());
}

test "decision 199: a request that ended or that the program cancelled takes no wake" {
    const id = try open_h11();
    try engine.wake(id);
    engine.cancel(id);
    try testing.expectError(error.RequestUnknown, engine.wake(id));
    support.collect();
    try testing.expect(support.nth(.cancelled, 0) != null);
    try testing.expectEqual(null, support.nth(.wake, 0));
    try testing.expectError(error.RequestUnknown, engine.wake(id));
    try testing.expectError(error.RequestUnknown, engine.wake(event.id_of(0)));
}

test "decision 199: a wake names its own request of an h2 connection, and a timer comes before it" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, h2_support.client_preface);
    _ = support.give(handle, try h2_support.request_frame(first_stream, "/", true));
    _ = support.give(handle, try h2_support.request_frame(second_stream, "/", true));
    const first = support.id_of(handle, first_stream);
    const second = support.id_of(handle, second_stream);
    try engine.set_user_data(first, word);
    try engine.set_user_data(second, other_word);
    try engine.set_timer(first, second_ns);
    support.collect();
    support.instant_ns = support.now_ns + second_ns;
    engine.on_instant(support.instant_ns);
    try engine.wake(second);
    try engine.wake(first);
    var received: event.ReceiveResult = undefined;
    engine.receive(.none, support.instant_ns, &received);
    try testing.expectEqual(word, received.event.?.timer.user_data);
    support.collect();
    try testing.expectEqual(word, support.nth(.wake, 0).?.user_data);
    try testing.expectEqual(other_word, support.nth(.wake, 1).?.user_data);
    try testing.expectEqual(null, support.nth(.wake, 2));
}

test "decision 199: an h3 request is woken" {
    try quic_support.start_engine(null);
    try quic_support.connect();
    const fetch = try quic_support.request("GET", "/", "");
    try quic_support.pump(quic_support.rounds_default);
    const id = quic_support.engine_support.id_of(fetch.id);
    try quic_engine.set_user_data(id, word);
    try quic_engine.wake(id);
    quic_support.collect();
    const wake = quic_support.nth(.wake, 0).?;
    try testing.expectEqual(id.number, wake.id);
    try testing.expectEqual(word, wake.user_data);
    try testing.expectEqual(null, quic_support.nth(.wake, 1));
    try quic_engine.respond(id, .{ .status = ok, .end = true });
    try quic_support.pump(quic_support.rounds_default);
    try testing.expectEqual(word, quic_support.nth(.done, 0).?.user_data);
}
