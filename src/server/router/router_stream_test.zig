//! The tests of a long response through a stream route's `next` (design §8 step 46): the
//! body's writer writes again into memory the engine released, so a response many times longer
//! than `response_buffer_bytes` goes out whole and in order, and no run changes before its release.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const constants = @import("../constants.zig");
const Response = @import("../response/response.zig").Response;
const RequestContext = @import("../request_context.zig").RequestContext;
const response_internal = @import("../response/response_internal.zig");
const Router = @import("router.zig").Router;
const support = @import("router_handle_test_support.zig");
const stream = @import("router_stream_test_support.zig");

const testing = std.testing;
const App = stream.App;
const Holder = stream.Holder;

/// Bytes of the entry's response memory, and of the response: sixteen times as many. Test-only.
const response_buffer_bytes = 128;
const stream_turns = 16;
const stream_len = stream_turns * response_buffer_bytes;
/// A message that does not divide the memory, so a write finds a region too short for it, and
/// one that divides it, so the writer fills its region exactly.
const message_len_odd = 24;
const message_len_even = 32;
/// Bytes of the response memory of a route that flushes each small message, and the messages it
/// writes, of 7 to 128 bytes each (the owner's ruling of 2026-11-09).
const long_response_bytes = 8192;
const long_messages = stream.messages_max;
/// The messages of a route that flushes each one through an engine that holds every run, and
/// bytes of each. They leave space for the trailer section after them in the memory.
const short_messages = 20;
const short_message_len = 5;
/// The acknowledgments a test gives at most before the response ends: two for each byte.
const acknowledgments_per_octet = 2;
const internal_server_error: http.Status = .internal_server_error;

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, response: *Response) void {
    response.status = internal_server_error;
}

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/stream", stream.Stream },
    },
};

const Pool = Router(App, routes, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });
const LongPool = Router(App, routes, .{ .requests = 1, .response_buffer_bytes = long_response_bytes, .request_body_bytes = 0, .request_header_bytes = 0 });

const Fixture = FixtureOf(Pool);

/// A router of type `PoolOf` over a `Holder`, and its route's settings.
fn FixtureOf(comptime PoolOf: type) type {
    return struct {
        app: App,
        holder: Holder,
        pool: PoolOf = .{},

        const Self = @This();

        fn start(fixture: *Self) void {
            fixture.handle(.{ .request = support.request_of(1, "GET", "/stream", true) });
        }

        /// Reports the engine's unreported `writable`, as a program passes it to the router.
        fn writable(fixture: *Self) void {
            fixture.holder.writable_unreported = false;
            fixture.handle(.{ .writable = .{ .id = @bitCast(@as(u128, 1)), .user_data = fixture.holder.user_data } });
        }

        fn handle(fixture: *Self, received: event.Event) void {
            const handled = fixture.pool.handle(&fixture.app, &fixture.holder, &received);
            std.debug.assert(handled == .taken);
        }

        fn response(fixture: *Self) *Response {
            return &fixture.pool.entries[0].response;
        }

        /// Acknowledges all of the oldest run but its last byte, then that byte, with a
        /// `writable` after each, as an h3 peer's late acknowledgments free runs, until the
        /// response ends.
        fn acknowledge_late(fixture: *Self) !void {
            // Bounded: each pass acknowledges one byte at least, or the response ended.
            for (0..acknowledgments_per_octet * fixture.app.stream_len) |_| {
                if (fixture.holder.ended) return;
                const oldest = fixture.holder.oldest_len();
                if (oldest == 0) return error.TestExpectedHeldRun;
                fixture.holder.acknowledge(oldest - 1);
                if (fixture.holder.writable_unreported) fixture.writable();
                fixture.holder.acknowledge(1);
                if (fixture.holder.writable_unreported) fixture.writable();
            }
            return error.TestExpectedEnd;
        }

        /// Requires the whole response, in order, with no held run changed and no request
        /// cancelled.
        fn expect_stream(fixture: *Self) !void {
            try testing.expect(fixture.holder.ended);
            try testing.expect(stream.is_stream(fixture.holder.stream[0..fixture.holder.taken], fixture.app.stream_len));
            try testing.expect(!fixture.holder.overwritten);
            try testing.expectEqual(0, fixture.holder.cancelled);
            try testing.expectEqual(1, fixture.holder.heads);
        }
    };
}

test "design §8 step 46: an engine that copies takes sixteen times response_buffer_bytes through body()" {
    // h11 and h2 copy each run inside `write_body`, so the writer writes over it at once.
    var fixture: Fixture = .{
        .app = .{ .stream_len = stream_len, .message_len = message_len_odd },
        .holder = .{ .holds = false },
    };
    fixture.start();
    try fixture.expect_stream();
    try testing.expectEqual(1, fixture.app.calls);
    try testing.expectEqual(0, fixture.app.failed_writes);
    try testing.expectEqual(0, fixture.holder.release_waits);
}

test "design §8 step 46: over an engine that holds runs, writes wait for late acknowledgments" {
    var fixture: Fixture = .{
        .app = .{ .stream_len = stream_len, .message_len = message_len_odd, .flush = true },
        .holder = .{ .holds = true },
    };
    fixture.start();
    // The memory holds five messages and three bytes more: the sixth fits nowhere, so it is
    // not written, and the response waits for the engine to release a run.
    try testing.expectEqual(5 * message_len_odd, fixture.holder.taken);
    try testing.expectEqual(1, fixture.app.failed_writes);
    try testing.expectEqual(1, fixture.holder.release_waits);
    try testing.expect(response_internal.waiting(fixture.response()));
    try testing.expectEqual(0, fixture.holder.cancelled);
    try fixture.acknowledge_late();
    try fixture.expect_stream();
    try testing.expectEqual(0, fixture.app.roomless_calls);
}

test "design §8 step 46: the router calls next only when the writer has space" {
    var fixture: Fixture = .{
        .app = .{ .stream_len = stream_len, .message_len = message_len_even, .flush = true },
        .holder = .{ .holds = true },
    };
    fixture.start();
    // Four messages fill the memory exactly, and the engine holds each.
    try testing.expectEqual(response_buffer_bytes, fixture.holder.taken);
    try testing.expectEqual(1, fixture.app.calls);
    // A `writable` that released nothing finds no space: the route is not called, and the response
    // waits again.
    fixture.writable();
    try testing.expectEqual(1, fixture.app.calls);
    try testing.expectEqual(2, fixture.holder.release_waits);
    try testing.expectEqual(0, fixture.holder.cancelled);
    try fixture.acknowledge_late();
    try fixture.expect_stream();
    try testing.expectEqual(0, fixture.app.roomless_calls);
}

test "design §8 step 46: a route writes after a write that failed, and its response still ends" {
    // The sixth message finds no space, so the response asks the engine for a `writable` at a
    // release. The route then writes one byte, which fits, and flushes it. The engine takes that
    // run whole, which ends the wait it held, so the response asks again.
    var fixture: Fixture = .{
        .app = .{ .stream_len = stream_len, .message_len = message_len_odd, .flush = true, .octet_after_failure = true },
        .holder = .{ .holds = true },
    };
    fixture.start();
    try testing.expectEqual(5 * message_len_odd + 1, fixture.holder.taken);
    try testing.expectEqual(1, fixture.app.octets_after_failure);
    try testing.expectEqual(2, fixture.holder.release_waits);
    try testing.expect(fixture.holder.writable_unreported);
    try testing.expect(response_internal.waiting(fixture.response()));
    try fixture.acknowledge_late();
    try fixture.expect_stream();
    try testing.expectEqual(0, fixture.app.failed_flushes);
}

test "design §8 step 46: the test engine ends a wait at a write it takes whole, as the engine does" {
    var holder: Holder = .{ .holds = true };
    const id: event.RequestId = @bitCast(@as(u128, 1));
    _ = try holder.write_body(id, .{ .bytes = "ab", .end = false });
    holder.wait_release(id);
    try testing.expect(holder.writable_unreported);
    // `State.write_body`: a write that found space ends the wait of its request.
    _ = try holder.write_body(id, .{ .bytes = "c", .end = false });
    try testing.expect(!holder.writable_unreported);
}

test "design §8 step 46: a route flushes 1,000 small messages while the engine holds runs" {
    // The owner's ruling of 2026-11-09: the response has a slot for each of sixteen runs, and the
    // engine holds eight until late acknowledgments. A flush past the sixteenth run adds its
    // bytes to the newest run, so no flush fails and the request is not cancelled.
    var fixture: FixtureOf(LongPool) = .{
        .app = .{ .stream_len = stream.varied_stream_len(long_messages), .message_len = stream.message_len_max, .varied = true, .flush = true },
        .holder = .{ .holds = true },
    };
    fixture.start();
    try testing.expectEqual(0, fixture.app.failed_flushes);
    try testing.expectEqual(0, fixture.holder.cancelled);
    // The first call filled the memory. The engine holds eight runs, and eight wait in the
    // response's other slots: the newest of them holds each message after the sixteenth.
    try testing.expectEqual(1, fixture.app.failed_writes);
    try testing.expectEqual(constants.limits.response_pieces_max, fixture.response().piece_count);
    try fixture.acknowledge_late();
    try fixture.expect_stream();
    try testing.expectEqual(0, fixture.app.failed_flushes);
    try testing.expectEqual(0, fixture.app.roomless_calls);
}

test "design §8 step 46: an engine that copies takes 1,000 flushed messages in one call" {
    // An engine that copies each run and takes all of it leaves no run in a slot, as h11 and h2 do
    // while they have space. So no flush finds a run in every slot, and the route ends in one
    // call, as it did before the ruling of 2026-11-09.
    var fixture: FixtureOf(LongPool) = .{
        .app = .{ .stream_len = stream.varied_stream_len(long_messages), .message_len = stream.message_len_max, .varied = true, .flush = true },
        .holder = .{ .holds = false },
    };
    fixture.start();
    try fixture.expect_stream();
    try testing.expectEqual(1, fixture.app.calls);
    try testing.expectEqual(0, fixture.app.failed_writes);
    try testing.expectEqual(0, fixture.app.failed_flushes);
    try testing.expectEqual(0, fixture.holder.release_waits);
}

test "decision 127: a route that flushed 20 messages ends once the engine releases a run" {
    for ([_]bool{ false, true }) |trailers| {
        var fixture: Fixture = .{
            .app = .{ .stream_len = short_messages * short_message_len, .message_len = short_message_len, .flush = true, .trailers = trailers, .end_again = true },
            .holder = .{ .holds = true, .runs_max = stream.runs_all },
        };
        fixture.start();
        // The engine took sixteen runs whole and holds each, so no slot is free. Each of the last
        // four flushes kept its bytes in the writer and returned no error. Then `end`, or
        // `trailers`, returned `error.Full` and changed nothing, and the route returned.
        try testing.expectEqual(constants.limits.response_pieces_max * short_message_len, fixture.holder.taken);
        try testing.expectEqual(1, fixture.app.calls);
        try testing.expectEqual(0, fixture.app.failed_writes);
        try testing.expectEqual(0, fixture.app.failed_flushes);
        try testing.expectEqual(1, fixture.app.failed_ends);
        try testing.expect(!fixture.holder.ended);
        try testing.expectEqual(0, fixture.holder.cancelled);
        // The response waits for a release. Its `writable` cuts the bytes kept into the slot the
        // release freed, and the route's next call ends the response.
        try testing.expect(fixture.holder.writable_unreported);
        try fixture.acknowledge_late();
        try fixture.expect_stream();
        try testing.expectEqual(2, fixture.app.calls);
        try testing.expectEqual(1, fixture.app.failed_ends);
        try testing.expectEqual(@intFromBool(trailers), fixture.holder.trailers);
    }
}

test "decision 127: a route that returns the Full of its end from next is cancelled" {
    for ([_]bool{ false, true }) |trailers| {
        var fixture: Fixture = .{
            .app = .{ .stream_len = short_messages * short_message_len, .message_len = short_message_len, .flush = true, .trailers = trailers },
            .holder = .{ .holds = true, .runs_max = stream.runs_all },
        };
        fixture.start();
        // Ruling 4: the head went out, so the router cancels a request whose route returns an
        // error.
        try testing.expectEqual(1, fixture.app.calls);
        try testing.expectEqual(1, fixture.holder.heads);
        try testing.expectEqual(1, fixture.holder.cancelled);
        try testing.expect(!fixture.holder.ended);
    }
}
