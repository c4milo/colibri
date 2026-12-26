//! The tests of `Response.place` and `Response.placed` (decision 195, design §8 step 135),
//! against the recorder of `response_test_support.zig`, whose `place` stands for the output of
//! a TCP connection.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const connection_errors = @import("../connection/connection_errors.zig");
const Response = @import("response.zig").Response;
const internal = @import("response_internal.zig");
const support = @import("response_test_support.zig");

const testing = std.testing;
const Fixture = support.Fixture;

/// Bytes of the space a test's engine gives. Test-only.
const space_len = 16;

/// A response over an engine that copies each write, as h11 does, and gives `space`. Its head and
/// the bytes "first" are out. Test-only.
fn start_placing(fixture: *Fixture, space: []u8) !*Response {
    fixture.recorder.copies = true;
    fixture.recorder.place = space;
    const response = fixture.start();
    try response.body().writeAll("first");
    try response.body().flush();
    try testing.expect(response.head_sent());
    return response;
}

test "decision 195: bytes placed reach the engine where the program wrote them, in the order of the calls" {
    var fixture: Fixture = .{};
    var space: [space_len]u8 = undefined;
    const response = try start_placing(&fixture, &space);
    const calls_before = fixture.recorder.count;
    const given = response.place(1).?;
    // The program gets the engine's whole space, which holds more than it asked.
    try testing.expectEqual(@as([*]u8, &space), given.ptr);
    try testing.expectEqual(space_len, given.len);
    @memcpy(given[0..6], "second");
    const before = internal.mark(response);
    try response.placed(6);
    // Design §8 step 46: a call that placed bytes wrote, so the router calls `next` again.
    try testing.expect(!internal.mark(response).eql(before));
    // The engine got no call of `write_body` for them.
    try testing.expectEqual(calls_before, fixture.recorder.count);
    try testing.expectEqual(1, fixture.recorder.placed_calls);
    try response.body().writeAll("third");
    try response.end();
    var out: [support.memory_len]u8 = undefined;
    const body, const ended = fixture.recorder.body_of(&out);
    try testing.expectEqualStrings("firstsecondthird", body);
    try testing.expect(ended);
}

test "decision 195: a response gives no space before its head, after its end, or for a wrapped body" {
    var fixture: Fixture = .{};
    var space: [space_len]u8 = undefined;
    fixture.recorder.copies = true;
    fixture.recorder.place = &space;
    const response = fixture.start();
    // RFC 9110 §6.3: the head goes before the content.
    try testing.expectEqual(null, response.place(1));
    try response.body().writeAll("first");
    try response.body().flush();
    try testing.expect(response.place(1) != null);
    try response.placed(0);
    // Design §8 step 25.6: a middleware's writer reads each byte of the body.
    var wrapper_memory: [space_len]u8 = undefined;
    var wrapper: std.Io.Writer = .fixed(&wrapper_memory);
    response.wrapped = &wrapper;
    try testing.expectEqual(null, response.place(1));
    response.wrapped = null;
    try testing.expect(response.place(1) != null);
    try response.placed(0);
    try response.end();
    // RFC 9110 §6.4.1: the content ended, and nothing follows it.
    try testing.expectEqual(null, response.place(1));
}

test "decision 195: a response gives no space while bytes wait in the writer or for the engine" {
    var fixture: Fixture = .{};
    var space: [space_len]u8 = undefined;
    const response = try start_placing(&fixture, &space);
    // Bytes in the writer go to the engine first.
    try response.body().writeAll("second");
    try testing.expectEqual(null, response.place(1));
    // RFC 9113 §6.9: an engine that takes no content keeps the run, which goes first too.
    fixture.recorder.space = 0;
    try response.body().flush();
    try testing.expect(internal.waiting(response));
    try testing.expectEqual(null, response.place(1));
    fixture.recorder.space = std.math.maxInt(usize);
    try testing.expect(!try internal.resume_writes(response));
    const given = response.place(1).?;
    @memcpy(given[0..5], "third");
    try response.placed(5);
    var out: [support.memory_len]u8 = undefined;
    const body, _ = fixture.recorder.body_of(&out);
    try testing.expectEqualStrings("firstsecondthird", body);
}

test "decision 195: a space with fewer bytes than the program asks is none" {
    var fixture: Fixture = .{};
    var space: [space_len]u8 = undefined;
    const response = try start_placing(&fixture, &space);
    try testing.expectEqual(null, response.place(space_len + 1));
    try testing.expectEqual(space_len, response.place(space_len).?.len);
    try response.placed(space_len);
    try testing.expectEqual(1, fixture.recorder.placed_calls);
}

test "decision 195: a count of no bytes gives the space back and calls no engine" {
    var fixture: Fixture = .{};
    var space: [space_len]u8 = undefined;
    const response = try start_placing(&fixture, &space);
    try testing.expect(response.place(1) != null);
    const before = internal.mark(response);
    // The engine would fail a call, and gets none.
    fixture.recorder.failure = error.ConnectionClosed;
    try response.placed(0);
    fixture.recorder.failure = null;
    try testing.expect(internal.mark(response).eql(before));
    try testing.expectEqual(0, fixture.recorder.placed_calls);
    // The space is back, so the program may ask again, or write through the body.
    try testing.expect(response.place(1) != null);
    try response.placed(0);
    try response.body().writeAll("second");
    try response.body().flush();
}

test "RFC 9112 §6.2: the engine's refusal of bytes placed comes back, and counts none" {
    var fixture: Fixture = .{};
    var space: [space_len]u8 = undefined;
    const response = try start_placing(&fixture, &space);
    try testing.expect(response.place(1) != null);
    const before = internal.mark(response);
    fixture.recorder.failure = error.ContentLengthMismatch;
    try testing.expectError(error.ContentLengthMismatch, response.placed(1));
    try testing.expect(internal.mark(response).eql(before));
}

/// An engine with the three calls that write a response, and no call that gives space.
const Plain = struct {
    heads: usize = 0,

    pub fn respond(plain: *Plain, _: event.RequestId, _: event.ResponseHeader) connection_errors.SendError!void {
        plain.heads += 1;
    }

    pub fn write_body(_: *Plain, _: event.RequestId, body: event.ResponseBody) connection_errors.SendError!usize {
        return body.bytes.len;
    }

    pub fn write_trailers(_: *Plain, _: event.RequestId, _: []const http.Field) connection_errors.SendError!void {}
};

test "decision 195: an engine with no call that gives space gives none, and counts no byte" {
    var plain: Plain = .{};
    var memory: [support.memory_len]u8 = undefined;
    var response: Response = undefined;
    const sink = internal.Sink.init(Plain, &plain);
    internal.init(&response, sink, @bitCast(@as(u128, 0)), &memory);
    try response.body().writeAll("first");
    try response.body().flush();
    try testing.expectEqual(1, plain.heads);
    try testing.expectEqual(null, response.place(1));
    try testing.expectError(error.RequestUnknown, sink.placed_body(sink.context, response.id, 1));
}
