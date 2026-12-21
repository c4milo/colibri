//! The tests of the `--pattern` mode's check of a request's content (`server_session_answer.zig`,
//! design §8 step 81), over a stand-in engine that notes each response's status. A content is
//! checked at the offset each of its pieces holds, a request whose content differs from the
//! pattern gets a 422 with no content, and no other request shares its mark. One test holds
//! what each method's response is.
const std = @import("std");
const server = @import("server");
const constants = @import("../constants.zig");
const server_mode = @import("server_mode.zig");
const server_content_pattern = @import("server_content_pattern.zig");
const server_session_answer = @import("server_session_answer.zig");

const testing = std.testing;
const Answers = server_session_answer.Answers;

/// The responses a test's connection gets at most.
const responses_max = 4;
/// The status of a request whose content was not the pattern (RFC 9110 §15.5.21), and of a
/// CONNECT (RFC 9110 §15.6.2).
const refused: u16 = 422;
const not_implemented: u16 = 501;
const connection: server.ConnectionHandle = .{ .slot = 0, .generation = 1 };

/// Stands in for the engine: notes the status and the request of each response, and whether
/// its head ended it, and counts the bytes of content it took. Test-only.
const Engine = struct {
    statuses: [responses_max]u16 = undefined,
    numbers: [responses_max]u64 = undefined,
    ended: [responses_max]bool = undefined,
    count: usize = 0,
    content_len: usize = 0,

    pub fn respond(engine: *Engine, id: server.RequestId, head: server.ResponseHeader) server.SendError!void {
        engine.statuses[engine.count] = @intFromEnum(head.status);
        engine.numbers[engine.count] = id.number;
        engine.ended[engine.count] = head.end;
        engine.count += 1;
    }

    pub fn write_body(engine: *Engine, _: server.RequestId, content: server.ResponseBody) server.SendError!usize {
        engine.content_len += content.bytes.len;
        return content.bytes.len;
    }
};

/// A content of two periods and a part of a third, which `fresh` fills with the pattern.
var upload: [upload_periods * constants.request_content_period + upload_rest_len]u8 = undefined;
const upload_periods: usize = 2;
const upload_rest_len: usize = 100;
var answers: Answers align(@alignOf(Answers)) = undefined;

/// Answers that hold no request, in the `--pattern` mode, and the content with the pattern in it.
/// The caller clears the mode when its test ends.
fn fresh() void {
    server_mode.pattern_mode = true;
    server_content_pattern.fill(&upload);
    answers.reset(null);
}

/// The head of POST request `number` arrived, with content to come.
fn post(number: u64) void {
    var head: server.Request = undefined;
    head.id = .{ .connection = connection, .number = number };
    head.method = "POST";
    head.end = false;
    answers.on_request(&head);
}

/// `bytes` of request `number`'s content arrived, the last of it when `end` says so.
fn body(number: u64, bytes: []const u8, end: bool) void {
    answers.on_body(.{ .id = .{ .connection = connection, .number = number }, .bytes = bytes, .end = end });
}

test "design §8 step 81: a content that is the pattern gets 200, in whatever pieces it arrives" {
    fresh();
    defer server_mode.pattern_mode = false;
    var engine: Engine = .{};
    post(1);
    // The pieces end inside a period, at its end, and one byte after it.
    const period = constants.request_content_period;
    body(1, upload[0..100], false);
    body(1, upload[100..period], false);
    body(1, upload[period .. 2 * period + 1], false);
    body(1, upload[2 * period + 1 ..], true);
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(constants.response_status, engine.statuses[0]);
    try testing.expectEqual(server_mode.answer_body.len, engine.content_len);
}

test "design §8 step 81: one changed byte gets 422 with no content, and later bytes do not clear it" {
    fresh();
    defer server_mode.pattern_mode = false;
    var engine: Engine = .{};
    post(1);
    body(1, upload[0..100], false);
    upload[150] +%= 1;
    body(1, upload[100..200], false);
    // The rest is the pattern again.
    body(1, upload[200..], true);
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(refused, engine.statuses[0]);
    try testing.expectEqual(0, engine.content_len);
}

test "design §8 step 81: a content that lost its first byte gets 422, though each byte is the pattern's" {
    fresh();
    defer server_mode.pattern_mode = false;
    var engine: Engine = .{};
    post(1);
    body(1, upload[1..], true);
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(refused, engine.statuses[0]);
    // A piece that arrives twice moves every byte after it.
    post(2);
    body(2, upload[0..100], false);
    body(2, upload[0..100], false);
    body(2, upload[100..], true);
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(refused, engine.statuses[1]);
}

test "design §8 step 81: each request's content is checked at its own offset, and keeps its own mark" {
    fresh();
    defer server_mode.pattern_mode = false;
    var engine: Engine = .{};
    // Two requests are read at once, as two h2 streams are, and their pieces arrive in turns.
    post(1);
    post(2);
    body(1, upload[0..300], false);
    body(2, upload[0..50], false);
    body(1, upload[300..], true);
    // The second request's next piece is not where its content had read to.
    body(2, upload[60..], true);
    try testing.expectEqual(2, answers.write(&engine, connection).finished);
    try testing.expectEqualSlices(u64, &.{ 1, 2 }, engine.numbers[0..engine.count]);
    try testing.expectEqualSlices(u16, &.{ constants.response_status, refused }, engine.statuses[0..engine.count]);
    // The next request of the connection starts unmarked, at offset 0.
    post(3);
    body(3, &upload, true);
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(constants.response_status, engine.statuses[2]);
}

/// The head of request `number` arrived with no content to come, with `method`.
fn request(number: u64, method: []const u8) void {
    var head: server.Request = undefined;
    head.id = .{ .connection = connection, .number = number };
    head.method = method;
    head.end = true;
    answers.on_request(&head);
}

test "RFC 9110 §9.3.2, §9.3.6: HEAD's response ends at its head, CONNECT's is 501, and a GET's has content" {
    fresh();
    defer server_mode.pattern_mode = false;
    var engine: Engine = .{};
    request(1, "HEAD");
    request(2, "CONNECT");
    try testing.expectEqual(2, answers.write(&engine, connection).finished);
    // The engine is asked for no content of either response.
    try testing.expectEqual(0, engine.content_len);
    try testing.expectEqualSlices(u16, &.{ constants.response_status, not_implemented }, engine.statuses[0..engine.count]);
    try testing.expectEqualSlices(bool, &.{ true, true }, engine.ended[0..engine.count]);
    request(3, "GET");
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expect(!engine.ended[2] and engine.content_len == server_mode.answer_body.len);
}

test "design §8 step 81: without --pattern a request's content is not read, and gets 200" {
    fresh();
    server_mode.pattern_mode = false;
    var engine: Engine = .{};
    post(1);
    body(1, "any content at all", true);
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(constants.response_status, engine.statuses[0]);
    // A request with no content is the pattern's first no bytes.
    server_mode.pattern_mode = true;
    defer server_mode.pattern_mode = false;
    request(2, "GET");
    try testing.expectEqual(1, answers.write(&engine, connection).finished);
    try testing.expectEqual(constants.response_status, engine.statuses[1]);
}
