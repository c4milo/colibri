//! The responses one connection of the test-only server has to write (`server_session.zig`): each
//! request is answered with 200 and `response_body` once it is read whole, oldest first. In the
//! `--echo` mode an h11 request is answered with its echo (`../h11/h11_echo.zig`) instead. The
//! server opens no tunnel, so a CONNECT is answered 501 in every mode. In the `--pattern` mode a
//! request whose content is not the content pattern is answered 422 (`server_content_pattern.zig`,
//! design §8 step 81).
//!
//! `write` answers through the calls every program makes on the server's engine, by the
//! request's id. One response waits for the one before it, so a response the connection has no
//! space or window for holds every later one of its connection, and no other connection's. Split
//! off `server_session.zig` for length.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const h2 = @import("h2");
const constants = @import("../constants.zig");
const h11_echo = @import("../h11/h11_echo.zig");
const server_mode = @import("server_mode.zig");
const server_content_pattern = @import("server_content_pattern.zig");

const http = h2.http;

comptime {
    // The engine holds `tcp_requests_max` open requests of a connection and refuses one more
    // itself, so the queues below, which hold the open requests alone, always have space.
    assert(constants.unanswered_requests_max > server.constants.limits.tcp_requests_max);
}

/// What the response to a request is.
const Answer = enum(u8) {
    /// 200 with the content.
    content,
    /// 200 with the same fields and no content, to HEAD (RFC 9110 §9.3.2).
    no_content,
    /// 501 with no content, to CONNECT (RFC 9110 §9.3.6, §15.6.2).
    not_implemented,
    /// 422 with no content: in the `--pattern` mode, the request's content was not the pattern
    /// (RFC 9110 §15.5.21).
    content_refused,
};

/// A request read or being read, and what its response is.
const Request = struct {
    number: u64,
    answer: Answer,
    /// Where in the content pattern's period the next byte of content is. Only the `--pattern`
    /// mode reads it. It is one byte, so a request is no larger than without it.
    content_phase: u8 = 0,
};

comptime {
    // A phase is an offset modulo the period, which a byte holds.
    assert(constants.request_content_period <= std.math.maxInt(u8) + 1);
}

/// The media type of an echo (RFC 9110 §8.3), and the status of one too large to keep (RFC 9110
/// §15.5.14).
const echo_content_type = "application/json";
const too_large_status: u16 = 413;

/// The answer to CONNECT, a tunnel the server does not implement (RFC 9110 §9.3.6, §15.6.2).
const not_implemented_status: u16 = 501;

/// The answer of the `--pattern` mode to a request whose content is not the content pattern: the
/// request is well formed, and the server cannot take what it carries (RFC 9110 §15.5.21).
const content_refused_status: u16 = 422;

/// What one `write` did: the responses it finished, and whether the engine took anything, which
/// the connection then has for its socket.
pub const Written = struct {
    finished: usize,
    wrote: bool,
};

pub const Answers = struct {
    /// Requests whose head arrived and whose end has not, and requests read whole whose response is
    /// not written whole, oldest first.
    reading: [constants.unanswered_requests_max]Request,
    reading_count: u32,
    unanswered: [constants.unanswered_requests_max]Request,
    unanswered_count: u32,
    /// Whether the response to the oldest request in `unanswered` has its head written, and bytes
    /// of its content sent.
    head_written: bool,
    content_sent: usize,
    /// Whether the engine took a head or content since `write` began.
    wrote: bool,
    /// Where the `--echo` mode keeps the request it returns, or null in every other mode.
    echo: ?*h11_echo.Echo,

    /// Holds no request, for a connection the listener just accepted.
    pub fn reset(answers: *Answers, echo: ?*h11_echo.Echo) void {
        answers.reading_count = 0;
        answers.unanswered_count = 0;
        answers.head_written = false;
        answers.content_sent = 0;
        answers.wrote = false;
        answers.echo = echo;
    }

    /// A request's head arrived. Its bytes are valid until the engine's next call, so the echo
    /// copies them now.
    pub fn on_request(answers: *Answers, request: *const server.Request) void {
        if (answers.echo) |echo| echo.begin(.{
            .method = request.method,
            .target = request.target,
            .version = .{ .major = request.version.major, .minor = request.version.minor },
        }, request.headers.lines);
        const method = http.method.standard(request.method);
        const answer: Answer = if (method == .head) .no_content else if (method == .connect) .not_implemented else .content;
        const read: Request = .{ .number = request.id.number, .answer = answer };
        if (request.end) answers.queue_answer(read) else answers.start_reading(read);
    }

    /// Bytes of a request's content arrived, which the echo keeps, and which the `--pattern`
    /// mode checks.
    pub fn on_body(answers: *Answers, body: server.RequestBody) void {
        if (answers.echo) |echo| echo.add(body.bytes);
        if (server_mode.pattern_mode) answers.check_content(body);
        if (body.end) answers.finish_reading(body.id.number);
    }

    /// Checks the bytes of `body` against the content pattern, at the offset its request has
    /// read to. One byte that differs marks the request, and no later byte clears the mark.
    fn check_content(answers: *Answers, body: server.RequestBody) void {
        const index = find(answers.reading[0..answers.reading_count], body.id.number) orelse return;
        const request = &answers.reading[index];
        // The pattern repeats each period, so the offset's phase places every byte.
        const phase: usize = request.content_phase;
        if (!server_content_pattern.matches(body.bytes, phase)) request.answer = .content_refused;
        request.content_phase = @intCast((phase + body.bytes.len) % constants.request_content_period);
    }

    fn start_reading(answers: *Answers, request: Request) void {
        assert(answers.reading_count < answers.reading.len);
        answers.reading[answers.reading_count] = request;
        answers.reading_count += 1;
    }

    /// The request `number` ended, so its response waits to be written.
    pub fn finish_reading(answers: *Answers, number: u64) void {
        const index = find(answers.reading[0..answers.reading_count], number) orelse return;
        const request = answers.reading[index];
        remove(&answers.reading, &answers.reading_count, index);
        answers.queue_answer(request);
    }

    fn queue_answer(answers: *Answers, request: Request) void {
        assert(answers.unanswered_count < answers.unanswered.len);
        if (answers.echo) |echo| echo.finish();
        answers.unanswered[answers.unanswered_count] = request;
        answers.unanswered_count += 1;
    }

    /// The request `number` ended before its response: the peer reset it, the connection refused
    /// it, or the connection stopped first.
    pub fn forget(answers: *Answers, number: u64) void {
        if (find(answers.reading[0..answers.reading_count], number)) |index| remove(&answers.reading, &answers.reading_count, index);
        const index = find(answers.unanswered[0..answers.unanswered_count], number) orelse return;
        if (index == 0) {
            answers.finish_oldest();
            return;
        }
        remove(&answers.unanswered, &answers.unanswered_count, index);
    }

    /// Writes as much of the responses to the requests in `unanswered` as `engine` takes for
    /// `connection`, oldest first.
    pub fn write(answers: *Answers, engine: anytype, connection: server.ConnectionHandle) Written {
        answers.wrote = false;
        var finished: usize = 0;
        for (0..constants.unanswered_requests_max) |_| {
            if (answers.unanswered_count == 0) break;
            if (!answers.write_oldest(engine, connection)) break;
            finished += 1;
        }
        return .{ .finished = finished, .wrote = answers.wrote };
    }

    /// Writes what is left of the response to the oldest request in `unanswered`, and returns
    /// whether it is written whole.
    fn write_oldest(answers: *Answers, engine: anytype, connection: server.ConnectionHandle) bool {
        const oldest = answers.unanswered[0];
        const id: server.RequestId = .{ .connection = connection, .number = oldest.number };
        if (!answers.head_written) {
            answers.write_head(engine, id, oldest) catch |failure| return answers.write_failed(failure);
            answers.head_written = true;
            answers.wrote = true;
            if (oldest.answer != .content or answers.echo_refused()) {
                answers.finish_oldest();
                return true;
            }
        }
        const octets = answers.content();
        const taken = engine.write_body(id, .{ .bytes = octets[answers.content_sent..], .end = true }) catch |failure| {
            return answers.write_failed(failure);
        };
        answers.content_sent += taken;
        answers.wrote = true;
        if (answers.content_sent < octets.len) return false;
        answers.finish_oldest();
        return true;
    }

    /// Writes the head of the response to `request`: 200 with its content's fields, or, when the
    /// echo could not keep the request's content, 413 with none (RFC 9110 §15.5.14), or 501 with
    /// none to a CONNECT, or 422 with none to a request whose content was not the pattern.
    fn write_head(answers: *Answers, engine: anytype, id: server.RequestId, request: Request) server.SendError!void {
        const head_only = switch (request.answer) {
            .content => false,
            .no_content => true,
            .not_implemented => return engine.respond(id, .{ .status = @enumFromInt(not_implemented_status), .end = true }),
            .content_refused => return engine.respond(id, .{ .status = @enumFromInt(content_refused_status), .end = true }),
        };
        // Decision 101: the fixed answer may be coded, and an echo goes out as it arrived.
        const echo = answers.echo orelse return engine.respond(id, .{ .status = @enumFromInt(constants.response_status), .headers = &server_mode.answer_fields, .end = head_only, .codable = true });
        if (echo.body_too_long) return engine.respond(id, .{ .status = @enumFromInt(too_large_status), .end = true });
        var digits: [constants.content_length_digits_max]u8 = undefined;
        const length = std.fmt.bufPrint(&digits, "{d}", .{echo.written().len}) catch unreachable;
        const fields = [_]server.Header{
            .{ .name = "content-type", .value = echo_content_type },
            .{ .name = "content-length", .value = length },
        };
        return engine.respond(id, .{ .status = @enumFromInt(constants.response_status), .headers = &fields, .end = head_only });
    }

    fn echo_refused(answers: *const Answers) bool {
        const echo = answers.echo orelse return false;
        return echo.body_too_long;
    }

    /// The content of the response that `write_oldest` writes: the request's echo in the `--echo`
    /// mode, and the server's answer otherwise, `response_body` or `--body`'s bytes.
    fn content(answers: *const Answers) []const u8 {
        const echo = answers.echo orelse return server_mode.answer_body;
        return echo.written();
    }

    /// What a write that failed means for the oldest response: it waits for space or a window,
    /// which the engine reports with `writable`, or the request is gone and so is its response.
    fn write_failed(answers: *Answers, failure: server.SendError) bool {
        switch (failure) {
            error.NoSpaceLeft, error.Blocked => return false,
            error.RequestUnknown, error.ConnectionClosed, error.SectionOutOfOrder => {
                answers.finish_oldest();
                return true;
            },
            // The response is the same valid one every time.
            else => unreachable,
        }
    }

    /// Drops the oldest request in `unanswered`, its response written or gone, and makes the next
    /// one the oldest.
    fn finish_oldest(answers: *Answers) void {
        remove(&answers.unanswered, &answers.unanswered_count, 0);
        answers.head_written = false;
        answers.content_sent = 0;
    }
};

fn find(requests: []const Request, number: u64) ?usize {
    for (requests, 0..) |request, index| {
        if (request.number == number) return index;
    }
    return null;
}

fn remove(requests: *[constants.unanswered_requests_max]Request, count: *u32, index: usize) void {
    assert(index < count.*);
    for (index + 1..count.*) |next| requests[next - 1] = requests[next];
    count.* -= 1;
}

test {
    _ = @import("server_session_answer_test.zig");
}
