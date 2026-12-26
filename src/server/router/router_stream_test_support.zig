//! What the tests of a long response through a stream route share (design §8 step 46): a route
//! that writes a response many times longer than `response_buffer_bytes` through `body()`, one message
//! at a time, and an engine that reads each run in place until the test acknowledges it, as h3
//! does (RFC 9000 §3.1), or copies each run at once, as h11 and h2 do. The engine records each
//! byte it took, and checks that no run it holds changes before its release. Test-only.
const std = @import("std");
const http = @import("http");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const connection_errors = @import("../connection/connection_errors.zig");
const Response = @import("../response/response.zig").Response;
const RequestContext = @import("../request_context.zig").RequestContext;

/// The messages of the longest response a test's route writes, bytes of its longest message, and
/// bytes of that response at most. Test-only.
pub const messages_max = 1000;
pub const message_len_max = 128;
pub const stream_len_max = messages_max * message_len_max;
/// Bytes of the shortest message of a response whose messages vary, the lengths such a message
/// can have, and the step from one message's length to the next, which shares no factor with
/// that count.
pub const message_len_min = 7;
const varied_lengths = message_len_max - message_len_min + 1;
const varied_step = 37;
/// The runs the engine holds at most unless a test says more, as an h3 response holds 16 runs,
/// two for each DATA frame. And the runs of an engine that holds every run it takes: one for each
/// slot of a `Response`, which frees a slot only at a release.
const runs_h3 = 8;
pub const runs_all = constants.limits.response_pieces_max;
/// The trailer section of a route that ends with one.
const trailer_lines = [_]http.Field{.{ .name = "checksum", .value = "1" }};
/// The prime that `octet_at` counts modulo, so no message repeats the one before it.
const pattern_period = 251;

/// The byte at `offset` of each test's response.
pub fn octet_at(offset: usize) u8 {
    return @intCast(offset % pattern_period);
}

/// Whether `bytes` is the start of each test's response, `len` bytes long.
pub fn is_stream(bytes: []const u8, len: usize) bool {
    if (bytes.len != len) return false;
    for (bytes, 0..) |octet, offset| {
        if (octet != octet_at(offset)) return false;
    }
    return true;
}

/// Bytes of message `index` of a response whose messages vary: each length from
/// `message_len_min` to `message_len_max`, in an order that repeats after `varied_lengths`.
pub fn varied_len(index: usize) usize {
    return message_len_min + (index * varied_step) % varied_lengths;
}

/// Bytes of the first `count` messages of a response whose messages vary.
pub fn varied_stream_len(count: usize) usize {
    var len: usize = 0;
    for (0..count) |index| len += varied_len(index);
    return len;
}

/// What a test sets for its route, and what the route did.
pub const App = struct {
    /// Bytes of the response and of each message, whether each message has the length that
    /// `varied_len` gives in place of `message_len`, and whether the route flushes each message,
    /// so that each is a run of its own.
    stream_len: usize,
    message_len: usize,
    varied: bool = false,
    flush: bool = false,
    /// Whether the route, after a write that failed, writes the next byte of the response alone
    /// and flushes it, as a route does that sends a short message while a long one waits.
    octet_after_failure: bool = false,
    /// Whether the route ends with a trailer section, and whether it returns with no error from
    /// an end that changed nothing, and ends again in its next call.
    trailers: bool = false,
    end_again: bool = false,
    /// The calls of `next`, those that found the writer with no space, the writes that
    /// failed, which the route makes again in a later call, the flushes that failed, the bytes
    /// written alone after a write that failed, and the ends that changed nothing.
    calls: usize = 0,
    roomless_calls: usize = 0,
    failed_writes: usize = 0,
    failed_flushes: usize = 0,
    octets_after_failure: usize = 0,
    failed_ends: usize = 0,
};

/// Writes `App.stream_len` bytes, `App.message_len` at a time, and ends the response. A message
/// that does not fit is written again in the next call.
pub const Stream = struct {
    pub const State = struct { written: usize = 0, messages: usize = 0 };

    pub fn on_request(_: *App, _: *RequestContext, _: *State, _: *const event.Request, _: *Response) !void {}

    pub fn next(app: *App, _: *RequestContext, state: *State, response: *Response) !void {
        app.calls += 1;
        const writer = response.body();
        if (writer.unusedCapacityLen() == 0) app.roomless_calls += 1;
        var message: [message_len_max]u8 = undefined;
        // Bounded: each pass writes one message of one byte at least.
        for (0..stream_len_max) |_| {
            if (state.written == app.stream_len) return end_response(app, response);
            const next_len = if (app.varied) varied_len(state.messages) else app.message_len;
            const len = @min(next_len, app.stream_len - state.written);
            for (message[0..len], state.written..) |*octet, offset| octet.* = octet_at(offset);
            writer.writeAll(message[0..len]) catch {
                app.failed_writes += 1;
                return write_octet_after_failure(app, state, writer, message[0]);
            };
            state.written += len;
            state.messages += 1;
            if (app.flush) try flush_message(app, writer);
        }
    }
};

/// Ends the response, with a trailer section when the test asks for one. `error.Full` and
/// `error.NoSpaceLeft` say that the call changed nothing. A route that the test lets end again
/// returns with no error, and its next call ends the response. Else it returns the error.
fn end_response(app: *App, response: *Response) !void {
    const ended = if (app.trailers) response.trailers(&trailer_lines) else response.end();
    ended catch |failure| {
        if (!app.end_again or (failure != error.Full and failure != error.NoSpaceLeft)) return failure;
        app.failed_ends += 1;
    };
}

/// Writes `octet`, the next of the response, alone after a write that failed, and flushes it, when
/// the test asks for it. The engine takes that run whole, after the response began its wait for a
/// release.
fn write_octet_after_failure(app: *App, state: *Stream.State, writer: *std.Io.Writer, octet: u8) !void {
    if (!app.octet_after_failure) return;
    writer.writeAll(&.{octet}) catch return;
    state.written += 1;
    app.octets_after_failure += 1;
    try flush_message(app, writer);
}

/// Flushes the message the route just wrote, and counts a flush that fails.
fn flush_message(app: *App, writer: *std.Io.Writer) !void {
    writer.flush() catch |failure| {
        app.failed_flushes += 1;
        return failure;
    };
}

/// An engine that takes every body byte, and holds each run in place until `acknowledge` releases
/// it when `holds` is set. It has a `writable` to report once a write found no space, or once the
/// response asked for one at a release. A write it takes whole ends that wait, as the engine's
/// `write_body` does: the engine keeps one wait for a request, and a write that found space waits
/// for none.
pub const Holder = struct {
    holds: bool,
    /// The runs the engine holds at most: `runs_all` for an engine that holds every run it takes.
    runs_max: usize = runs_h3,
    stream: [stream_len_max]u8 = undefined,
    taken: usize = 0,
    acknowledged: usize = 0,
    runs: [runs_all][]const u8 = undefined,
    run_offsets: [runs_all]usize = undefined,
    runs_len: usize = 0,
    heads: usize = 0,
    trailers: usize = 0,
    ended: bool = false,
    user_data: usize = 0,
    cancelled: usize = 0,
    /// The bytes of the last `expect_body`, or null before one (decision 179 as amended).
    expected_body: ?u64 = null,
    release_waits: usize = 0,
    writable_unreported: bool = false,
    /// Whether a run the engine held changed before its release.
    overwritten: bool = false,

    pub fn respond(holder: *Holder, _: event.RequestId, response: event.ResponseHeader) connection_errors.SendError!void {
        holder.heads += 1;
        holder.ended = response.end;
    }

    pub fn write_body(holder: *Holder, _: event.RequestId, body: event.ResponseBody) connection_errors.SendError!usize {
        holder.check();
        if (body.bytes.len > 0) {
            const full = holder.holds and holder.runs_len == holder.runs_max;
            holder.writable_unreported = holder.writable_unreported or full;
            // RFC 9000 §3.1: a run leaves only once the peer acknowledges it.
            if (full) return error.Blocked;
            @memcpy(holder.stream[holder.taken..][0..body.bytes.len], body.bytes);
            if (holder.holds) holder.hold(body.bytes);
            holder.taken += body.bytes.len;
        }
        holder.ended = body.end;
        holder.writable_unreported = false;
        return body.bytes.len;
    }

    pub fn write_trailers(holder: *Holder, _: event.RequestId, _: []const http.Field) connection_errors.SendError!void {
        holder.trailers += 1;
        holder.ended = true;
        holder.writable_unreported = false;
    }

    pub fn set_user_data(holder: *Holder, _: event.RequestId, user_data: usize) error{RequestUnknown}!void {
        holder.user_data = user_data;
    }

    pub fn cancel(holder: *Holder, _: event.RequestId) void {
        holder.cancelled += 1;
    }

    pub fn expect_body(holder: *Holder, _: event.RequestId, len: u64) void {
        holder.expected_body = len;
    }

    pub fn held_len(holder: *Holder, _: event.RequestId) usize {
        if (!holder.holds) return 0;
        return holder.taken - holder.acknowledged;
    }

    pub fn wait_release(holder: *Holder, _: event.RequestId) void {
        holder.release_waits += 1;
        holder.writable_unreported = true;
    }

    /// Acknowledges `count` more bytes, and drops each run they cover whole.
    pub fn acknowledge(holder: *Holder, count: usize) void {
        holder.check();
        std.debug.assert(holder.acknowledged + count <= holder.taken);
        holder.acknowledged += count;
        var dropped: usize = 0;
        for (holder.runs[0..holder.runs_len], holder.run_offsets[0..holder.runs_len]) |run, offset| {
            if (offset + run.len > holder.acknowledged) break;
            dropped += 1;
        }
        const rest = holder.runs_len - dropped;
        @memmove(holder.runs[0..rest], holder.runs[dropped..holder.runs_len]);
        @memmove(holder.run_offsets[0..rest], holder.run_offsets[dropped..holder.runs_len]);
        holder.runs_len = rest;
    }

    /// The bytes of the oldest run held, or 0.
    pub fn oldest_len(holder: *const Holder) usize {
        if (holder.runs_len == 0) return 0;
        return holder.run_offsets[0] + holder.runs[0].len - holder.acknowledged;
    }

    fn hold(holder: *Holder, bytes: []const u8) void {
        holder.runs[holder.runs_len] = bytes;
        holder.run_offsets[holder.runs_len] = holder.taken;
        holder.runs_len += 1;
    }

    /// Notes a held run whose bytes differ from those the engine took.
    fn check(holder: *Holder) void {
        for (holder.runs[0..holder.runs_len], holder.run_offsets[0..holder.runs_len]) |run, offset| {
            if (!std.mem.eql(u8, run, holder.stream[offset..][0..run.len])) holder.overwritten = true;
        }
    }
};
