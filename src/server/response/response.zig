//! `server.Response`: the response to one request, which a route writes (decision 127, design §8
//! step 25.2). The router places one in each request's entry, over the entry's response memory,
//! and passes a pointer to it. A program never makes one.
//!
//! A function route and each callback of a stream route write the same type, as each middleware
//! hook and the route table's `error_handler` do (decision 163 ruling 6). The router ends a
//! function route's response when the function returns. A stream route ends its response itself.
//! Else the router ends it once the request body ended and `on_data` ran with the last piece,
//! unless the route declares `next`.
//!
//! A program sets `status`, adds headers with `header`, writes the body through the
//! `std.Io.Writer` that `body` returns, and calls `end`, or `trailers` to end with a trailer
//! section. `write_kept` sends bytes the program keeps, with no copy. The head goes to the engine
//! with the first bytes of the body that go, or with `end`.
//!
//! The bytes of `body` go into the entry's memory after the headers. The body's writer writes
//! again into memory whose bytes the engine released (decisions 103 and 127 as amended, design §8
//! step 46): at once over h11 and h2, and over h3 once the peer acknowledged them. So
//! `response_buffer_bytes` bounds the bytes in flight, not the response. One `writeAll` of one slice
//! goes into the memory whole, or fails with `error.WriteFailed` and writes nothing, and a stream
//! route writes it again in `next`.
//!
//! A `flush` makes a run of the bytes the body's writer holds. The response has
//! `response_pieces_max` slots for the runs the engine has not released. With a run in each slot,
//! a `flush` adds its bytes to the newest run (the owner's ruling of 2026-11-09). A run the
//! engine took whole takes none, and a run of `write_kept` takes none. The bytes then stay in the
//! writer until a slot is free, and that `flush` fails only when the memory is full too. A
//! `flush` that fails keeps its bytes, and the response sends them later.
//!
//! A middleware's `wrap_response` may wrap the body's writer (design §8 step 25.6). `body` then
//! returns the wrapper, and `end` and `trailers` only record that the response ends: the router
//! ends it once each wrapper wrote the bytes it still holds.
//!
//! When the engine takes less than the response offers, the rest waits in the response. The router
//! sends it on the request's `writable`, so a call that queues returns with no error.
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const internal = @import("response_internal.zig");

pub const Response = struct {
    /// The status of the head, which a program sets before the head goes out. The engine refuses
    /// a code outside 100 to 599 (RFC 9110 §15), and a 101 to a request that did not ask the
    /// WebSocket upgrade (RFC 9110 §7.8, decision 191).
    status: http.Status = .ok,

    // Each field below is colibri's. A program reads none of them.
    sink: internal.Sink,
    id: event.RequestId,
    /// The entry's response memory: header and trailer names and values, then the body.
    memory: []u8,
    /// The writer `body` returns. Its buffer is the part of `memory` that no run holds yet.
    writer: std.Io.Writer,
    /// Bytes at the front of `memory` that header names and values hold.
    header_len: usize = 0,
    /// The headers, then the trailers.
    lines: [constants.limits.response_headers_max]http.Field = undefined,
    header_count: u8 = 0,
    trailer_count: u8 = 0,
    /// The runs of body bytes, in order, and how far the engine took them.
    pieces: [constants.limits.response_pieces_max][]const u8 = undefined,
    piece_count: u8 = 0,
    piece_sent: u8 = 0,
    piece_offset: usize = 0,
    /// The runs before `piece_released` the engine released, whose memory the writer may write
    /// again: `released_len` of the `taken_len` bytes the engine took (design §8 step 46).
    piece_released: u8 = 0,
    taken_len: u64 = 0,
    released_len: u64 = 0,
    /// The response asked the engine for a `writable` once it releases bytes.
    release_waited: bool = false,
    /// A cut found a run in every slot, and none took its bytes: they stay in the writer, and the
    /// next `writable` cuts again (the owner's ruling of 2026-11-09).
    cut_pending: bool = false,
    /// The Content-Length value `end` adds to a head that carries the whole body.
    length_digits: [internal.length_digits_max]u8 = undefined,
    body_started: bool = false,
    head_out: bool = false,
    ended: bool = false,
    trailers_unsent: bool = false,
    complete: bool = false,
    /// The bytes of the space that `place` gave, until `placed` gives it back (decision 195).
    place_len: usize = 0,
    /// The writer of the last middleware's `wrap_response`, which `body` returns in place of
    /// `writer` (design §8 step 25.6), or null.
    wrapped: ?*std.Io.Writer = null,
    /// How the program ended a wrapped response, which the router completes once the wrappers
    /// finish.
    end_asked: internal.EndAsked = .none,
    /// A callback set the request's timer, which has not passed (decision 192). The router
    /// neither ends nor cancels a response that waits for it.
    timer_set: bool = false,

    /// What `header`, `write_kept`, `end` and `trailers` return.
    pub const Error = internal.Error;

    /// Adds one header to the head. Each name and value is copied into the entry's memory. A
    /// header after the body started is refused, as is one past `response_headers_max`.
    pub fn header(response: *Response, name: []const u8, value: []const u8) Error!void {
        // RFC 9110 §6.3: header fields go before the content.
        if (response.body_started) return error.SectionOutOfOrder;
        // RFC 9110 §5.4: a section has no predefined limit, so colibri's applies to what it sends.
        if (response.header_count == constants.limits.response_headers_max) return error.SectionTooLarge;
        const copied = try internal.copy_line(response, response.header_len, name, value);
        response.lines[response.header_count] = copied.field;
        response.header_count += 1;
        response.header_len = copied.end;
    }

    /// The writer of the body, over the entry's memory after the headers. Its first call closes
    /// the headers. One `writeAll` of one slice that does not fit the memory the engine released,
    /// or a write after `end`, fails with `error.WriteFailed` and writes nothing.
    pub fn body(response: *Response) *std.Io.Writer {
        if (!response.body_started) internal.start_body(response);
        return response.wrapped orelse &response.writer;
    }

    /// Sends `bytes` after the body written so far, with no copy. The program keeps them valid
    /// until the request's `finished`. The head goes out first, when it has not. With a run in
    /// every slot it returns `error.Full` and adds none of `bytes`, and the program calls it
    /// again at the request's next `writable`.
    pub fn write_kept(response: *Response, bytes: []const u8) Error!void {
        // RFC 9110 §6.4.1: the content ended, and nothing follows it.
        if (response.ended or response.end_asked != .none) return error.SectionOutOfOrder;
        if (!response.body_started) internal.start_body(response);
        // Design §8 step 25.6: a wrapper sees each byte, so the bytes are copied through it.
        if (response.wrapped) |wrapper| return wrapper.writeAll(bytes) catch error.NoSpaceLeft;
        try internal.cut(response);
        try internal.add_piece(response, bytes);
        try internal.push_open(response);
    }

    /// Space of `len_min` bytes or more where the connection's next bytes go, or null. The
    /// program writes bytes of the body at its start and calls `placed` with their count,
    /// before any other call of the response. The engine then sends them with no copy of its
    /// own (decision 195).
    ///
    /// Null says that the bytes go through `body`, as before. The response gives space once its
    /// head went out, while no byte of the body waits in the writer or for the engine, no
    /// middleware wraps the body, and the response is open. The connection gives space to an
    /// uncoded response over HTTP/1.1 whose content is not chunked: a tunnel, a body with a
    /// Content-Length, and one that the close ends.
    pub fn place(response: *Response, len_min: usize) ?[]u8 {
        assert(len_min > 0 and response.place_len == 0);
        if (!internal.places(response)) return null;
        const space = response.sink.place_body(response.sink.context, response.id, len_min) orelse return null;
        assert(space.len >= len_min);
        response.place_len = space.len;
        return space;
    }

    /// Adds to the body the first `len` bytes of the space that the last `place` gave, which the
    /// program wrote, and gives the space back. The bytes count against a Content-Length as
    /// those of `body` do.
    pub fn placed(response: *Response, len: usize) Error!void {
        assert(response.place_len > 0 and len <= response.place_len);
        response.place_len = 0;
        if (len == 0) return;
        try response.sink.placed_body(response.sink.context, response.id, len);
        // Only a TCP connection gives space, and it holds no byte of the response's memory, so
        // each run the engine took stays released (`response_ring.reclaim`).
        response.taken_len += len;
    }

    /// Ends the response. A head that has not gone out carries the whole body, so `end` adds its
    /// Content-Length when the program set none. While the writer keeps the bytes of a `flush`
    /// that found a run in every slot, `end` returns `error.Full` and changes nothing. The
    /// program calls it again at the request's next `writable`.
    pub fn end(response: *Response) Error!void {
        // RFC 9110 §6.4.1: the content ended, and nothing follows it.
        if (response.ended or response.end_asked != .none) return error.SectionOutOfOrder;
        if (!response.body_started) internal.start_body(response);
        // Design §8 step 25.6: the router ends a wrapped response once each wrapper finishes.
        if (response.wrapped != null) {
            response.end_asked = .end;
            return;
        }
        return internal.end_now(response);
    }

    /// Ends the response with a trailer section (RFC 9110 §6.5). Each name and value is copied into
    /// the entry's memory after the body. It returns `error.Full` as `end` does, and
    /// `error.NoSpaceLeft` while that memory has no space for the section. After either, the
    /// response is open and has no trailer, and the program calls `trailers` again.
    pub fn trailers(response: *Response, headers: []const http.Field) Error!void {
        // RFC 9110 §6.4.1: the content ended, and nothing follows it.
        if (response.ended or response.end_asked != .none) return error.SectionOutOfOrder;
        // RFC 9110 §5.4: a section has no predefined limit, so colibri's applies to what it sends.
        // The count comes before the cut, so a refused section leaves the body's bytes in the
        // writer, and no run that nothing sends (https://github.com/c4milo/colibri/issues/132).
        if (response.header_count + headers.len > constants.limits.response_headers_max) return error.SectionTooLarge;
        if (!response.body_started) internal.start_body(response);
        // Design §8 step 25.6: the trailers wait at the end of the memory while the wrappers
        // finish, since the program's slices may not live that long.
        if (response.wrapped != null) {
            try internal.copy_trailers_last(response, headers);
            response.end_asked = .trailers;
            return;
        }
        try internal.cut(response);
        try internal.copy_trailers(response, headers);
        return internal.trailers_now(response);
    }

    /// Sets the request's timer (decision 192): a stream route's `on_timer` runs once, when
    /// `after_ns` nanoseconds have passed since the instant of the event that the callback
    /// handles. A request has one timer, so a call replaces the timer before it, and null drops
    /// it. The timer ends with the request, and `on_timer` does not run after the response
    /// ended. A route sees no clock: one that counts time adds the spans of the timers that
    /// passed. The router holds a response that waits for its timer: it neither ends nor
    /// cancels it once the request body ended.
    pub fn set_timer(response: *Response, after_ns: ?u64) void {
        response.timer_set = after_ns != null;
        response.sink.set_timer(response.sink.context, response.id, after_ns);
    }

    /// Whether the head went to the engine. Before it has, the program may still choose the
    /// status, which an error function does.
    pub fn head_sent(response: *const Response) bool {
        return response.head_out;
    }
};

test "decisions 127 and 192: Response exports header, body, write_kept, end, trailers, set_timer and head_sent" {
    // Decision 158 ruling 6 adds `Error`, which the calls return.
    try @import("core").public_names.expect(Response, &.{
        // Decision 192 adds `set_timer`, for a stream route's `on_timer`.
        // Decision 195 adds `place` and `placed`, for content written where the connection's
        // next bytes go.
        "Error", "header", "body", "write_kept", "place", "placed", "end", "trailers", "set_timer", "head_sent",
    });
}

test {
    _ = @import("response_test.zig");
    _ = @import("response_ring_test.zig");
    _ = @import("response_place_test.zig");
}
