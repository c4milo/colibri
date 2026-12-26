//! The probe of an h11 call's cost (design §8 step 104): one h11 request through `server.Engine`
//! and `server.Router`, a fixed number of times, on one connection in cleartext. It opens no
//! socket, reads no clock and runs no Rotor. callgrind counts its instructions (`run_time.sh`).
//!   probe <wrk|get|post> <count>
//! Before the counted requests, the probe serves one request of the input and compares its
//! response with `expected`. It exits with an error when they differ, so a count never measures a
//! request that failed. Each request gets an instant 1 µs after the one before it.
//!
//! The loop is the one of the test-only server's session (`src/testing/server/server_session.zig`):
//! pass the bytes of a request to the engine and route each event, then take the bytes the
//! connection has for its socket with `output_stream` (decision 176), then read the events until
//! none is left.
const std = @import("std");
const assert = std.debug.assert;
const colibri = @import("colibri");
const server = colibri.server;
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The requests that the probe sends, each again and again.
const Input = enum { wrk, get, post };

/// The fields that h2load writes over h11 after its request line, as h2load 1.68.0 sent them to a
/// listener on loopback.
const h2load_fields = "Host: 127.0.0.1:8080\r\nuser-agent: h2load nghttp2/1.68.0\r\n";
/// The body of the POST: the book of connect-zig's create call, 75 bytes.
const book = "{\"title\":\"Emma\",\"author\":\"Jane Austen\",\"pages\":474,\"genre\":\"GENRE_FICTION\"}";

const requests = std.EnumArray(Input, []const u8).init(.{
    // wrk's request, which the judge's h11-many sends (docs/performance.md).
    .wrk = "GET / HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
    // connect-zig's get call, as h2load sends it.
    .get = "GET /v1/shelves/1/books/dune HTTP/1.1\r\n" ++ h2load_fields ++ "\r\n",
    // connect-zig's create call, as h2load sends it with `-d` and `-H`.
    .post = "POST /v1/shelves/2/books?bookId=emma HTTP/1.1\r\n" ++ h2load_fields ++
        "content-type: application/json\r\nContent-Length: " ++ std.fmt.comptimePrint("{d}", .{book.len}) ++ "\r\n\r\n" ++ book,
});

/// The body of each response: the book of connect-zig's get call.
const answer_body = "{\"name\":\"shelves/1/books/dune\",\"title\":\"Dune\",\"author\":\"Frank Herbert\"," ++
    "\"pages\":412,\"genre\":\"GENRE_FICTION\"}";
const answer_content_type = "application/json";

/// The response to each request of each input.
const expected = "HTTP/1.1 200 OK\r\ncontent-type: " ++ answer_content_type ++ "\r\ncontent-length: " ++
    std.fmt.comptimePrint("{d}", .{answer_body.len}) ++ "\r\n\r\n" ++ answer_body;

/// RFC 9110 §15.6.1: 500 (Internal Server Error).
const internal_server_error: server.Status = .internal_server_error;
/// The bytes of each entry's response memory, and of its copy of a request's body and header.
const response_buffer_bytes = 512;
const request_body_bytes = 512;
const request_header_bytes = 512;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/", answer },
        .{ .get, "/v1/shelves/:shelf/books/:book", answer },
        .{ .post, "/v1/shelves/:shelf/books", read_and_answer },
    },
};
const Router = server.Router(void, routes, .{
    .requests = 1,
    .response_buffer_bytes = response_buffer_bytes,
    .request_body_bytes = request_body_bytes,
    .request_header_bytes = request_header_bytes,
});
const Engine = server.Engine(.{ .tcp_connections = 1, .quic_connections = 0 });

fn answer(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", answer_content_type);
    try response.body().writeAll(answer_body);
    try response.end();
}

/// The router calls it once the body ended, and the body's reader holds each byte (decision 163
/// ruling 4). A body of another length gets 500, which the check of the probe refuses.
fn read_and_answer(context: *void, request_context: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    if (request.body.buffered().len != book.len) return error.BodyLength;
    request.body.toss(book.len);
    try answer(context, request_context, request, response);
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}

/// The first instant of the engine, and the nanoseconds between two requests.
const start_ns: u64 = 1_000_000_000;
const request_interval_ns: u64 = 1_000;
/// The most reads or events of one pass, which no request comes near.
const passes_max = 64;
/// The bytes that the probe's input and output hold, past the longest request and response.
const input_len = 512;
const output_len = 1_024;

const Probe = struct {
    engine: Engine,
    router: Router,
    config: server.Config,
    handle: server.ConnectionHandle,
    received: server.ReceiveResult,
    now_ns: u64,
    /// Whether the connection may have bytes for its socket: the router wrote, or the engine
    /// reported a `send`. As in the test-only server, a connection with nothing to send is not
    /// asked.
    has_unsent: bool,
    input: [input_len]u8,
    output: [output_len]u8,
    output_used: usize,

    fn start(probe: *Probe) !void {
        probe.config = .{ .cpu_features = server.CpuFeatures.none() };
        probe.now_ns = start_ns;
        try probe.engine.init(&probe.config, .{ .unix_seconds = 0, .monotonic_ns = probe.now_ns });
        probe.router.init();
        probe.handle = probe.engine.accept(.{ .tls = false }, probe.now_ns) orelse return error.AcceptRefused;
        probe.has_unsent = false;
    }

    /// Serves `request` whole: its bytes, its events, its response and the events after it.
    /// Returns the bytes of the response.
    fn call(probe: *Probe, request: []const u8) ![]const u8 {
        probe.now_ns += request_interval_ns;
        probe.output_used = 0;
        // A socket's read writes the request's bytes into the program's buffer.
        @memcpy(probe.input[0..request.len], request);
        try probe.read(probe.input[0..request.len]);
        for (0..passes_max) |_| {
            const sent = probe.send();
            const reported = try probe.drain();
            if (!sent and !reported) return probe.output[0..probe.output_used];
        }
        return error.CallUnfinished;
    }

    /// Passes `bytes` to the connection until the engine consumed each one, routing each event.
    fn read(probe: *Probe, bytes: []u8) !void {
        var consumed: usize = 0;
        for (0..passes_max) |_| {
            if (consumed == bytes.len) return;
            const stream: server.StreamBytes = .{ .connection = probe.handle, .bytes = bytes[consumed..] };
            probe.engine.receive(.{ .stream = stream }, probe.now_ns, &probe.received);
            consumed += probe.received.consumed;
            if (probe.received.event) |*reported| try probe.on_event(reported);
            if (probe.received.consumed == 0 and probe.received.event == null) return error.ReadStopped;
        }
        return error.ReadUnfinished;
    }

    /// Takes the bytes the connection has for its socket, as a socket's send takes all of them, and
    /// returns whether it took a byte.
    fn send(probe: *Probe) bool {
        if (!probe.has_unsent) return false;
        probe.has_unsent = false;
        const bytes = probe.engine.output_stream(probe.handle, probe.now_ns);
        if (bytes.len == 0) return false;
        const space = probe.output.len - probe.output_used;
        const kept = @min(space, bytes.len);
        @memcpy(probe.output[probe.output_used..][0..kept], bytes[0..kept]);
        probe.output_used += kept;
        probe.engine.sent_stream(probe.handle, bytes.len, probe.now_ns);
        return true;
    }

    /// Reads the engine's events until it reports none, routing each, and returns whether it
    /// reported one.
    fn drain(probe: *Probe) !bool {
        for (0..passes_max) |count| {
            probe.engine.receive(.none, probe.now_ns, &probe.received);
            const reported = if (probe.received.event) |*reported| reported else return count > 0;
            try probe.on_event(reported);
        }
        return error.DrainUnfinished;
    }

    fn on_event(probe: *Probe, reported: *const server.Event) !void {
        switch (reported.*) {
            .request, .body, .trailers, .writable, .timer, .wake, .finished => {
                if (router_writes(reported)) probe.has_unsent = true;
                var context: void = {};
                if (probe.router.handle(&context, &probe.engine, reported) != .taken) return error.EventRefused;
            },
            .send => probe.has_unsent = true,
            // The connection stays open from request to request.
            .half_close, .close, .ended, .closed => return error.ConnectionEnded,
        }
    }
};

/// Whether the router may write at `reported`: it answers a request once it read it whole, and
/// writes more of a response at its `writable`.
fn router_writes(reported: *const server.Event) bool {
    return switch (reported.*) {
        .request => |request| request.end,
        .body => |body| body.end,
        .trailers, .writable, .timer, .wake => true,
        .finished, .send, .half_close, .close, .ended, .closed => false,
    };
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.Usage;
    const input = std.meta.stringToEnum(Input, args[1]) orelse return error.Usage;
    const count = try std.fmt.parseInt(usize, args[2], 10);
    // The engine holds its slot's connection in place, so the probe lives on the heap.
    const probe = try init.arena.allocator().create(Probe);
    try probe.start();
    const request = requests.get(input);
    const first = try probe.call(request);
    if (!std.mem.eql(u8, first, expected)) {
        std.debug.print("probe: the response differs:\n{s}\n", .{first});
        return error.ResponseDiffers;
    }
    var sent_len: usize = 0;
    for (0..count) |_| sent_len += (try probe.call(request)).len;
    assert(sent_len == count * expected.len);
    var buffer: [64]u8 = undefined;
    const text = try std.fmt.bufPrint(&buffer, "sent {d}\n", .{sent_len});
    _ = std.posix.system.write(1, text.ptr, text.len);
}
