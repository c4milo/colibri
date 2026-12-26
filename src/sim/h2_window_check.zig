//! The h2 window check (decision 179 as amended, design §8 step 84): a colibri client and a
//! colibri server move a body of 32 MiB over a simulated path with a round trip of 50 ms that
//! carries 1 Gbit/s each way, and each run must end within its count of round trips. The clock is
//! the run's own, so the count is the same on every machine and in every build mode.
//!
//! - `download`: the client asks, and the server answers with the body. The client's stream
//!   window starts at 10 MiB and the connection's opens to 64 MiB, so the path limits the run.
//! - `upload_widened`: the client posts the body, and the server opens the stream's window to it
//!   at the request's head, as a route does through `server.Engine.expect_body`.
//! - `upload_grown`: the same, with no call: the stream's window starts at 65,535 bytes and grows
//!   from round trips.
//!
//! A window of 65,535 bytes that never grows moves 65,535 bytes a round trip, so an upload then
//! takes 514 of them. No other check of `zig build test` measures how fast a body moves.
//!
//! Each step of the run advances the clock by `step_ns`. In a step each direction of the path
//! delivers what is due to its endpoint's input, then each endpoint reads every frame and writes
//! its connection's pending frames, then its own frames. A direction takes at most
//! `link_len_per_step` bytes a step, and delivers each byte `one_way_ns` after it took it.
const std = @import("std");
const assert = std.debug.assert;
const h2 = @import("h2");
const sim = @import("sim");

const limits = sim.constants.h2_window;
const Connection = h2.Connection;

pub const Transfer = enum { download, upload_widened, upload_grown };

pub const Error = error{
    /// An endpoint found a connection error in what the other sent, which two colibri endpoints
    /// never cause.
    ConnectionFailed,
    /// An endpoint reported a reset, a refusal, a GOAWAY or a message the run never sends.
    EventUnexpected,
    /// A write call failed for a reason other than space or window.
    WriteRefused,
    /// A byte of the body arrived out of its place.
    BodyMismatch,
    /// The run took `steps_max` steps and did not end.
    RunTooLong,
};

/// What one run took: its steps, and the round trips of the path they make, rounded up.
pub const Record = struct {
    steps: u64,
    round_trips: u64,
};

/// The one stream each run opens (RFC 9113 §5.1.1).
const stream_id: u32 = h2.constants.protocol.stream_id_client_first;
/// RFC 9110 §15.3.1: 200 (OK).
const status_ok: u16 = 200;
const download_request: Connection.RequestHead = .{ .method = "GET", .scheme = "http", .path = "/", .authority = "example.test" };
const upload_request: Connection.RequestHead = .{ .method = "POST", .scheme = "http", .path = "/", .authority = "example.test" };

/// The branches the compiler takes for each byte of `pattern`, at most.
const eval_branches_per_byte = 4;
/// The body's bytes from any offset: byte `i` is `i % pattern_period`, so the slice at
/// `offset % pattern_period` starts where the body at `offset` does.
const pattern: [limits.chunk_len_max + limits.pattern_period]u8 = values: {
    @setEvalBranchQuota(eval_branches_per_byte * (limits.chunk_len_max + limits.pattern_period));
    var octets: [limits.chunk_len_max + limits.pattern_period]u8 = undefined;
    for (&octets, 0..) |*octet, index| octet.* = @intCast(index % limits.pattern_period);
    break :values octets;
};

comptime {
    // A chunk fits one DATA frame of the peer's initial SETTINGS_MAX_FRAME_SIZE (RFC 9113 §6.5.2),
    // and a download's body passes the client's initial window, so its window must grow too.
    assert(limits.chunk_len_max <= h2.constants.protocol.max_frame_size_initial);
    assert(limits.body_len > h2.constants.policy.window_initial_client);
    assert(limits.initial_window_len == h2.constants.protocol.initial_window_size_initial);
}

/// The bytes one step wrote into a direction, and the instant they are due at its end.
const Segment = struct { due_ns: u64, len: u32 };

/// One direction of the path: the bytes in flight, oldest first, `octets[start..end]`.
const Link = struct {
    octets: [limits.link_len_max]u8,
    start: u32,
    end: u32,
    segments: [limits.segments_max]Segment,
    segment_count: u32,
    /// Bytes the direction took in the current step.
    taken: u32,

    fn init(link: *Link) void {
        link.start = 0;
        link.end = 0;
        link.segment_count = 0;
        link.taken = 0;
    }

    /// The space the direction has in this step: what is left of the step's bytes, and of its
    /// storage once the bytes in flight move to its front.
    fn space(link: *Link) []u8 {
        if (link.start > 0) {
            @memmove(link.octets[0 .. link.end - link.start], link.octets[link.start..link.end]);
            link.end -= link.start;
            link.start = 0;
        }
        const len = @min(limits.link_len_per_step - link.taken, limits.link_len_max - link.end);
        return link.octets[link.end..][0..len];
    }

    /// Takes the `written` bytes at the front of `space`, due at `due_ns`.
    fn put(link: *Link, written: usize, due_ns: u64) void {
        if (written == 0) return;
        const len: u32 = @intCast(written);
        assert(link.taken + len <= limits.link_len_per_step and link.end + len <= limits.link_len_max);
        link.end += len;
        link.taken += len;
        const count = link.segment_count;
        if (count > 0 and link.segments[count - 1].due_ns == due_ns) {
            link.segments[count - 1].len += len;
            return;
        }
        assert(count < limits.segments_max);
        link.segments[count] = .{ .due_ns = due_ns, .len = len };
        link.segment_count += 1;
    }

    /// Moves the bytes due by `now_ns` into `input`, as far as it has space.
    fn deliver(link: *Link, now_ns: u64, input: *Input) void {
        link.taken = 0;
        while (link.segment_count > 0 and link.segments[0].due_ns <= now_ns) {
            const segment = &link.segments[0];
            const len: u32 = @min(segment.len, limits.input_len - input.len);
            if (len == 0) return;
            @memcpy(input.octets[input.len..][0..len], link.octets[link.start..][0..len]);
            input.len += len;
            link.start += len;
            segment.len -= len;
            if (segment.len > 0) return;
            @memmove(link.segments[0 .. link.segment_count - 1], link.segments[1..link.segment_count]);
            link.segment_count -= 1;
        }
    }

    fn empty(link: *const Link) bool {
        return link.segment_count == 0;
    }
};

/// The bytes that arrived at one endpoint and that it has not read.
const Input = struct {
    octets: [limits.input_len]u8,
    len: u32,

    fn take(input: *Input, consumed: usize) void {
        assert(consumed <= input.len);
        const left: u32 = input.len - @as(u32, @intCast(consumed));
        @memmove(input.octets[0..left], input.octets[consumed..input.len]);
        input.len = left;
    }
};

/// One endpoint: its connection, its input, and what it did with the one body.
const Endpoint = struct {
    connection: Connection,
    input: Input,
    /// Bytes of the body it sent and read.
    sent: u32,
    read: u32,
    /// Whether it wrote its head, read the peer's, and read the peer's END_STREAM.
    headed: bool,
    head_read: bool,
    ended_read: bool,

    fn init(endpoint: *Endpoint, role: h2.Role) void {
        endpoint.connection.init(.{ .role = role });
        endpoint.input.len = 0;
        endpoint.sent = 0;
        endpoint.read = 0;
        endpoint.headed = false;
        endpoint.head_read = false;
        endpoint.ended_read = false;
    }
};

const Side = enum { client, server };

pub const Storage = struct {
    client: Endpoint,
    server: Endpoint,
    to_server: Link,
    to_client: Link,
    transfer: Transfer,
    now_ns: u64,

    /// Moves the body as `transfer` says, and returns the steps it took.
    pub fn run(storage: *Storage, transfer: Transfer) Error!Record {
        storage.init(transfer);
        for (1..limits.steps_max + 1) |steps| {
            try storage.step();
            if (storage.done()) {
                const elapsed_ns = steps * limits.step_ns;
                return .{ .steps = steps, .round_trips = std.math.divCeil(u64, elapsed_ns, limits.round_trip_ns) catch unreachable };
            }
            storage.now_ns += limits.step_ns;
        }
        return error.RunTooLong;
    }

    fn init(storage: *Storage, transfer: Transfer) void {
        storage.transfer = transfer;
        storage.now_ns = limits.step_ns;
        storage.client.init(.client);
        storage.server.init(.server);
        storage.to_server.init();
        storage.to_client.init();
        // RFC 9113 §3.4: each endpoint's preface goes first.
        _ = storage.write_pending(.client);
        _ = storage.write_pending(.server);
        assert(storage.client.connection.preface_done() and storage.server.connection.preface_done());
    }

    fn step(storage: *Storage) Error!void {
        storage.to_server.deliver(storage.now_ns, &storage.server.input);
        storage.to_client.deliver(storage.now_ns, &storage.client.input);
        try storage.read(.server);
        try storage.write_server();
        try storage.read(.client);
        try storage.write_client();
    }

    /// Whether the body arrived whole and the client read the response's end.
    fn done(storage: *const Storage) bool {
        const receiver = if (storage.transfer == .download) &storage.client else &storage.server;
        return receiver.read == limits.body_len and storage.client.ended_read;
    }

    fn endpoint_of(storage: *Storage, side: Side) *Endpoint {
        return if (side == .client) &storage.client else &storage.server;
    }

    fn link_from(storage: *Storage, side: Side) *Link {
        return if (side == .client) &storage.to_server else &storage.to_client;
    }

    /// Writes the pending frames of `side`'s connection into its direction, and whether any of them
    /// fit.
    fn write_pending(storage: *Storage, side: Side) bool {
        const link = storage.link_from(side);
        const written = storage.endpoint_of(side).connection.write_pending(link.space(), storage.now_ns);
        link.put(written, storage.now_ns + limits.one_way_ns);
        return written > 0;
    }

    /// Reads every frame `side`'s input holds, and writes its connection's pending frames whenever
    /// it reads none, which is decision 39's loop.
    fn read(storage: *Storage, side: Side) Error!void {
        const endpoint = storage.endpoint_of(side);
        var consumed: usize = 0;
        for (0..limits.frames_per_turn_max) |_| {
            const received = endpoint.connection.receive(endpoint.input.octets[consumed..endpoint.input.len], storage.now_ns) catch return error.ConnectionFailed;
            if (received.consumed == 0) {
                if (!endpoint.connection.has_pending() or !storage.write_pending(side)) break;
                continue;
            }
            consumed += received.consumed;
            if (received.event) |event| try storage.take_event(side, event);
        }
        // The events' payloads point into the input, so it is taken only after the last one.
        endpoint.input.take(consumed);
    }

    fn take_event(storage: *Storage, side: Side, event: h2.Event) Error!void {
        const endpoint = storage.endpoint_of(side);
        switch (event) {
            .settings_applied, .settings_acknowledged => {},
            .request => |head| {
                if (side != .server or head.stream_id != stream_id) return error.EventUnexpected;
                endpoint.head_read = true;
                endpoint.ended_read = head.end_stream;
                // Decision 179 as amended: a route that takes the body opens the stream's window.
                if (storage.transfer == .upload_widened) endpoint.connection.widen_stream_window(stream_id, limits.body_len);
            },
            .response => |head| {
                if (side != .client or head.stream_id != stream_id) return error.EventUnexpected;
                endpoint.head_read = true;
                endpoint.ended_read = head.end_stream;
            },
            .data => |data| try note_data(endpoint, data),
            .trailers, .stream_reset, .stream_refused, .goaway, .alt_svc, .ping_acknowledged => return error.EventUnexpected,
        }
    }

    /// The client's turn: its pending frames, its request's head, the body of an upload, and its
    /// pending frames after.
    fn write_client(storage: *Storage) Error!void {
        const client = &storage.client;
        _ = storage.write_pending(.client);
        if (!client.headed) {
            const download = storage.transfer == .download;
            const request = if (download) &download_request else &upload_request;
            const sent = client.connection.write_request(storage.to_server.space(), request, &.{}, &.{}, download) catch return error.WriteRefused;
            if (sent.stream_id != stream_id) return error.WriteRefused;
            storage.to_server.put(sent.written, storage.now_ns + limits.one_way_ns);
            client.headed = true;
        }
        if (storage.transfer != .download) try storage.send_body(.client);
        _ = storage.write_pending(.client);
    }

    /// The server's turn: its pending frames, the response's head once it may go, the body of a
    /// download, and its pending frames after.
    fn write_server(storage: *Storage) Error!void {
        const server = &storage.server;
        const download = storage.transfer == .download;
        _ = storage.write_pending(.server);
        // A download's answer goes at the request's head, and an upload's once the body ended.
        const may_answer = server.head_read and (download or server.ended_read);
        if (may_answer and !server.headed) {
            const written = server.connection.write_response(storage.to_client.space(), stream_id, status_ok, &.{}, !download) catch |failure| {
                // A step whose space is spent leaves the head for the next one.
                if (failure == error.OutputTooSmall) return;
                return error.WriteRefused;
            };
            storage.to_client.put(written, storage.now_ns + limits.one_way_ns);
            server.headed = true;
        }
        if (download and server.headed) try storage.send_body(.server);
        _ = storage.write_pending(.server);
    }

    /// Writes the body's next DATA frames from `side` while the windows and the step's space let
    /// some go.
    fn send_body(storage: *Storage, side: Side) Error!void {
        const endpoint = storage.endpoint_of(side);
        const link = storage.link_from(side);
        for (0..limits.writes_per_turn_max) |_| {
            if (endpoint.sent == limits.body_len) return;
            const offset = endpoint.sent % limits.pattern_period;
            const len = @min(limits.chunk_len_max, limits.body_len - endpoint.sent);
            const end = endpoint.sent + len == limits.body_len;
            const sent = endpoint.connection.write_data(link.space(), stream_id, pattern[offset..][0..len], end) catch return error.WriteRefused;
            if (sent.written == 0) return;
            link.put(sent.written, storage.now_ns + limits.one_way_ns);
            endpoint.sent += @intCast(sent.consumed);
        }
    }
};

/// Counts a DATA frame's payload, each byte of which must be the body's at its place.
fn note_data(endpoint: *Endpoint, data: Connection.Data) Error!void {
    if (data.stream_id != stream_id or !endpoint.head_read or endpoint.ended_read) return error.EventUnexpected;
    for (data.payload, endpoint.read..) |octet, offset| {
        if (octet != offset % limits.pattern_period) return error.BodyMismatch;
    }
    endpoint.read += @intCast(data.payload.len);
    endpoint.ended_read = data.end_stream;
    if (data.end_stream and endpoint.read != limits.body_len) return error.BodyMismatch;
}

/// The storage the tests run in, outside any stack frame.
var check_storage: Storage align(@alignOf(Storage)) = undefined;

fn expect_within(transfer: Transfer, round_trips_max: u64) !void {
    const record = try check_storage.run(transfer);
    if (record.round_trips > round_trips_max) {
        std.debug.print("h2 window check: {t} took {d} round trips, past {d}\n", .{ transfer, record.round_trips, round_trips_max });
        return error.TestUnexpectedResult;
    }
}

test "h2 window check: a download of 32 MiB at a round trip of 50 ms ends within its round trips" {
    try expect_within(.download, limits.download_round_trips_max);
}

test "h2 window check: an upload whose route opens the window ends within its round trips" {
    try expect_within(.upload_widened, limits.upload_widened_round_trips_max);
}

test "h2 window check: an upload whose window grows from round trips ends within its round trips" {
    try expect_within(.upload_grown, limits.upload_grown_round_trips_max);
}
