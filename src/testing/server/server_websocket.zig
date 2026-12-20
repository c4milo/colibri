//! The `--routes websocket` mode of the test-only server (design §8 step 127, decision 191): the
//! routes that `tools/websocket_interop.sh` opens WebSocket connections to, so that another
//! implementation's client judges colibri's handshake, its frames and its permessage-deflate.
//!
//! Each route answers the WebSocket upgrade over h11 (RFC 6455 §4.2.2), which
//! `server_websocket_upgrade.zig` does.
//!
//! - `GET /echo` sends each message back with its kind, in frames of
//!   `frame_payload_len` bytes at most. It compresses the echo of a message of
//!   `compress_len_min` bytes or more.
//! - `GET /ping` does the same, and sends a Ping each `ping_interval_ns`. At the first
//!   Pong that returns the Ping's payload it sends the text message `pong`, and no Ping more.
//! - `GET /close` sends a Close frame with the status code 1001 in place of its first echo.
//!
//! A route reads each piece of a tunnel where the engine gives it: the connection writes none
//! of its bytes (design §8 step 132). The header of a message of one frame states its length,
//! so the route puts that message's bytes into the response's memory, after the place of the
//! header of the frame that echoes them: the pass that unmasks a byte is the one copy of it.
//! `take_message` reads such a message in one call when a piece holds its frame whole, and
//! `receive_into` reads it in events when a piece's end cuts it. Each other message goes into
//! the tunnel's `message` first: one in fragments, one that the route compresses, and one
//! longer than a frame of an echo. The engine reads each frame of an echo in the response's
//! memory (design §8 step 130).
//!
//! When a tunnel ends, the server's log gets one line for the script: the route, whether the
//! close was clean, the status code of the client's Close frame, and the rule that failed the
//! connection.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const server = @import("server");
const websocket = @import("websocket");
const constants = @import("../constants.zig");
const upgrade = @import("server_websocket_upgrade.zig");

const protocol = websocket.constants.protocol;

/// The subprotocol each route selects when a handshake offers it (RFC 6455 §4.2.2 item 5).
pub const subprotocol = upgrade.subprotocol;
/// The payload of each Ping of `GET /ping`, and the text message that follows its Pong.
pub const ping_payload = "colibri";
pub const pong_message = "pong";
/// The reason of the Close frame that `GET /close` sends, with the status code 1001.
pub const going_away_reason = "going away";

/// What a route does beside the echo.
const Mode = enum { echo, ping, close };

pub const Error = error{
    /// One run of bytes took more passes than `passes_max`, or one echo more frames
    /// than `echo_frames_max`.
    WorkUnfinished,
};

/// Bytes of the header of a data frame with the longest payload a route writes: a server
/// masks no frame (RFC 6455 §5.1).
const frame_header_len = websocket.frame.header_len(constants.websocket.frame_payload_len, false);
/// Bytes of one data frame a route writes, at most: its payload and its header.
const frame_len = constants.websocket.frame_payload_len + frame_header_len;
/// Frames one echo takes, at most: the ones the message's bytes fill, and `echo_frames_spare`
/// for its last bytes, the bytes an encoder adds to data that does not compress, and the frame
/// with no payload that may end a compressed message.
const echo_frames_spare = 4;
const echo_frames_max = constants.websocket.message_len_max / constants.websocket.frame_payload_len + echo_frames_spare;
/// Pieces one `on_data` takes. With no middleware's wrapper, the first `next` gives every byte
/// that has arrived in one piece, and the second returns null.
const pieces_per_event_max = 4;
/// The frames a connection owes at once, at most: a Pong and a Close frame.
const owed_frames_max = 2;

/// Bytes of a frame that a tunnel holds between two pieces, at most: a header whole, and a
/// control frame whole (RFC 6455 §5.2, §5.5). The connection reads each byte of a payload.
const cut_len_max = protocol.frame_header_len_max + protocol.control_payload_len_max;

comptime {
    assert(constants.websocket.response_buffer_bytes > echo_frames_max * frame_len);
    // RFC 6455 §5.2: room for `frame_len` bytes takes a header of the same length, so a frame
    // that fills it holds `frame_payload_len` bytes of payload.
    assert(websocket.frame.header_len(frame_len, false) == frame_header_len);
}

// One worker's encoder. Each worker runs on a thread of its own, and the router's context is
// `void`, so the coder is the thread's. A route writes each echo whole in one callback, so one
// encoder serves every tunnel of the worker.
threadlocal var encoder: websocket.deflate.Encoder align(@alignOf(websocket.deflate.Encoder)) = undefined;
// One worker's scratch memory, which a callback fills and reads before it returns. It is the
// thread's, and not a callback's own: ReleaseSafe fills each `undefined` array of a function at
// each call, 4,096 bytes for each run of a tunnel's bytes (design §8 step 130).
/// A frame of an echo, when the response's memory at the writer holds less than the frame. A
/// connection also gets it as room once a tunnel's `message` is full: a decoder ends a message
/// there, and the connection finds the byte past the limit there (RFC 6455 §10.4).
threadlocal var spare_frame: [frame_len]u8 = undefined;

/// What a route holds for one tunnel, in the request's pool entry.
const Tunnel = struct {
    /// The route answered 101, so `connection` is set.
    upgraded: bool = false,
    /// The connection failed (RFC 6455 §7.1.7): the route sends the Close frame it owes and ends.
    failed: bool = false,
    /// The handshake agreed permessage-deflate.
    deflate: bool = false,
    /// `GET /ping` read the Pong of its Ping, and `GET /close` sent its Close frame.
    ponged: bool = false,
    closing: bool = false,
    kind: websocket.Kind = .text,
    /// The status code of the client's Close frame, or 0 with none.
    peer_code: u16 = 0,
    /// The route places the message being read in the response's memory, as the payload of the
    /// frame that echoes it: `placed_len` of its `placing_len` bytes arrived.
    placing: bool = false,
    placing_len: usize = 0,
    placed_len: usize = 0,
    /// The bytes of `cut` that wait for the next piece: the start of a header or of a control
    /// frame, which a piece's end cut.
    cut_len: usize = 0,
    /// The bytes of `message` that hold the message being read, when the route does not place
    /// it.
    message_len: usize = 0,
    // A field whose default is `undefined` costs no store at each request (decision 163).
    connection: websocket.Connection = undefined,
    cut: [cut_len_max]u8 = undefined,
    message: [constants.websocket.message_len_max]u8 = undefined,
};

/// The stream route of one path, which does what `mode` names.
fn Route(comptime mode: Mode) type {
    return struct {
        pub const State = Tunnel;

        pub fn on_request(_: *void, _: *server.RequestContext, state: *State, request: *const server.Request, response: *server.Response) !void {
            const answer = try upgrade.answer(&state.connection, request, response);
            state.upgraded = answer != .refused;
            state.deflate = answer == .deflate;
            // The request's one timer (decision 192) brings the first Ping.
            if (mode == .ping and state.upgraded) response.set_timer(constants.websocket.ping_interval_ns);
        }

        pub fn on_data(_: *void, _: *server.RequestContext, state: *State, body: *server.RequestBodyStream, response: *server.Response) !void {
            return read_tunnel(mode, state, body, response);
        }

        pub fn on_timer(_: *void, _: *server.RequestContext, state: *State, response: *server.Response) !void {
            return write_ping(state, response);
        }

        pub fn on_finished(_: *void, _: *server.RequestContext, state: *State, _: server.Result) void {
            // A request that got no 101 has no connection.
            if (!state.upgraded) return;
            // A message that was being decompressed gives its decoder back.
            const closed = state.connection.transport_closed();
            // A test reads what a tunnel sent, and the log is for the script.
            if (builtin.is_test) return;
            const failure: []const u8 = if (state.connection.failure) |rule| @errorName(rule) else "none";
            std.debug.print("http-server: websocket {s} clean={} code={d} failure={s}\n", .{ @tagName(mode), closed.clean, state.peer_code, failure });
        }
    };
}

/// Reads each piece of the tunnel's bytes that arrived, and writes what the connection owes.
fn read_tunnel(comptime mode: Mode, state: *Tunnel, body: *server.RequestBodyStream, response: *server.Response) !void {
    // Bounded: each pass takes one piece.
    for (0..pieces_per_event_max) |_| {
        const piece = body.next() orelse break;
        try take_piece(mode, state, piece, response);
    }
    try write_owed(state, response);
    try response.body().flush();
    // RFC 6455 §7.1.1: once both Close frames passed, the server closes the transport. A failed
    // connection closes after the Close frame that names the failure (§7.1.7).
    if (state.connection.closed() or state.failed) return response.end();
}

/// The request's timer passed: a Ping, and the timer again, until `GET /ping` read its Pong.
fn write_ping(state: *Tunnel, response: *server.Response) !void {
    if (state.ponged) return;
    // `GET /echo` alone places an echo's bytes where a Ping would go, and it sets no timer.
    assert(!state.placing);
    var frame: [protocol.frame_header_len_max + ping_payload.len]u8 = undefined;
    // RFC 6455 §5.5.2: a Ping may carry application data. A server masks no frame (§5.1).
    const written = state.connection.write_ping(&frame, ping_payload, null) catch |failure| switch (failure) {
        // The Close frames pass, so the route sends no Ping more.
        error.Closing => return,
        else => return failure,
    };
    try response.body().writeAll(frame[0..written]);
    try response.body().flush();
    response.set_timer(constants.websocket.ping_interval_ns);
}

/// Reads the frames of `piece` where the engine gave it. The bytes of a header or of a control
/// frame that the piece's end cuts wait in `cut` for the next piece.
fn take_piece(comptime mode: Mode, state: *Tunnel, piece: []const u8, response: *server.Response) !void {
    const rest = if (state.cut_len == 0) piece else (try join_cut(mode, state, piece, response)) orelse return;
    const read_len = try read_frames(mode, state, rest, response);
    const left = rest[read_len..];
    // The connection reads a header whole, a control frame whole, and each byte of a payload.
    // So the bytes it left are the start of one of the first two.
    if (left.len > state.cut.len) return error.WorkUnfinished;
    @memcpy(state.cut[0..left.len], left);
    state.cut_len = left.len;
}

/// Joins the bytes that wait in `cut` with the first bytes of `piece`, and reads the header or
/// the control frame that the two hold. Returns the bytes of `piece` after it, or null when the
/// route reads no byte more of the piece: `cut` still waits, or the connection failed.
fn join_cut(comptime mode: Mode, state: *Tunnel, piece: []const u8, response: *server.Response) !?[]const u8 {
    const waited = state.cut_len;
    assert(waited > 0 and waited < state.cut.len);
    const added = @min(state.cut.len - waited, piece.len);
    @memcpy(state.cut[waited..][0..added], piece[0..added]);
    const received = state.connection.receive_into(state.cut[0 .. waited + added], output_of(state, response)) catch {
        fail(state);
        return null;
    };
    if (received.consumed == 0) {
        // The piece ended before the header or the control frame did. One that fills `cut`
        // is whole (RFC 6455 §5.2, §5.5).
        assert(received.event == null);
        if (added < piece.len) return error.WorkUnfinished;
        state.cut_len = waited + added;
        return null;
    }
    // The bytes that waited held no whole header and no whole control frame, so the call read
    // past them, into the piece.
    assert(received.consumed > waited);
    state.cut_len = 0;
    if (received.event) |event| try take_event(mode, state, event, response);
    return piece[received.consumed - waited ..];
}

/// Reads each event that `input` makes, and returns the bytes of it that the connection read.
fn read_frames(comptime mode: Mode, state: *Tunnel, input: []const u8, response: *server.Response) !usize {
    var read_len: usize = 0;
    // Bounded: a pass reads a byte, gives bytes of a message, or gives an event at a frame's end.
    for (0..constants.websocket.passes_max) |_| {
        if (mode == .echo) {
            if (try echo_whole(state, input[read_len..], response)) |whole_len| {
                read_len += whole_len;
                continue;
            }
        }
        const received = state.connection.receive_into(input[read_len..], output_of(state, response)) catch {
            fail(state);
            return input.len;
        };
        read_len += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) return read_len;
            continue;
        };
        try take_event(mode, state, event, response);
    }
    return error.WorkUnfinished;
}

/// Echoes the message at the start of `input`, when a frame holds it whole there and one frame
/// echoes it as it came: the connection unmasks its bytes into the response's memory, after
/// the place of the echo's header. Returns the bytes of the frame read, or null when
/// `receive_into` reads the input.
fn echo_whole(state: *Tunnel, input: []const u8, response: *server.Response) !?usize {
    const message = state.connection.peek_message(input) orelse return null;
    if (!echoes_as_came(state, message.len)) return null;
    // A frame that the connection owes goes before the echo.
    if (state.connection.owes()) try write_owed(state, response);
    const writer = response.body();
    const room = writer.unusedCapacitySlice();
    const header_len = websocket.frame.header_len(message.len, false);
    if (room.len < header_len + message.len) return null;
    // RFC 6455 §8.1: text that is not UTF-8 fails the connection, and the next read says so.
    state.connection.take_message(input, message, room[header_len..][0..message.len]) catch return message.frame_len;
    const written = try state.connection.write_data_header(room[0..header_len], message.len, .{ .kind = message.kind });
    assert(written == header_len);
    writer.advance(header_len + message.len);
    return message.frame_len;
}

/// Whether one frame echoes a message of `len` bytes as it came.
fn echoes_as_came(state: *const Tunnel, len: u64) bool {
    // RFC 7692 §6: the route compresses the echo of a long message, and an encoder reads it
    // whole.
    if (state.deflate and len >= constants.websocket.compress_len_min) return false;
    // RFC 6455 §5.4: an echo of more bytes than one frame holds goes in several.
    return len <= constants.websocket.frame_payload_len;
}

/// The client's bytes broke a rule of RFC 6455 or RFC 7692, which `connection.failure` names.
/// The connection gives no event more (RFC 6455 §7.1.7), and owes the Close frame with the
/// rule's status code. That frame goes where the route was placing a message, whose bytes the
/// route drops.
fn fail(state: *Tunnel) void {
    state.failed = true;
    state.placing = false;
}

/// Where the connection puts the bytes of the message being read: in the response's memory,
/// after the place of the header of the frame that echoes them, or after the bytes that
/// `message` holds. A full `message` gives the spare frame.
fn output_of(state: *Tunnel, response: *server.Response) []u8 {
    if (state.placing) {
        const room = response.body().unusedCapacitySlice();
        const header_len = websocket.frame.header_len(state.placing_len, false);
        return room[header_len..][state.placed_len..state.placing_len];
    }
    if (state.message_len == state.message.len) return &spare_frame;
    return state.message[state.message_len..];
}

/// Acts on one event of the connection.
fn take_event(comptime mode: Mode, state: *Tunnel, event: websocket.Connection.Event, response: *server.Response) !void {
    switch (event) {
        .message => |kind| {
            // The message before this one ended, or the connection failed (RFC 6455 §5.4).
            assert(!state.placing and state.message_len == 0);
            state.kind = kind;
            // `GET /ping` writes a Ping at its timer, between two runs of a tunnel's bytes, and
            // `GET /close` echoes no message: each takes its messages into `message`.
            if (mode == .echo) try start_placing(state, response);
        },
        .data => |bytes| take_data(state, bytes),
        .end => {
            if (state.placing) return end_placed(state, response);
            const message = state.message[0..state.message_len];
            // The answer reads the message's bytes before the route reads a frame more.
            state.message_len = 0;
            try answer_message(mode, state, message, response);
        },
        // The connection owes the Pong itself, which `write_owed` writes.
        .ping => {},
        .pong => |payload| try answer_pong(mode, state, payload, response),
        // The connection owes the Close frame that answers this one, and reads nothing after it.
        .close => |close| state.peer_code = if (close.code) |code| @intFromEnum(code) else 0,
    }
}

/// Starts to place the message being read in the response's memory, when the route echoes it
/// as it came in one frame, and the memory at the writer holds that frame. A header states
/// such a message's length (RFC 6455 §5.2), which says how long the echo's header is.
fn start_placing(state: *Tunnel, response: *server.Response) !void {
    // A message in fragments, and a compressed one, state no length at their start.
    const len = state.connection.message_len() orelse return;
    if (!echoes_as_came(state, len)) return;
    // A frame that the connection owes goes before the echo, and so before the bytes placed.
    try write_owed(state, response);
    if (response.body().unusedCapacitySlice().len < websocket.frame.header_len(len, false) + len) return;
    state.placing = true;
    state.placing_len = @intCast(len);
    state.placed_len = 0;
}

/// Counts bytes of the message, which the connection put where `output_of` said. The spare
/// frame takes the bytes of a message past the limit alone, which the connection fails before
/// it gives them.
fn take_data(state: *Tunnel, bytes: []const u8) void {
    if (state.placing) {
        state.placed_len += bytes.len;
        assert(state.placed_len <= state.placing_len);
        return;
    }
    assert(bytes.ptr == state.message[state.message_len..].ptr);
    state.message_len += bytes.len;
    assert(state.message_len <= state.message.len);
}

/// Ends the frame that echoes the message placed: its header goes before the message's bytes,
/// and the writer takes both.
fn end_placed(state: *Tunnel, response: *server.Response) !void {
    assert(state.placing and state.placed_len == state.placing_len);
    state.placing = false;
    const writer = response.body();
    const written = state.connection.write_data_header(writer.unusedCapacitySlice(), state.placing_len, .{ .kind = state.kind }) catch |failure| switch (failure) {
        // A Close frame passed, so the connection writes no message more.
        error.Closing => return,
        else => return failure,
    };
    writer.advance(written + state.placing_len);
}

/// Answers a whole message: its echo, or the Close frame of `GET /close`.
fn answer_message(comptime mode: Mode, state: *Tunnel, message: []const u8, response: *server.Response) !void {
    if (mode != .close) return echo(state, state.kind, message, response);
    if (state.closing) return;
    var frame: [protocol.frame_header_len_max + protocol.control_payload_len_max]u8 = undefined;
    // RFC 6455 §7.4.1: 1001, an endpoint that goes away.
    const written = try state.connection.write_close(&frame, .{ .code = .going_away, .reason = going_away_reason }, null);
    try response.body().writeAll(frame[0..written]);
    state.closing = true;
}

/// `GET /ping` answers the first Pong that returns its Ping's payload with a text message.
fn answer_pong(comptime mode: Mode, state: *Tunnel, payload: []const u8, response: *server.Response) !void {
    if (mode != .ping or state.ponged) return;
    if (!std.mem.eql(u8, payload, ping_payload)) return;
    state.ponged = true;
    try echo(state, .text, pong_message, response);
}

/// Writes one message, in frames of `frame_payload_len` bytes of payload at most.
fn echo(state: *Tunnel, kind: websocket.Kind, message: []const u8, response: *server.Response) !void {
    // RFC 7692 §6: each message is compressed or not, as its sender chooses.
    const compress = state.deflate and message.len >= constants.websocket.compress_len_min;
    const coder: ?*websocket.deflate.Encoder = if (compress) &encoder else null;
    const writer = response.body();
    var rest = message;
    // Bounded: a call takes bytes of the message, writes a frame, or ends the message. An
    // encoder holds bytes, so a call may take the whole payload and not end the message.
    for (0..echo_frames_max) |_| {
        const sent = write_echo_frame(state, writer, rest, .{ .kind = kind, .encoder = coder }) catch |failure| switch (failure) {
            // A Close frame passed, so the connection writes no message more.
            error.Closing => return,
            else => return failure,
        };
        rest = rest[sent.consumed..];
        if (sent.ended) return;
    }
    return error.WorkUnfinished;
}

/// Writes one frame of an echo into the response's memory, where the engine reads it, with as
/// many bytes of `rest` as the frame holds. Memory that holds less than the frame takes it from
/// `spare_frame`: that write moves the writer to memory the engine released (decision 103).
fn write_echo_frame(state: *Tunnel, writer: *std.Io.Writer, rest: []const u8, data: websocket.Connection.Data) !websocket.Connection.Sent {
    // The most bytes of the frame. An encoder says how many it wrote after the call.
    const need = if (data.encoder != null) frame_len else @min(frame_len, rest.len + frame_header_len);
    const room = writer.unusedCapacitySlice();
    const in_place = room.len >= need;
    const output = if (in_place) room[0..need] else spare_frame[0..need];
    const sent = try state.connection.write_data(output, rest, data);
    if (in_place) writer.advance(sent.written) else try writer.writeAll(output[0..sent.written]);
    return sent;
}

/// Writes each frame that the connection owes: the Pong of the last Ping, and the Close frame
/// that answers the client's or names a failure.
fn write_owed(state: *Tunnel, response: *server.Response) !void {
    // Bounded: the connection owes a Pong and a Close frame at most.
    for (0..owed_frames_max) |_| {
        if (!state.connection.owes()) return;
        // A frame is owed before a message of one frame starts, or once a failure dropped the
        // bytes placed: no frame goes over them.
        assert(!state.placing);
        // The frame's memory is declared here, so a run of bytes that owes none fills none.
        var frame: [protocol.frame_header_len_max + protocol.control_payload_len_max]u8 = undefined;
        const written = state.connection.write_pending(&frame, null);
        try response.body().writeAll(frame[0..written]);
    }
}

/// A route's error ends its request. The server's log names it, for the script that reads it.
fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, failure: anyerror, response: *server.Response) void {
    std.debug.print("http-server: websocket route failed: {s}\n", .{@errorName(failure)});
    response.status = .internal_server_error;
}

pub const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/echo", Route(.echo) },
        .{ .get, "/ping", Route(.ping) },
        .{ .get, "/close", Route(.close) },
    },
};

/// One worker's pool of request entries. An entry holds its tunnel's message, and its response
/// memory holds the 101's lines and the frames of one echo.
pub const Pool = server.Router(void, routes, .{
    .requests = constants.websocket.requests_max,
    .response_buffer_bytes = constants.websocket.response_buffer_bytes,
    .request_body_bytes = 0,
    .request_header_bytes = 0,
});
