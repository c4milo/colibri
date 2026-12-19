//! The `--routes websocket` mode of the test-only server (design §8 step 127, decision 191): the
//! routes that `tools/websocket_interop.sh` opens WebSocket connections to, so that another
//! implementation's client judges colibri's handshake, its frames and its permessage-deflate.
//!
//! Each route answers the WebSocket upgrade over h11 (RFC 6455 §4.2.2). It takes the client's
//! offer of permessage-deflate (RFC 7692 §5), and selects the subprotocol `colibri.echo` when
//! the client offers it. A GET that asks no upgrade gets 426.
//!
//! - `GET /echo` sends each message back with its kind, in frames of
//!   `frame_payload_len` bytes at most. It compresses the echo of a message of
//!   `compress_len_min` bytes or more.
//! - `GET /ping` does the same, and sends a Ping each `ping_interval_ns`. At the first
//!   Pong that returns the Ping's payload it sends the text message `pong`, and no Ping more.
//! - `GET /close` sends a Close frame with the status code 1001 in place of its first echo.
//!
//! When a tunnel ends, the server's log gets one line for the script: the route, whether the
//! close was clean, the status code of the client's Close frame, and the rule that failed the
//! connection.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const websocket = @import("websocket");
const constants = @import("../constants.zig");
const cpu = @import("../cpu.zig");

const protocol = websocket.constants.protocol;
const names = websocket.handshake.names;

/// The subprotocol each route selects when a handshake offers it (RFC 6455 §4.2.2 item 5).
pub const subprotocol = "colibri.echo";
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

/// Bytes of one frame a route writes: its payload and the longest header.
const frame_len = constants.websocket.frame_payload_len + protocol.frame_header_len_max;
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

comptime {
    // RFC 6455 §5.2, §5.5: a frame's longest header and a control frame's longest payload fit
    // the input, so `receive` always reads on.
    assert(constants.websocket.input_len > protocol.frame_header_len_max + protocol.control_payload_len_max);
    assert(constants.websocket.response_buffer_bytes > echo_frames_max * frame_len);
}

/// A decoder for each tunnel a worker holds: a connection takes one while it reads a compressed
/// message.
const Decoders = websocket.deflate.Pool(.{ .count = constants.websocket.requests_max });

// One worker's coders. Each worker runs on a thread of its own, and the router's context is
// `void`, so the coders are the thread's. A route writes each echo whole in one callback, so one
// encoder serves every tunnel of the worker.
threadlocal var decoders: Decoders align(@alignOf(Decoders)) = .{};
threadlocal var encoder: websocket.deflate.Encoder align(@alignOf(websocket.deflate.Encoder)) = undefined;
threadlocal var decoders_ready: bool = false;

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
    /// The bytes of `input` that wait, and of `message` that arrived.
    input_len: usize = 0,
    message_len: usize = 0,
    // A field whose default is `undefined` costs no store at each request (decision 163).
    connection: websocket.Connection = undefined,
    input: [constants.websocket.input_len]u8 = undefined,
    message: [constants.websocket.message_len_max]u8 = undefined,
};

/// The stream route of one path, which does what `mode` names.
fn Route(comptime mode: Mode) type {
    return struct {
        pub const State = Tunnel;

        pub fn on_request(_: *void, _: *server.RequestContext, state: *State, request: *const server.Request, response: *server.Response) !void {
            try answer_upgrade(state, request, response);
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

/// Answers the handshake with 101, or refuses it.
fn answer_upgrade(state: *Tunnel, request: *const server.Request, response: *server.Response) !void {
    // RFC 9110 §15.5.22: the routes serve the upgrade alone.
    if (!request.websocket) {
        response.status = .upgrade_required;
        return response.end();
    }
    // RFC 6455 §4.2.1: the key and the version of the handshake.
    const opening = websocket.handshake.read_request(request.headers) catch |failure| {
        response.status = websocket.handshake.status_of(failure);
        // RFC 6455 §4.2.2 item 4: the answer to another version names the one the server speaks.
        if (failure == error.VersionUnsupported) try response.header(names.version, websocket.handshake.version);
        return response.end();
    };
    // RFC 7692 §5: the first offer of the extension that colibri takes, or none.
    const agreed = websocket.deflate.accept(request.headers);
    response.status = .switching_protocols;
    try response.header(names.accept, &websocket.handshake.accept_of(opening.key));
    if (agreed) |extension| {
        var value: [websocket.deflate.response_len_max]u8 = undefined;
        try response.header(names.extensions, try websocket.deflate.write_response(extension, &value));
    }
    // RFC 6455 §4.2.2 item 5: the server selects one of the subprotocols the client offered.
    if (offers_subprotocol(request)) try response.header(names.protocol, subprotocol);
    if (!decoders_ready) {
        decoders.init();
        decoders_ready = true;
    }
    state.connection.init(.{
        .role = .server,
        .message_len_max = constants.websocket.message_len_max,
        .deflate = agreed,
        .decoders = if (agreed != null) decoders.storage() else null,
        .cpu_features = cpu.features(),
    });
    state.deflate = agreed != null;
    state.upgraded = true;
}

/// Whether the handshake offers `subprotocol` (RFC 6455 §4.1 item 10).
fn offers_subprotocol(request: *const server.Request) bool {
    var offered = websocket.handshake.protocols(request.headers);
    // Bounded: a section's bytes hold fewer members than `input_len`.
    for (0..constants.websocket.input_len) |_| {
        const member = offered.next() orelse return false;
        if (std.mem.eql(u8, member, subprotocol)) return true;
    }
    return false;
}

/// Copies `piece` into the tunnel's input, as much as fits at a time, and reads its frames.
/// `receive` unmasks a payload in place, so the route reads from memory of its own.
fn take_piece(comptime mode: Mode, state: *Tunnel, piece: []const u8, response: *server.Response) !void {
    var rest = piece;
    // Bounded: each pass copies one byte at least, since `read_frames` leaves less than a
    // frame's header or a control frame in `input`.
    for (0..piece.len) |_| {
        if (rest.len == 0) return;
        const room = state.input[state.input_len..];
        const len = @min(room.len, rest.len);
        @memcpy(room[0..len], rest[0..len]);
        state.input_len += len;
        rest = rest[len..];
        try read_frames(mode, state, response);
    }
}

/// Reads each event that the input makes, and keeps the bytes of a frame that a piece cut.
fn read_frames(comptime mode: Mode, state: *Tunnel, response: *server.Response) !void {
    var decoded: [constants.websocket.decoded_len]u8 = undefined;
    var offset: usize = 0;
    // Bounded: a pass reads a byte, gives bytes of a message, or gives an event at a frame's end.
    for (0..constants.websocket.passes_max) |_| {
        const received = state.connection.receive(state.input[offset..state.input_len], &decoded) catch {
            // The client's bytes broke a rule of RFC 6455 or RFC 7692, which `connection.failure`
            // names. The connection owes the Close frame with the rule's status code.
            state.failed = true;
            offset = state.input_len;
            break;
        };
        offset += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        try take_event(mode, state, event, response);
    } else return error.WorkUnfinished;
    const left = state.input_len - offset;
    @memmove(state.input[0..left], state.input[offset..state.input_len]);
    state.input_len = left;
}

/// Acts on one event of the connection.
fn take_event(comptime mode: Mode, state: *Tunnel, event: websocket.Connection.Event, response: *server.Response) !void {
    switch (event) {
        .message => |kind| {
            state.kind = kind;
            state.message_len = 0;
        },
        // The bytes are valid until the next `receive`, so the route copies them. The
        // connection gives `message_len_max` bytes of one message at most.
        .data => |bytes| {
            @memcpy(state.message[state.message_len..][0..bytes.len], bytes);
            state.message_len += bytes.len;
        },
        .end => try answer_message(mode, state, response),
        // The connection owes the Pong itself, which `write_owed` writes.
        .ping => {},
        .pong => |payload| try answer_pong(mode, state, payload, response),
        // The connection owes the Close frame that answers this one, and reads nothing after it.
        .close => |close| state.peer_code = if (close.code) |code| @intFromEnum(code) else 0,
    }
}

/// Answers a whole message: its echo, or the Close frame of `GET /close`.
fn answer_message(comptime mode: Mode, state: *Tunnel, response: *server.Response) !void {
    if (mode != .close) return echo(state, state.kind, state.message[0..state.message_len], response);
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

/// Writes one message, in frames of `frame_len` bytes at most.
fn echo(state: *Tunnel, kind: websocket.Kind, message: []const u8, response: *server.Response) !void {
    // RFC 7692 §6: each message is compressed or not, as its sender chooses.
    const compress = state.deflate and message.len >= constants.websocket.compress_len_min;
    const coder: ?*websocket.deflate.Encoder = if (compress) &encoder else null;
    var frame: [frame_len]u8 = undefined;
    var rest = message;
    // Bounded: a call takes bytes of the message, writes a frame, or ends the message. An
    // encoder holds bytes, so a call may take the whole payload and not end the message.
    for (0..echo_frames_max) |_| {
        const sent = state.connection.write_data(&frame, rest, .{ .kind = kind, .encoder = coder }) catch |failure| switch (failure) {
            // A Close frame passed, so the connection writes no message more.
            error.Closing => return,
            else => return failure,
        };
        try response.body().writeAll(frame[0..sent.written]);
        rest = rest[sent.consumed..];
        if (sent.ended) return;
    }
    return error.WorkUnfinished;
}

/// Writes each frame that the connection owes: the Pong of the last Ping, and the Close frame
/// that answers the client's or names a failure.
fn write_owed(state: *Tunnel, response: *server.Response) !void {
    var frame: [protocol.frame_header_len_max + protocol.control_payload_len_max]u8 = undefined;
    // Bounded: the connection owes a Pong and a Close frame at most.
    for (0..owed_frames_max) |_| {
        if (!state.connection.owes()) return;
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

/// One worker's pool of request entries. An entry holds its tunnel's input and message, and its
/// response memory holds the 101's lines and the frames of one echo.
pub const Pool = server.Router(void, routes, .{
    .requests = constants.websocket.requests_max,
    .response_buffer_bytes = constants.websocket.response_buffer_bytes,
    .request_body_bytes = 0,
    .request_header_bytes = 0,
});
