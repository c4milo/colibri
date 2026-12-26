//! The server's half of `main.zig`: a stream route of `server.Router` that answers the WebSocket
//! upgrade and holds a `websocket.Connection` over the tunnel. This file is not an example by
//! itself.
//!
//! - `on_request` answers a GET that asks no upgrade with 426. It reads the handshake with
//!   `websocket.handshake`, takes the client's offer of permessage-deflate with
//!   `websocket.deflate.accept`, and answers 101. It sets the request's timer for the first Ping.
//! - `on_data` runs at each piece of the tunnel's bytes. It copies the piece into the route's
//!   own `input`, since `receive` unmasks a payload in place, and reads the events. It echoes
//!   each message once it is whole, and writes the connection's unsent frames: the Pong
//!   of a Ping, and the Close frame that answers the client's.
//! - `on_timer` writes a Ping and sets the timer again.
//! - Once both Close frames passed, the route ends its response, which closes the connection:
//!   the server closes the transport first (RFC 6455 §7.1.1).
const std = @import("std");
const assert = std.debug.assert;
const colibri = @import("colibri");
const server = colibri.server;
const websocket = colibri.websocket;

/// The path the route serves.
pub const path = "/echo";

/// The longest message the route reads, after decompression. A longer one fails the connection
/// with the status code 1009 (RFC 6455 §7.4.1).
pub const message_len_max = 512;
/// The route compresses the echo of a message of this many bytes or more, once the handshake
/// agreed permessage-deflate. A short message gains nothing.
pub const compress_len_min = 64;
/// The payload of each Ping, which the client's Pong returns (RFC 6455 §5.5.3).
pub const ping_payload = "colibri";

/// The bytes of the tunnel the route holds until it read them. RFC 6455 §5.2, §5.5: a frame's
/// longest header and a control frame's longest payload fit, so `receive` always reads on.
const input_len = 1024;
/// The bytes of one frame the route writes: the longest message and its header.
const frame_len = message_len_max + websocket.constants.protocol.frame_header_len_max;
/// The bytes a compressed message is decompressed into, one piece at a time.
const decoded_len = 256;
/// Pieces one `on_data` takes, events one piece makes, and frames one message takes, at most.
const pieces_per_event_max = 4;
const events_per_piece_max = 64;
const frames_per_message_max = 8;
/// The unsent frames a connection holds at once, at most: a Pong and a Close frame.
const unsent_frames_max = 2;

comptime {
    assert(input_len > websocket.constants.protocol.frame_header_len_max + websocket.constants.protocol.control_payload_len_max);
}

/// One decoder: the route reads one compressed message at a time for each connection, and the
/// example holds one connection.
pub const Decoders = websocket.deflate.Pool(.{ .count = 1 });

/// The server's own state, which each callback gets.
pub const App = struct {
    /// The CPU features each coder and the UTF-8 check run on, which the program detects once.
    cpu_features: websocket.deflate.CpuFeatures,
    /// The time between two Pings, in nanoseconds.
    ping_interval_ns: u64,
    /// The decoders of compressed messages. The program places them and calls `init` once.
    decoders: Decoders = .{},
    /// The encoder of compressed messages. The route writes each echo whole in one callback, so
    /// one encoder serves every connection of the loop.
    encoder: websocket.deflate.Encoder = undefined,
    /// What the route did: the requests it refused, the messages it echoed, the ones it
    /// compressed, the Pings it sent, the Pongs it read, the status code of the client's Close
    /// frame, and the tunnels that closed cleanly.
    refused: u32 = 0,
    echoed: u32 = 0,
    compressed: u32 = 0,
    pings: u32 = 0,
    pongs: u32 = 0,
    close_code: ?websocket.CloseCode = null,
    clean: u32 = 0,
};

pub const Error = error{
    /// A piece made more events than `events_per_piece_max`, or a message took more frames
    /// than `frames_per_message_max`.
    WorkUnfinished,
};

/// The stream route. Its `State` lives in the request's pool entry, for as long as the tunnel.
pub const Echo = struct {
    pub const State = struct {
        /// The route answered 101, so `connection` is set.
        upgraded: bool = false,
        /// The connection failed (RFC 6455 §7.1.7): the route sends the unsent Close
        /// frame and ends.
        failed: bool = false,
        /// The handshake agreed permessage-deflate.
        deflate: bool = false,
        /// The bytes of `input` that wait, and of `message` that arrived.
        input_len: usize = 0,
        message_len: usize = 0,
        kind: websocket.Kind = .text,
        // The router resets a state one field at a time at each request, and a field whose
        // default is `undefined` costs no store (decision 163).
        connection: websocket.Connection = undefined,
        input: [input_len]u8 = undefined,
        message: [message_len_max]u8 = undefined,
    };

    /// Runs at the request's head: answers the handshake with 101, or refuses it.
    pub fn on_request(app: *App, _: *server.RequestContext, state: *State, request: *const server.Request, response: *server.Response) !void {
        // RFC 9110 §15.5.22: the route serves the upgrade alone.
        if (!request.websocket) {
            app.refused += 1;
            response.status = .upgrade_required;
            return response.end();
        }
        // RFC 6455 §4.2.1: the key and the version of the handshake.
        const opening = websocket.handshake.read_request(request.headers) catch |failure| {
            response.status = websocket.handshake.status_of(failure);
            // RFC 6455 §4.2.2 item 4: the answer to another version names the one the server speaks.
            if (failure == error.VersionUnsupported) try response.header(websocket.handshake.names.version, websocket.handshake.version);
            return response.end();
        };
        // RFC 7692 §5: the first offer of the extension that colibri takes, or none.
        const agreed = websocket.deflate.accept(request.headers);
        // The server adds `upgrade: websocket` and `connection: Upgrade` to a 101 itself, and
        // `header` copies each value.
        response.status = .switching_protocols;
        try response.header(websocket.handshake.names.accept, &websocket.handshake.accept_of(opening.key));
        if (agreed) |extension| {
            var value: [websocket.deflate.response_len_max]u8 = undefined;
            try response.header(websocket.handshake.names.extensions, try websocket.deflate.write_response(extension, &value));
        }
        state.connection.init(.{
            .role = .server,
            .message_len_max = message_len_max,
            .deflate = agreed,
            .decoders = if (agreed != null) app.decoders.storage() else null,
            .cpu_features = app.cpu_features,
        });
        state.deflate = agreed != null;
        state.upgraded = true;
        // The request's one timer (decision 192): `on_timer` runs once it has passed.
        response.set_timer(app.ping_interval_ns);
    }

    /// Runs at each piece of the tunnel's bytes. The router calls it no more once the response
    /// ended, so a handshake that `on_request` refused never comes here.
    pub fn on_data(app: *App, _: *server.RequestContext, state: *State, body: *server.RequestBodyStream, response: *server.Response) !void {
        // Bounded: each pass takes one piece.
        for (0..pieces_per_event_max) |_| {
            const piece = body.next() orelse break;
            try take_piece(app, state, piece, response);
        }
        try write_unsent_frames(state, response);
        // RFC 6455 §7.1.1: once both Close frames passed, the server closes the transport. The
        // end of the route's bytes closes the tunnel's connection. A failed connection closes
        // after the Close frame that names the failure (§7.1.7).
        if (state.connection.closed() or state.failed) return response.end();
    }

    /// Runs once the request's timer has passed: a Ping, and the timer again.
    pub fn on_timer(app: *App, _: *server.RequestContext, state: *State, response: *server.Response) !void {
        var frame: [websocket.constants.protocol.frame_header_len_max + ping_payload.len]u8 = undefined;
        // RFC 6455 §5.5.2: a Ping may carry application data. A server masks no frame (§5.1).
        const written = state.connection.write_ping(&frame, ping_payload, null) catch |failure| switch (failure) {
            // The Close frames pass, so the route sends no Ping more and sets no timer.
            error.Closing => return,
            else => return failure,
        };
        try write(response, frame[0..written]);
        app.pings += 1;
        response.set_timer(app.ping_interval_ns);
    }

    /// Runs once the request is over: the tunnel ended, or the route refused the handshake.
    pub fn on_finished(app: *App, _: *server.RequestContext, state: *State, _: server.Result) void {
        // A request that got no 101 has no connection.
        if (!state.upgraded) return;
        // A message that was being decompressed gives its decoder back.
        const closed = state.connection.transport_closed();
        app.clean += @intFromBool(closed.clean);
    }
};

/// Copies `piece` into the route's input, as much as fits at a time, and reads its frames.
fn take_piece(app: *App, state: *Echo.State, piece: []const u8, response: *server.Response) !void {
    var rest = piece;
    // Bounded: each pass copies one byte at least, since `read_frames` leaves less than a
    // frame's header or a control frame in `input`.
    for (0..piece.len) |_| {
        if (rest.len == 0) return;
        const space = state.input[state.input_len..];
        const len = @min(space.len, rest.len);
        @memcpy(space[0..len], rest[0..len]);
        state.input_len += len;
        rest = rest[len..];
        try read_frames(app, state, response);
    }
}

/// Reads each event that the input makes, and keeps the bytes of a frame that a piece cut.
fn read_frames(app: *App, state: *Echo.State, response: *server.Response) !void {
    var decoded: [decoded_len]u8 = undefined;
    var offset: usize = 0;
    // Bounded: each pass reads a byte, or one of the events at a message's two ends.
    for (0..events_per_piece_max) |_| {
        const received = state.connection.receive(state.input[offset..state.input_len], &decoded) catch {
            // The client's bytes broke a rule of RFC 6455 or RFC 7692, which `connection.failure`
            // names. The Close frame with the rule's status code waits unsent, and the connection
            // reads nothing more.
            state.failed = true;
            offset = state.input_len;
            break;
        };
        offset += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        try take_event(app, state, event, response);
    } else return error.WorkUnfinished;
    const left = state.input_len - offset;
    @memmove(state.input[0..left], state.input[offset..state.input_len]);
    state.input_len = left;
}

/// Acts on one event of the connection.
fn take_event(app: *App, state: *Echo.State, event: websocket.Connection.Event, response: *server.Response) !void {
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
        .end => try echo(app, state, response),
        // The connection now holds an unsent Pong, which `write_unsent_frames` writes.
        .ping => {},
        .pong => |payload| app.pongs += @intFromBool(std.mem.eql(u8, payload, ping_payload)),
        // The Close frame that answers this one waits unsent, and the connection reads
        // nothing after it.
        .close => |close| app.close_code = close.code,
    }
}

/// Writes the message back, in frames of `frame_len` bytes at most.
fn echo(app: *App, state: *Echo.State, response: *server.Response) !void {
    const message = state.message[0..state.message_len];
    // RFC 7692 §6: each message is compressed or not, as its sender chooses.
    const encoder: ?*websocket.deflate.Encoder = if (state.deflate and message.len >= compress_len_min) &app.encoder else null;
    var frame: [frame_len]u8 = undefined;
    var rest = message;
    // Bounded: a call takes bytes of the message, writes a frame, or ends the message. An
    // encoder holds bytes, so a call may take the whole payload and not end the message: the
    // next call then has no payload.
    for (0..frames_per_message_max) |_| {
        const sent = try state.connection.write_data(&frame, rest, .{ .kind = state.kind, .encoder = encoder });
        try write(response, frame[0..sent.written]);
        rest = rest[sent.consumed..];
        if (sent.ended) break;
    } else return error.WorkUnfinished;
    app.echoed += 1;
    app.compressed += @intFromBool(encoder != null);
}

/// Writes each unsent frame of the connection: the Pong of the last Ping, and the Close frame
/// that answers the client's or names a failure.
fn write_unsent_frames(state: *Echo.State, response: *server.Response) !void {
    var frame: [websocket.constants.protocol.frame_header_len_max + websocket.constants.protocol.control_payload_len_max]u8 = undefined;
    // Bounded: a connection holds two unsent frames at most, a Pong and a Close frame.
    for (0..unsent_frames_max) |_| {
        if (!state.connection.has_unsent_frames()) return;
        const written = state.connection.write_pending(&frame, null);
        try write(response, frame[0..written]);
    }
}

/// Writes bytes of the tunnel, and sends them now. Over TCP the connection copies them into
/// its own output when it takes them, so the response's memory is free again at once.
fn write(response: *server.Response, bytes: []const u8) !void {
    if (bytes.len == 0) return;
    const writer = response.body();
    try writer.writeAll(bytes);
    try writer.flush();
}
