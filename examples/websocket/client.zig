//! The client's half of `main.zig`: one `client.ConnectionPool` that asks the WebSocket upgrade,
//! and a `websocket.Connection` over the tunnel. This file is not an example by itself.
//!
//! - The pool's protocols are h11 alone, since the upgrade is HTTP/1.1's (RFC 6455 §4.1). A GET
//!   that asks no upgrade goes first, and the route answers it with 426. The upgrade follows on
//!   the same connection: its request sets `websocket`, streams both bodies, and names the
//!   handshake's key, version and offer of permessage-deflate. The pool writes `Upgrade` and
//!   `Connection` itself.
//! - The `headers` event is the 101. The client checks Sec-WebSocket-Accept and the extension's
//!   answer, and only then writes: `write_body` takes no piece before that event.
//! - Each `body` event holds bytes of the server, which the client copies into its own `input`
//!   and reads with `receive`. The response's `body` holds 8 bytes, fewer than the server's
//!   Ping, so a piece cuts that frame, and `receive` reads it once its rest arrived.
//! - Each frame the client writes goes out with `write_body`. The pool copies no piece and
//!   holds one piece of a request at a time. So the client's frames stay in place until the
//!   pool reports `body_taken`, and the second message's frame goes out only then.
//! - A client masks each frame with a new key from its random source (RFC 6455 §5.3), which
//!   also gives the handshake's nonce (§4.1).
//! - After its Close frame the client writes nothing more. It reads the server's Close frame,
//!   and waits for the server to close the socket (RFC 6455 §7.1.1).
const std = @import("std");
const assert = std.debug.assert;
const colibri = @import("colibri");
const client = colibri.client;
const websocket = colibri.websocket;
const echo = @import("echo.zig");
const link_module = @import("harness").link;

const Link = link_module.Link;

/// One message the client sends.
pub const Message = struct { kind: websocket.Kind, bytes: []const u8 };

/// A message long enough for the client to compress it: a pattern of 300 bytes.
const pattern_len = 300;
const pattern_period = 16;
const pattern = pattern_bytes();

/// The messages, which the client sends one after the other once the tunnel is open.
pub const messages = [_]Message{
    .{ .kind = .text, .bytes = "hello over a websocket" },
    .{ .kind = .binary, .bytes = &pattern },
};

/// The origin, and its port: 80 for "ws", as for "http" (RFC 6455 §3).
const origin = "localhost";
const server_port = 80;
const server_host = [_]u8{ 192, 0, 2, 1 };
const server_addresses = [_]client.Address{.init(&server_host, 0)};

/// The bytes of the tunnel the pool gives at a time: fewer than a Ping with its payload, so a
/// frame comes in more than one piece. The bytes the client holds until it read them: one piece,
/// after a frame that the pieces before cut. RFC 6455 §5.2, §5.5: `receive` leaves less than a
/// frame's longest header and a control frame's longest payload unread.
const piece_len = 8;
const input_len = piece_len + websocket.constants.protocol.frame_header_len_max + websocket.constants.protocol.control_payload_len_max;
/// The bytes of the 101's header lines the client holds.
const section_len = 512;
/// The bytes of the frames that wait for the pool.
const frames_len = 1024;
/// The bytes a compressed message is decompressed into, one piece at a time.
const decoded_len = 256;
/// Events one piece makes, frames one message takes, and calls of `send_stream` for one `send`,
/// at most.
const events_per_piece_max = 64;
const frames_per_message_max = 8;
const send_stream_calls_max = 4;

pub const Error = error{
    /// What arrived is not the echo of what the client sent.
    ExchangeWrong,
    /// The 101 does not answer the handshake the client sent.
    HandshakeWrong,
    /// The frames that wait for the pool do not fit `frames_len`.
    FramesFull,
};

// The upgrade is h11's, so the pool holds no QUIC state (decision 124).
const ConnectionPool = client.ConnectionPool(.{ .quic = false });
var pool: ConnectionPool align(@alignOf(ConnectionPool)) = undefined;
var pool_memory: [ConnectionPool.memory_bytes(.{})]u8 align(ConnectionPool.memory_alignment) = undefined;
var config: client.Config align(@alignOf(client.Config)) = undefined;

var link: *Link = undefined;
/// The program's random source, which gives the nonce and each masking key.
var random: std.Random align(@alignOf(std.Random)) = undefined;
/// What `send_stream` writes, which the link then sends.
var output: [client.constants.limits.stream_output_len_min]u8 = undefined;

/// Calls of `receive` for one read of the socket, at most. Each call takes one byte or more of
/// the link's queue, or reports an event and takes no byte, or ends the loop.
const receive_calls_max = (link_module.queue_len_max + 1) * (ConnectionPool.receive_events_without_input_max(.{}) + 1);

/// The lines the client adds to the upgrade: the key, the version and the extension's offer.
const handshake_lines_count = 3;

/// The handshake's key, and the request's own lines. The pool reads them until the exchange's
/// `finished`, so they live outside the stack.
var key: websocket.handshake.Key align(@alignOf(websocket.handshake.Key)) = undefined;
var handshake_lines: [handshake_lines_count]client.Header align(@alignOf(client.Header)) = undefined;
var upgrade: client.Request align(@alignOf(client.Request)) = undefined;
var piece: [piece_len]u8 = undefined;
var header_buffer: [section_len]u8 = undefined;
var response: client.Response align(@alignOf(client.Response)) = .{
    .body = &piece,
    .headers = .{ .buffer = &header_buffer },
};
var upgrade_id: client.RequestId align(@alignOf(client.RequestId)) = @enumFromInt(0);
/// A GET of the same path that asks no upgrade. Its response has no body.
const plain: client.Request = .{ .method = "GET", .path = echo.path };
var plain_response: client.Response align(@alignOf(client.Response)) = .{};
var plain_id: client.RequestId align(@alignOf(client.RequestId)) = @enumFromInt(0);

/// The protocol after the 101, the decoder of the server's compressed messages, and the
/// encoder of the client's.
var connection: websocket.Connection align(@alignOf(websocket.Connection)) = undefined;
var decoders: echo.Decoders align(@alignOf(echo.Decoders)) = .{};
var encoder: websocket.deflate.Encoder align(@alignOf(websocket.deflate.Encoder)) = undefined;
/// The handshake agreed permessage-deflate.
var deflate: bool = false;

/// The bytes of the tunnel that wait for `receive`.
var input: [input_len]u8 = undefined;
var input_used: usize = 0;
/// The frames the client has yet to send the server. The first `frames_handed` bytes are
/// with the pool, which reads them in place until `body_taken`.
var frames: [frames_len]u8 = undefined;
var frames_used: usize = 0;
var frames_handed: usize = 0;

/// The connection of the socket, once the pool opened it.
var socket: ?client.ConnectionHandle align(@alignOf(client.ConnectionHandle)) = null;

/// What the client saw: the 426, the 101, the messages it sent and the ones it compressed, the
/// echoes that came back whole, the bytes of the echo that arrives, the Pings it read, the
/// status code of the server's Close frame, and whether the tunnel ended and the shut-down pool
/// is over.
var refused: bool = false;
var switched: bool = false;
var sent: usize = 0;
var compressed: u32 = 0;
var echoes: usize = 0;
var echo_kind: websocket.Kind align(@alignOf(websocket.Kind)) = .text;
var echo_len: usize = 0;
var pings: u32 = 0;
var close_sent: bool = false;
var server_close: ?websocket.CloseCode align(@alignOf(websocket.CloseCode)) = null;
var finished: bool = false;
var clean: bool = false;
var pool_closed: bool = false;

/// Starts the pool on the stream link the example holds, and asks the upgrade. `source` is the
/// program's random source.
pub fn init(stream: *Link, source: std.Random, cpu_features: websocket.deflate.CpuFeatures) !void {
    link = stream;
    random = source;
    decoders.init();
    // RFC 6455 §4.1: the upgrade is HTTP/1.1's, so the pool speaks h11 alone. A pool that may
    // speak h2 or h3 refuses the request with `RequestUnsupported`.
    config = .{ .authority = origin, .protocols = .{ .h2 = false, .h3 = false }, .cpu_features = cpu_features };
    const known: client.Destination = .{ .addresses = &server_addresses, .port = server_port };
    try pool.init(&pool_memory, &config, &known, null);
    // An h11 connection carries one exchange at a time, so the upgrade follows this response.
    plain_id = try pool.request(&plain, &plain_response);
    // RFC 6455 §4.1 item 7: the key is the base64 of a nonce of 16 bytes, selected randomly, a
    // new one for each connection.
    var nonce: websocket.handshake.Nonce = undefined;
    random.bytes(&nonce);
    key = websocket.handshake.key_of(&nonce);
    handshake_lines = .{
        .{ .name = websocket.handshake.names.key, .value = &key },
        .{ .name = websocket.handshake.names.version, .value = websocket.handshake.version },
        // RFC 7692 §7: the offer of permessage-deflate, with no context takeover.
        .{ .name = websocket.handshake.names.extensions, .value = websocket.deflate.offer },
    };
    // The upgrade is a GET that streams both bodies. The pool writes `Upgrade: websocket` and
    // `Connection: Upgrade` itself.
    upgrade = .{
        .method = "GET",
        .path = echo.path,
        .headers = &handshake_lines,
        .streamed = .{ .request = true, .response = true },
        .websocket = true,
    };
    upgrade_id = try pool.request(&upgrade, &response);
}

/// One turn of the client: pass the pool what the socket read, until it consumes nothing and
/// reports nothing. With no socket it passes `.none`, which returns the events the pool has to
/// report.
pub fn turn() !void {
    const read = try link.receive(.client);
    const now_ns = link.now_ns(.client);
    var consumed: usize = 0;
    for (0..receive_calls_max) |_| {
        const held = read[consumed..];
        const given: client.Input = if (socket != null and held.len > 0) .{ .stream = .{ .connection = socket.?, .bytes = held } } else .none;
        const result = pool.receive(given, now_ns);
        consumed += result.consumed;
        const event = result.event orelse {
            if (result.consumed == 0) break;
            continue;
        };
        try report(event, now_ns);
    }
    link.consume(.client, consumed);
    // A server that sent nothing for the read timeout while a request waited for it loses its
    // connection. An open tunnel that waits has no limit.
    pool.on_instant(now_ns);
}

/// The server closed the socket, and the client read each byte it sent before. The program
/// closes its own end and tells the pool, which ends the tunnel's exchange.
pub fn transport_closed() void {
    const closed = socket orelse return;
    socket = null;
    // RFC 6455 §7.1.4: the connection closed cleanly when both Close frames passed.
    clean = connection.transport_closed().clean;
    pool.transport_closed(closed);
}

/// Acts on one event of the pool.
fn report(event: client.Event, now_ns: u64) !void {
    switch (event) {
        .open => |open| try open_socket(open),
        .send => |named| try send_bytes(named, now_ns),
        // The server closes the tunnel's socket first, so the pool never asks.
        .close => return error.ExchangeWrong,
        .connected => |connected| if (connected.protocol != .h11) return error.ExchangeWrong,
        // The response's head: the 101 that opens the tunnel.
        .headers => |id| try on_headers(id),
        // The connection reads the frames no more: their memory is the program's again.
        .body_taken => |id| try on_frames_taken(id),
        // `body` holds bytes of the server.
        .body => |held| try on_piece(held),
        .finished => |ended| try on_finished(ended),
        // A pool in cleartext gets no ticket.
        .ticket => return error.ExchangeWrong,
        .closed => pool_closed = true,
    }
}

/// The response's head arrived. A 101 that answers the handshake opens the tunnel, and the
/// client sends its messages.
fn on_headers(id: client.RequestId) !void {
    if (id != upgrade_id) return error.ExchangeWrong;
    // RFC 6455 §4.1: any status but 101 is a response of HTTP, and no tunnel opens.
    if (response.status != .switching_protocols) return error.HandshakeWrong;
    // RFC 6455 §4.1: a 101 whose Sec-WebSocket-Accept does not answer the key fails the
    // connection.
    websocket.handshake.check_accept(&response.headers, &key) catch return error.HandshakeWrong;
    // RFC 6455 §4.1: so does a subprotocol, since the client offered none.
    _ = websocket.handshake.response_protocol(&response.headers, null) catch return error.HandshakeWrong;
    // RFC 7692 §5: what the server accepted of the offer, or null for no extension.
    const agreed = websocket.deflate.read_response(&response.headers, true) catch return error.HandshakeWrong;
    connection.init(.{
        .role = .client,
        .message_len_max = echo.message_len_max,
        .deflate = agreed,
        .decoders = if (agreed != null) decoders.storage() else null,
        .cpu_features = config.cpu_features,
    });
    deflate = agreed != null;
    switched = true;
    for (messages) |message| try send(message);
}

/// Writes `message` into `frames`, and hands the pool the frames that wait.
fn send(message: Message) !void {
    // RFC 7692 §6: each message is compressed or not, as its sender chooses.
    const coder: ?*websocket.deflate.Encoder = if (deflate and message.bytes.len >= echo.compress_len_min) &encoder else null;
    const start = frames_used;
    var rest = message.bytes;
    // Bounded: a call takes bytes of the message, writes a frame, or ends the message.
    for (0..frames_per_message_max) |_| {
        const written = connection.write_data(frames[frames_used..], rest, .{ .kind = message.kind, .mask_key = mask_key(), .encoder = coder }) catch return error.FramesFull;
        frames_used += written.written;
        rest = rest[written.consumed..];
        if (written.ended) break;
    } else return error.FramesFull;
    sent += 1;
    // The frames of a compressed message hold fewer bytes than the message.
    if (coder != null and frames_used - start >= message.bytes.len) return error.ExchangeWrong;
    compressed += @intFromBool(coder != null);
    try hand_frames();
}

/// A new masking key for one frame (RFC 6455 §5.3: from a strong source of entropy).
fn mask_key() websocket.frame.MaskKey {
    var mask: websocket.frame.MaskKey = undefined;
    random.bytes(&mask);
    return mask;
}

/// Hands the pool the frames that wait. The pool holds one piece of a request at a time, so
/// frames written while it holds one go out at its `body_taken`: the second message's here.
fn hand_frames() !void {
    if (frames_handed > 0 or frames_used == 0) return;
    // The tunnel's bytes are the request's body, with no framing of HTTP. `.more`: the client
    // ends the body only to close the connection itself.
    try pool.write_body(upgrade_id, frames[0..frames_used], .more);
    frames_handed = frames_used;
}

/// The pool took the frames it held. The ones written since move to the buffer's start.
fn on_frames_taken(id: client.RequestId) !void {
    if (id != upgrade_id or frames_handed == 0) return error.ExchangeWrong;
    const left = frames_used - frames_handed;
    @memmove(frames[0..left], frames[frames_handed..frames_used]);
    frames_used = left;
    frames_handed = 0;
    try hand_frames();
}

/// `body` holds bytes of the server. `receive` reads a frame's header only once it is whole,
/// so the client joins the piece with the bytes of a frame that the piece before cut, and
/// gives the pool its memory back.
fn on_piece(held: client.Event.Piece) !void {
    if (held.id != upgrade_id or !switched) return error.ExchangeWrong;
    // A frame waits only while the pool holds a piece: each other one was handed.
    assert(frames_used == 0 or frames_handed > 0);
    assert(input_used + held.len <= input.len);
    @memcpy(input[input_used..][0..held.len], response.body[0..held.len]);
    input_used += held.len;
    pool.release_body(held.id);
    try read_frames();
    try write_unsent_frames();
    try close_when_done();
    try hand_frames();
}

/// Reads each event that the input makes, and keeps the bytes of a frame that a piece cut.
fn read_frames() !void {
    var decoded: [decoded_len]u8 = undefined;
    var offset: usize = 0;
    // Bounded: each pass reads a byte, or one of the events at a message's two ends.
    for (0..events_per_piece_max) |_| {
        // A failure is a rule of RFC 6455 or RFC 7692 that the server's bytes broke, which
        // `connection.failure` names. A program then sends the unsent Close frame.
        const received = connection.receive(input[offset..input_used], &decoded) catch return error.ExchangeWrong;
        offset += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        try take_event(event);
    } else return error.ExchangeWrong;
    const left = input_used - offset;
    @memmove(input[0..left], input[offset..input_used]);
    input_used = left;
}

/// Acts on one event of the connection: each echo must be the message the client sent.
fn take_event(event: websocket.Connection.Event) !void {
    switch (event) {
        .message => |kind| {
            if (echoes == sent) return error.ExchangeWrong;
            echo_kind = kind;
            echo_len = 0;
        },
        // The bytes are valid until the next `receive`.
        .data => |bytes| {
            const expected = messages[echoes].bytes[echo_len..];
            if (bytes.len > expected.len or !std.mem.eql(u8, bytes, expected[0..bytes.len])) return error.ExchangeWrong;
            echo_len += bytes.len;
        },
        .end => {
            if (echo_kind != messages[echoes].kind or echo_len != messages[echoes].bytes.len) return error.ExchangeWrong;
            echoes += 1;
        },
        // The connection now holds an unsent Pong, which `write_unsent_frames` writes.
        .ping => |payload| {
            if (!std.mem.eql(u8, payload, echo.ping_payload)) return error.ExchangeWrong;
            pings += 1;
        },
        // The client sent no Ping.
        .pong => return error.ExchangeWrong,
        // The Close frame that answers the client's own.
        .close => |close| {
            if (!close_sent) return error.ExchangeWrong;
            server_close = close.code;
        },
    }
}

/// Writes the unsent Pong of the last Ping.
fn write_unsent_frames() !void {
    if (!connection.has_unsent_frames()) return;
    const written = connection.write_pending(frames[frames_used..], mask_key());
    if (written == 0) return error.FramesFull;
    frames_used += written;
}

/// Sends the client's Close frame, once each echo came back and a Ping was answered.
fn close_when_done() !void {
    if (close_sent or echoes < messages.len or pings == 0) return;
    // RFC 6455 §7.4.1: 1000 says the purpose of the connection is met. After its Close frame
    // an endpoint sends no data frame (§5.5.1).
    frames_used += connection.write_close(frames[frames_used..], .{ .code = .normal }, mask_key()) catch return error.FramesFull;
    close_sent = true;
}

/// An exchange ended: the GET that asked no upgrade, with 426 (RFC 9110 §15.5.22), or the
/// tunnel, with its connection, which the server closed.
fn on_finished(ended: client.Finished) !void {
    if (ended.response.result != .response) return error.ExchangeWrong;
    if (ended.id == plain_id) {
        if (ended.response.status != .upgrade_required) return error.ExchangeWrong;
        refused = true;
        return;
    }
    if (ended.id != upgrade_id) return error.ExchangeWrong;
    finished = true;
    pool.shutdown();
}

/// Starts the connection an `open` event named. The link stands where the socket would be, and is
/// connected from the start.
fn open_socket(open: client.Open) !void {
    if (socket != null) return error.ExchangeWrong;
    socket = open.connection;
    pool.start_tcp(open.connection, 0, null) catch return error.ExchangeWrong;
}

fn send_bytes(named: client.ConnectionHandle, now_ns: u64) !void {
    for (0..send_stream_calls_max) |_| {
        const written = pool.send_stream(named, &output, now_ns);
        try link.send(.client, output[0..written]);
        if (written < output.len) return;
    }
    return error.ExchangeWrong;
}

/// Whether the shut-down pool is over.
pub fn over() bool {
    return pool_closed;
}

/// The soonest instant the pool wants `on_instant` at, or null.
pub fn deadline_ns() ?u64 {
    return pool.deadline_ns();
}

/// Whether the GET that asked no upgrade got 426, each echo came back as sent, the client
/// compressed its long message, it answered a Ping, both Close frames passed with the status
/// code 1000, and the tunnel's exchange ended.
pub fn check() bool {
    const closed = close_sent and server_close != null and server_close.? == .normal and clean;
    if (refused and switched and deflate and compressed == 1 and echoes == messages.len and pings > 0 and closed and finished) return true;
    std.debug.print("websocket client: refused {}, switched {}, deflate {}, compressed {d}, echoes {d}, pings {d}, clean {}, finished {}\n", .{ refused, switched, deflate, compressed, echoes, pings, clean, finished });
    return false;
}

/// The bytes of the pattern, at comptime.
fn pattern_bytes() [pattern_len]u8 {
    var bytes: [pattern_len]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @intCast('a' + index % pattern_period);
    return bytes;
}
