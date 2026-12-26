//! What the WebSocket mode of the test-only client says over its tunnel (design §8 step 127): the
//! handshake it asks, the steps it takes once the tunnel is open, and the report of what came
//! back. `websocket_loop.zig` holds the pool and the socket, and calls this file at the pool's
//! events. `tools/websocket_interop.sh` runs the mode against another implementation's server,
//! which echoes each message.
//!
//! The handshake offers the subprotocol `colibri.echo` and permessage-deflate (RFC 7692 §7).
//! The client takes each step once the answer to the step before arrived:
//!
//! 1. Messages, whose echoes must come back with their kind and their bytes: a short text, a
//!    compressed pattern, two empty messages, a text in three frames, a message of 70,000 bytes
//!    in one frame, whose header holds a 64-bit length (RFC 6455 §5.2), and the same bytes
//!    compressed in three frames.
//! 2. The text `ping me`, which asks the server for a Ping. The Ping, and after the client's
//!    Pong the text `ponged`, must come back.
//! 3. A Ping, whose Pong must return its payload.
//! 4. A Close frame with the status code 1000. The server's Close frame must come back, and
//!    then the server closes the socket (RFC 6455 §7.1.1).
//!
//! A server that sends its Close frame sooner ends the steps: the client answers and reports it.
const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const websocket = @import("websocket");
const constants = @import("../constants.zig");

const protocol = websocket.constants.protocol;
const names = websocket.handshake.names;

/// The pool of the mode. The upgrade is h11's, so it holds no QUIC state (decision 124).
pub const Pool = client.ConnectionPool(.{ .quic = false });

/// The subprotocol the handshake offers (RFC 6455 §4.1 item 10).
pub const subprotocol = "colibri.echo";
/// The text that asks the server for a Ping, the payload of that Ping, and the text the server
/// sends once it read the Pong.
const ping_request = "ping me";
const server_ping_payload = "python";
const ponged_message = "ponged";
/// The payload of the client's Ping, and the reason of its Close frame.
const ping_payload = "colibri";
const close_reason = "done";

/// One message the client sends.
const Message = struct {
    kind: websocket.Kind,
    bytes: []const u8,
    /// The frames the message goes in (RFC 6455 §5.4).
    frames: usize = 1,
    /// Whether the message goes compressed, when the handshake agreed permessage-deflate (RFC
    /// 7692 §6: each message is compressed or not, as its sender chooses).
    compress: bool = false,
};

const Step = union(enum) {
    /// A message whose echo must come back.
    message: Message,
    /// `ping_request`: the server's Ping and then `ponged_message` must come back.
    ask_ping,
    /// A Ping, whose Pong must return its payload.
    ping,
    /// The client's Close frame.
    close,
};

/// A message long enough to compress: a pattern of 300 bytes.
const short_pattern = pattern_bytes(short_pattern_len);
const short_pattern_len = 300;
/// A message whose one frame holds a 64-bit length (RFC 6455 §5.2).
const long_pattern = pattern_bytes(constants.websocket.message_len_max);
/// The period of each pattern, as the test-only endpoints' content has it.
const pattern_period = 251;
/// The frames of each fragmented message.
const fragments = 3;

const steps = [_]Step{
    .{ .message = .{ .kind = .text, .bytes = "hello over a websocket" } },
    .{ .message = .{ .kind = .binary, .bytes = &short_pattern, .compress = true } },
    .{ .message = .{ .kind = .text, .bytes = "" } },
    .{ .message = .{ .kind = .binary, .bytes = "", .compress = true } },
    // A frame may cut a character of a text message (RFC 6455 §5.6).
    .{ .message = .{ .kind = .text, .bytes = "snow \u{2603} and a bird \u{1f426} in three frames", .frames = fragments } },
    .{ .message = .{ .kind = .binary, .bytes = &long_pattern } },
    .{ .message = .{ .kind = .binary, .bytes = &long_pattern, .frames = fragments, .compress = true } },
    .ask_ping,
    .ping,
    .close,
};

pub const Error = error{
    /// The 101 does not answer the handshake the client sent.
    HandshakeWrong,
    /// A message, a Ping or a Pong that the step does not expect.
    AnswerWrong,
    /// The frames that wait for the pool do not fit `client_frames_len`, or one read
    /// took more passes than `passes_max`.
    WorkUnfinished,
};

/// Calls of `write_data` for one part of a message, at most: one that takes the part, and the
/// ones that write what an encoder held.
const calls_per_part_max = 4;
/// The unsent frames a connection holds at once, at most: a Pong and a Close frame.
const unsent_frames_max = 2;
/// The bytes of the tunnel the pool gives at a time, and the bytes the client holds until it
/// read them: one piece, after a frame that the pieces before cut (RFC 6455 §5.2, §5.5).
const piece_len = constants.websocket.client_piece_len;
const input_len = piece_len + protocol.frame_header_len_max + protocol.control_payload_len_max;
/// The bytes of the 101's header lines the client holds.
const section_len = 1024;
/// The lines the client adds to the upgrade: the key, the version, the subprotocol and the
/// extension's offer.
const handshake_lines_count = 4;

var pool: *Pool = undefined;
/// The program's random source, which gives the nonce and each masking key.
var random: std.Random align(@alignOf(std.Random)) = undefined;
var cpu_features: websocket.deflate.CpuFeatures align(@alignOf(websocket.deflate.CpuFeatures)) = undefined;

// The pool reads the key and the request's lines until the exchange's `finished`.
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

var connection: websocket.Connection align(@alignOf(websocket.Connection)) = undefined;
const Decoders = websocket.deflate.Pool(.{ .count = 1 });
var decoders: Decoders align(@alignOf(Decoders)) = .{};
var encoder: websocket.deflate.Encoder align(@alignOf(websocket.deflate.Encoder)) = undefined;

/// The bytes of the tunnel that wait for `receive`.
var input: [input_len]u8 = undefined;
var input_used: usize = 0;
/// The frames the client has yet to send the server. The first `frames_handed` bytes are
/// with the pool, which reads them in place until `body_taken`.
var frames: [constants.websocket.client_frames_len]u8 = undefined;
var frames_used: usize = 0;
var frames_handed: usize = 0;
/// The message that arrives.
var answer: [constants.websocket.message_len_max]u8 = undefined;
var answer_len: usize = 0;
var answer_kind: websocket.Kind align(@alignOf(websocket.Kind)) = .text;

// What the client saw, which `report` prints.
var switched: bool = false;
var deflate: bool = false;
var selected: bool = false;
var step: usize = 0;
var echoes: u32 = 0;
var server_pings: u32 = 0;
var pongs: u32 = 0;
/// The connection failed (RFC 6455 §7.1.7), or the client handed its last piece.
var failed: bool = false;
var ended: bool = false;
/// The status code and the reason of the server's Close frame, and whether one arrived.
var close_seen: bool = false;
var close_code: u16 = 0;
var close_reason_held: [protocol.control_payload_len_max]u8 = undefined;
var close_reason_len: usize = 0;
var transport_ended: bool = false;
var clean: bool = false;
var finished: bool = false;

/// Asks the upgrade of `path` through `held`. `source` is the program's random source.
pub fn start(held: *Pool, path: []const u8, source: std.Random, features: websocket.deflate.CpuFeatures) !void {
    pool = held;
    random = source;
    cpu_features = features;
    decoders.init();
    // RFC 6455 §4.1 item 7: the key is the base64 of a nonce of 16 bytes, selected randomly.
    var nonce: websocket.handshake.Nonce = undefined;
    random.bytes(&nonce);
    key = websocket.handshake.key_of(&nonce);
    handshake_lines = .{
        .{ .name = names.key, .value = &key },
        .{ .name = names.version, .value = websocket.handshake.version },
        .{ .name = names.protocol, .value = subprotocol },
        // RFC 7692 §7: the offer of permessage-deflate, with no context takeover.
        .{ .name = names.extensions, .value = websocket.deflate.offer },
    };
    // The upgrade is a GET that streams both bodies. The pool writes `Upgrade: websocket` and
    // `Connection: Upgrade` itself.
    upgrade = .{
        .method = "GET",
        .path = path,
        .headers = &handshake_lines,
        .streamed = .{ .request = true, .response = true },
        .websocket = true,
    };
    upgrade_id = try pool.request(&upgrade, &response);
}

/// The response's head arrived. A 101 that answers the handshake opens the tunnel, and the
/// client takes its first step.
pub fn on_headers(id: client.RequestId) !void {
    if (id != upgrade_id) return error.HandshakeWrong;
    // RFC 6455 §4.1: any status but 101 is a response of HTTP, and no tunnel opens.
    if (response.status != .switching_protocols) return error.HandshakeWrong;
    // RFC 6455 §4.1: a 101 whose Sec-WebSocket-Accept does not answer the key fails the
    // connection, and so does a subprotocol that the client did not offer.
    websocket.handshake.check_accept(&response.headers, &key) catch return error.HandshakeWrong;
    const chosen = websocket.handshake.response_protocol(&response.headers, subprotocol) catch return error.HandshakeWrong;
    selected = chosen != null;
    // RFC 7692 §5: what the server accepted of the offer, or null for no extension.
    const agreed = websocket.deflate.read_response(&response.headers, true) catch return error.HandshakeWrong;
    connection.init(.{
        .role = .client,
        .message_len_max = constants.websocket.message_len_max,
        .deflate = agreed,
        .decoders = if (agreed != null) decoders.storage() else null,
        .cpu_features = cpu_features,
    });
    deflate = agreed != null;
    switched = true;
    try take_step();
    try hand_frames();
}

/// `len` bytes of the server are in the response's body. `receive` reads a frame's header only
/// once it is whole, so the client joins the piece with the bytes of a frame that the piece
/// before cut, and gives the pool its memory back.
pub fn on_piece(held: client.Event.Piece) !void {
    if (held.id != upgrade_id or !switched) return error.AnswerWrong;
    assert(input_used + held.len <= input.len);
    @memcpy(input[input_used..][0..held.len], response.body[0..held.len]);
    input_used += held.len;
    pool.release_body(held.id);
    try read_frames();
    try write_unsent_frames();
    try hand_frames();
}

/// The pool took the frames it held. The ones written since move to the buffer's start.
pub fn on_frames_taken(id: client.RequestId) !void {
    if (id != upgrade_id or frames_handed == 0) return error.AnswerWrong;
    const left = frames_used - frames_handed;
    @memmove(frames[0..left], frames[frames_handed..frames_used]);
    frames_used = left;
    frames_handed = 0;
    try hand_frames();
}

/// The transport closed. RFC 6455 §7.1.4: the connection closed cleanly when both Close frames
/// passed.
pub fn on_transport_closed() void {
    if (!switched or transport_ended) return;
    transport_ended = true;
    clean = connection.transport_closed().clean;
}

/// The upgrade's exchange is over.
pub fn on_finished(id: client.RequestId) void {
    if (id == upgrade_id) finished = true;
}

/// Prints what the client saw, in one line that the script reads. True when the tunnel opened,
/// no rule failed, and it closed cleanly.
pub fn report() bool {
    const failure: []const u8 = if (!switched) "none" else if (connection.failure) |rule| @errorName(rule) else "none";
    std.debug.print("http-client: websocket switched={} subprotocol={} deflate={} echoes={d} server_pings={d} pongs={d} close={d} reason={s} clean={} failure={s}\n", .{
        switched, selected, deflate, echoes, server_pings, pongs, close_code, close_reason_held[0..close_reason_len], clean, failure,
    });
    return switched and finished and clean and !failed;
}

/// Writes what the step sends into `frames`.
fn take_step() !void {
    const space = frames[frames_used..];
    switch (steps[step]) {
        .message => |message| try write_message(message),
        .ask_ping => try write_message(.{ .kind = .text, .bytes = ping_request }),
        // RFC 6455 §5.5.2: a Ping may carry application data.
        .ping => frames_used += connection.write_ping(space, ping_payload, mask_key()) catch return error.WorkUnfinished,
        // RFC 6455 §7.4.1: 1000, a normal closure.
        .close => frames_used += connection.write_close(space, .{ .code = .normal, .reason = close_reason }, mask_key()) catch return error.WorkUnfinished,
    }
}

/// Writes `message` in its frames.
fn write_message(message: Message) !void {
    const coder: ?*websocket.deflate.Encoder = if (deflate and message.compress) &encoder else null;
    var offset: usize = 0;
    for (0..message.frames) |index| {
        const end = message.bytes.len * (index + 1) / message.frames;
        try write_part(message.kind, message.bytes[offset..end], index + 1 == message.frames, coder);
        offset = end;
    }
}

/// Writes one part of a message: a frame of its own, and for the last part the frames that
/// hold what an encoder kept.
fn write_part(kind: websocket.Kind, part: []const u8, last: bool, coder: ?*websocket.deflate.Encoder) !void {
    var rest = part;
    // Bounded: a call takes bytes of the part, writes a frame, or ends the message.
    for (0..calls_per_part_max) |_| {
        const sent = connection.write_data(frames[frames_used..], rest, .{ .kind = kind, .last = last, .mask_key = mask_key(), .encoder = coder }) catch return error.WorkUnfinished;
        frames_used += sent.written;
        rest = rest[sent.consumed..];
        if (sent.ended or (!last and rest.len == 0)) return;
    }
    return error.WorkUnfinished;
}

/// A new masking key for one frame (RFC 6455 §5.3: from a strong source of entropy).
fn mask_key() websocket.frame.MaskKey {
    var mask: websocket.frame.MaskKey = undefined;
    random.bytes(&mask);
    return mask;
}

/// Hands the pool the frames that wait. The pool holds one piece of a request at a time, so
/// frames written while it holds one go out at its `body_taken`.
fn hand_frames() !void {
    if (frames_handed > 0 or frames_used == 0 or ended) return;
    // RFC 6455 §7.1.7: a client that failed the connection closes it. The last piece of a
    // tunnel closes the connection from the client's side, once it went out.
    try pool.write_body(upgrade_id, frames[0..frames_used], if (failed) .last else .more);
    frames_handed = frames_used;
    ended = failed;
}

/// Reads each event that the input makes, and keeps the bytes of a frame that a piece cut.
fn read_frames() !void {
    var decoded: [constants.websocket.decoded_len]u8 = undefined;
    var offset: usize = 0;
    // Bounded: a pass reads a byte, gives bytes of a message, or gives an event at a frame's end.
    for (0..constants.websocket.passes_max) |_| {
        const received = connection.receive(input[offset..input_used], &decoded) catch {
            // The server's bytes broke a rule of RFC 6455 or RFC 7692, which `connection.failure`
            // names. The Close frame with the rule's status code waits unsent.
            failed = true;
            offset = input_used;
            break;
        };
        offset += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        try take_event(event);
    } else return error.WorkUnfinished;
    const left = input_used - offset;
    @memmove(input[0..left], input[offset..input_used]);
    input_used = left;
}

/// Acts on one event of the connection.
fn take_event(event: websocket.Connection.Event) !void {
    switch (event) {
        .message => |kind| {
            answer_kind = kind;
            answer_len = 0;
        },
        // The bytes are valid until the next `receive`, so the client copies them. The
        // connection gives `message_len_max` bytes of one message at most.
        .data => |bytes| {
            @memcpy(answer[answer_len..][0..bytes.len], bytes);
            answer_len += bytes.len;
        },
        .end => try on_answer(),
        // The connection now holds an unsent Pong, which `write_unsent_frames` writes.
        .ping => |payload| {
            if (steps[step] != .ask_ping or !std.mem.eql(u8, payload, server_ping_payload)) return error.AnswerWrong;
            server_pings += 1;
        },
        .pong => |payload| {
            if (steps[step] != .ping or !std.mem.eql(u8, payload, ping_payload)) return error.AnswerWrong;
            pongs += 1;
            try advance();
        },
        // The Close frame that answers this one waits unsent, when the client sent none.
        .close => |close| {
            close_seen = true;
            close_code = if (close.code) |code| @intFromEnum(code) else 0;
            close_reason_len = close.reason.len;
            @memcpy(close_reason_held[0..close.reason.len], close.reason);
        },
    }
}

/// A whole message arrived: the answer to the step.
fn on_answer() !void {
    const bytes = answer[0..answer_len];
    switch (steps[step]) {
        .message => |message| if (answer_kind != message.kind or !std.mem.eql(u8, bytes, message.bytes)) return error.AnswerWrong,
        .ask_ping => if (server_pings == 0 or answer_kind != .text or !std.mem.eql(u8, bytes, ponged_message)) return error.AnswerWrong,
        .ping, .close => return error.AnswerWrong,
    }
    echoes += 1;
    try advance();
}

fn advance() !void {
    assert(step + 1 < steps.len);
    step += 1;
    try take_step();
}

/// Writes each unsent frame of the connection: the Pong of the last Ping, and the Close frame
/// that answers the server's or names a failure.
fn write_unsent_frames() !void {
    // Bounded: a connection holds two unsent frames at most, a Pong and a Close frame.
    for (0..unsent_frames_max) |_| {
        if (!connection.has_unsent_frames()) return;
        const written = connection.write_pending(frames[frames_used..], mask_key());
        if (written == 0) return error.WorkUnfinished;
        frames_used += written;
    }
}

fn pattern_bytes(comptime len: usize) [len]u8 {
    const branches_per_byte = 4;
    @setEvalBranchQuota(len * branches_per_byte);
    var bytes: [len]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @intCast(index % pattern_period);
    return bytes;
}
