//! The program that `zig build instructions` counts (tools/instructions.zig, design §8 step 129,
//! decision 193): one case of the `websocket` module's work, a given number of times, so that
//! pepegrillo's `instructions` tool counts what each one takes under cachegrind. It opens no
//! socket and reads no clock.
//!
//!     websocket_count <case> <rounds>
//!
//! In each `echo-` case, a server's `websocket.Connection` reads one message of a client, whole
//! in one masked frame, and writes its echo, as a route does for each message of
//! `bench/run.sh --websocket`:
//!
//! - `echo-64` and `echo-16k`: a binary message of 64 bytes, and one of 16,384.
//! - `echo-text-1k`: a text message of 1,024 bytes, whose UTF-8 the connection checks.
//! - `echo-deflate-1k`: the same 1,024 bytes as a compressed binary message, which the
//!   connection inflates, and whose echo it compresses (RFC 7692).
//!
//! In `echo-into-64` and `echo-into-16k`, the server reads the same frame where it is, with
//! `receive_into`. It places the message's bytes after the place of the header of the frame that
//! echoes them, and writes that header alone, as a route does since design §8 step 132 for a
//! message that a run of a socket's bytes cuts. In `echo-whole-64` and `echo-whole-16k`, the
//! server takes the message in one call, with `peek_message` and `take_message`, as a route
//! does for a frame that a run holds whole.
//!
//! In `client-64`, a client's connection writes a masked binary message of 64 bytes and reads its
//! echo. In `handshake`, a server reads the fields of an upgrade request and derives its
//! Sec-WebSocket-Accept (RFC 6455 §4.2.2).
//!
//! Each coder and the UTF-8 check run on no CPU feature, so each machine of one architecture
//! counts the same code. Before the counted rounds, each case runs once and compares what it
//! wrote with what it must write, so a count never measures an echo that failed.
//!
//! A count is the same on a busy runner as on a quiet one, so it can hold a commit where a time
//! cannot (docs/performance.md).
const std = @import("std");
const assert = std.debug.assert;
const websocket = @import("websocket");
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Connection = websocket.Connection;
const protocol = websocket.constants.protocol;

const Case = enum {
    @"echo-64",
    @"echo-16k",
    @"echo-text-1k",
    @"echo-deflate-1k",
    @"echo-into-64",
    @"echo-into-16k",
    @"echo-whole-64",
    @"echo-whole-16k",
    @"client-64",
    handshake,
};

/// The bytes of each case's message.
const small_len = 64;
const text_len = 1024;
const large_len = 16384;
/// The longest message, and the longest frame that holds one.
const message_len_max = large_len;
const frame_len_max = message_len_max + protocol.frame_header_len_max;
/// Space for the bytes that one call inflates.
const decoded_len = 4096;
/// Calls of `receive` one frame takes, at most: one for each event, and one for each run of
/// `decoded_len` bytes of a compressed message.
const passes_max = 16;
/// Calls of `write_data` one echo takes, at most: an encoder may end a message in a frame of its
/// own.
const writes_max = 4;
/// The masking key of each frame of a client: RFC 6455 §5.7's.
const mask_key: websocket.frame.MaskKey = "\x37\xfa\x21\x3d".*;
/// The words that fill each message. They compress, as the text of a JSON document does.
const words = "{\"id\":12345,\"name\":\"colibri\",\"tags\":[\"websocket\",\"echo\"],\"ok\":true}";
/// The key of RFC 6455 §1.3's handshake, and the Sec-WebSocket-Accept that answers it.
const sample_key = "dGhlIHNhbXBsZSBub25jZQ==";
const sample_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// A decoder for the one compressed message that a connection reads at once.
const Decoders = websocket.deflate.Pool(.{ .count = 1 });

const Failure = error{ Usage, EchoDiffers, AcceptDiffers, WorkUnfinished };

/// Everything a case holds. The program has one, in static memory.
const State = struct {
    server: Connection,
    client: Connection,
    decoders: Decoders,
    encoder: websocket.deflate.Encoder,
    /// The message of the case, and its bytes.
    message: [message_len_max]u8,
    message_len: usize,
    kind: websocket.Kind,
    compressed: bool,
    /// The client's frame that holds the message, and the server's frame that echoes it.
    request: [frame_len_max]u8,
    request_len: usize,
    answer: [frame_len_max]u8,
    answer_len: usize,
    /// The bytes that a round reads from, since `receive` removes a mask in place.
    input: [frame_len_max]u8,
    /// The bytes of a message that a round read, and the frames that it wrote.
    read: [message_len_max]u8,
    output: [frame_len_max]u8,
    decoded: [decoded_len]u8,
};

var state: State align(@alignOf(State)) = undefined;

/// The fields of an upgrade request, as `websocket.handshake.read_request` walks them.
const Lines = struct {
    fields: []const websocket.http.Field,

    const Walk = struct {
        fields: []const websocket.http.Field,
        index: usize = 0,

        pub fn next(walk: *Walk) ?websocket.http.Field {
            if (walk.index == walk.fields.len) return null;
            walk.index += 1;
            return walk.fields[walk.index - 1];
        }
    };

    pub fn iterator(lines: *const Lines) Walk {
        return .{ .fields = lines.fields };
    }
};

/// The fields that a browser's handshake holds.
const upgrade_fields = [_]websocket.http.Field{
    .{ .name = "host", .value = "127.0.0.1:8443" },
    .{ .name = "connection", .value = "Upgrade" },
    .{ .name = "upgrade", .value = "websocket" },
    .{ .name = "origin", .value = "https://127.0.0.1:8443" },
    .{ .name = "sec-websocket-version", .value = websocket.handshake.version },
    .{ .name = "user-agent", .value = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36" },
    .{ .name = "sec-websocket-key", .value = sample_key },
    .{ .name = "sec-websocket-extensions", .value = "permessage-deflate; client_max_window_bits" },
};

/// Starts both connections of `case`, and writes the client's frame that holds its message.
fn start(case: Case) Failure!void {
    state.message_len = switch (case) {
        .@"echo-16k", .@"echo-into-16k", .@"echo-whole-16k" => large_len,
        .@"echo-text-1k", .@"echo-deflate-1k" => text_len,
        .@"echo-64", .@"echo-into-64", .@"echo-whole-64", .@"client-64", .handshake => small_len,
    };
    for (state.message[0..state.message_len], 0..) |*byte, index| byte.* = words[index % words.len];
    state.kind = if (case == .@"echo-text-1k") .text else .binary;
    state.compressed = case == .@"echo-deflate-1k";
    state.decoders.init();
    const cpu_features = websocket.deflate.CpuFeatures.none();
    const agreed: ?websocket.deflate.Agreed = if (state.compressed) .{} else null;
    const decoders: ?websocket.deflate.Storage = if (state.compressed) state.decoders.storage() else null;
    state.server.init(.{ .role = .server, .message_len_max = message_len_max, .deflate = agreed, .decoders = decoders, .cpu_features = cpu_features });
    state.client.init(.{ .role = .client, .message_len_max = message_len_max, .deflate = agreed, .decoders = decoders, .cpu_features = cpu_features });
    state.request_len = try write_message(&state.client, &state.request, mask_key);
}

/// Writes the case's message as the frames of `connection`, into `output`. Returns their bytes.
fn write_message(connection: *Connection, output: []u8, key: ?websocket.frame.MaskKey) Failure!usize {
    const encoder: ?*websocket.deflate.Encoder = if (state.compressed) &state.encoder else null;
    var rest: []const u8 = state.message[0..state.message_len];
    var written: usize = 0;
    // Bounded: a call takes the payload or ends the message.
    for (0..writes_max) |_| {
        const sent = connection.write_data(output[written..], rest, .{ .kind = state.kind, .mask_key = key, .encoder = encoder }) catch
            return error.WorkUnfinished;
        written += sent.written;
        rest = rest[sent.consumed..];
        if (sent.ended) return written;
    }
    return error.WorkUnfinished;
}

/// Reads the one message that `frames` holds, with `connection`, into `state.read`. Returns its
/// bytes.
fn read_message(connection: *Connection, frames: []const u8) Failure!usize {
    // `receive` removes a mask in place, so each round reads a copy, as it reads a socket's bytes.
    @memcpy(state.input[0..frames.len], frames);
    var offset: usize = 0;
    var read_len: usize = 0;
    // Bounded: a pass reads bytes or gives an event.
    for (0..passes_max) |_| {
        const received = connection.receive(state.input[offset..frames.len], &state.decoded) catch return error.EchoDiffers;
        offset += received.consumed;
        const event = received.event orelse continue;
        switch (event) {
            .message => read_len = 0,
            .data => |bytes| {
                @memcpy(state.read[read_len..][0..bytes.len], bytes);
                read_len += bytes.len;
            },
            .end => return read_len,
            .ping, .pong, .close => return error.EchoDiffers,
        }
    }
    return error.WorkUnfinished;
}

/// One round of an `echo-` case: the server reads the client's frame and writes the echo into
/// `state.output`. Returns the echo's bytes.
fn echo() Failure!usize {
    const read_len = try read_message(&state.server, state.request[0..state.request_len]);
    if (read_len != state.message_len) return error.EchoDiffers;
    return write_message(&state.server, &state.output, null);
}

/// One round of an `echo-into-` case: the server reads the client's frame where it is, places
/// the message's bytes in `state.output` after the place of the echo's header, and writes that
/// header. Returns the echo's bytes.
fn echo_into() Failure!usize {
    const frames: []const u8 = state.request[0..state.request_len];
    var offset: usize = 0;
    var header_len: usize = 0;
    var len: usize = 0;
    var placed_len: usize = 0;
    // Bounded: a pass reads bytes or gives an event.
    for (0..passes_max) |_| {
        const space = state.output[header_len + placed_len ..][0 .. len - placed_len];
        const received = state.server.receive_into(frames[offset..], space) catch return error.EchoDiffers;
        offset += received.consumed;
        const event = received.event orelse continue;
        switch (event) {
            .message => {
                // RFC 6455 §5.2: the header of a message of one frame states its length.
                len = @intCast(state.server.message_len() orelse return error.EchoDiffers);
                header_len = websocket.frame.header_len(len, false);
            },
            .data => |bytes| placed_len += bytes.len,
            .end => {
                if (placed_len != state.message_len) return error.EchoDiffers;
                const written = state.server.write_data_header(&state.output, len, .{ .kind = state.kind }) catch return error.WorkUnfinished;
                return written + len;
            },
            .ping, .pong, .close => return error.EchoDiffers,
        }
    }
    return error.WorkUnfinished;
}

/// One round of an `echo-whole-` case: the server finds the client's frame whole where it is,
/// takes its message into `state.output` after the place of the echo's header, and writes that
/// header. Returns the echo's bytes.
fn echo_whole() Failure!usize {
    const frames: []const u8 = state.request[0..state.request_len];
    const message = state.server.peek_message(frames) orelse return error.EchoDiffers;
    if (message.len != state.message_len or message.frame_len != frames.len) return error.EchoDiffers;
    const header_len = websocket.frame.header_len(message.len, false);
    state.server.take_message(frames, message, state.output[header_len..][0..message.len]) catch return error.EchoDiffers;
    const written = state.server.write_data_header(state.output[0..header_len], message.len, .{ .kind = message.kind }) catch
        return error.WorkUnfinished;
    return written + message.len;
}

/// One round of `client-64`: the client writes its message, masked, and reads the server's echo.
fn client_round() Failure!usize {
    const written = try write_message(&state.client, &state.output, mask_key);
    const read_len = try read_message(&state.client, state.answer[0..state.answer_len]);
    if (read_len != state.message_len) return error.EchoDiffers;
    return written;
}

/// One round of `handshake`: the server reads the request's fields and derives the accept.
fn handshake_round() Failure!usize {
    const lines: Lines = .{ .fields = &upgrade_fields };
    const opening = websocket.handshake.read_request(&lines) catch return error.AcceptDiffers;
    const accept = websocket.handshake.accept_of(opening.key);
    @memcpy(state.output[0..accept.len], &accept);
    return accept.len;
}

fn round(case: Case) Failure!usize {
    return switch (case) {
        .@"client-64" => client_round(),
        .handshake => handshake_round(),
        .@"echo-into-64", .@"echo-into-16k" => echo_into(),
        .@"echo-whole-64", .@"echo-whole-16k" => echo_whole(),
        .@"echo-64", .@"echo-16k", .@"echo-text-1k", .@"echo-deflate-1k" => echo(),
    };
}

/// Runs the case once, and requires what it wrote: the echo that a client reads as the message,
/// the client's frame, or RFC 6455 §1.3's accept. It keeps the server's echo for `client-64`.
fn check(case: Case) Failure!void {
    state.answer_len = try echo();
    @memcpy(state.answer[0..state.answer_len], state.output[0..state.answer_len]);
    const read_len = try read_message(&state.client, state.answer[0..state.answer_len]);
    if (!std.mem.eql(u8, state.read[0..read_len], state.message[0..state.message_len])) return error.EchoDiffers;
    const written = try round(case);
    switch (case) {
        .handshake => if (!std.mem.eql(u8, state.output[0..written], sample_accept)) return error.AcceptDiffers,
        .@"client-64" => if (!std.mem.eql(u8, state.output[0..written], state.request[0..state.request_len])) return error.EchoDiffers,
        else => if (!std.mem.eql(u8, state.output[0..written], state.answer[0..state.answer_len])) return error.EchoDiffers,
    }
}

pub fn main(init: std.process.Init) !void {
    const arguments = try init.minimal.args.toSlice(init.arena.allocator());
    const arguments_len = 3;
    if (arguments.len != arguments_len) return error.Usage;
    const case = std.meta.stringToEnum(Case, arguments[1]) orelse return error.Usage;
    const rounds = try std.fmt.parseInt(usize, arguments[2], 10);
    try start(case);
    try check(case);
    var written_len: usize = 0;
    for (0..rounds) |_| written_len += try round(case);
    // Each round writes the same bytes, which `check` compared.
    const each_len = try round(case);
    assert(written_len == rounds * each_len);
}
