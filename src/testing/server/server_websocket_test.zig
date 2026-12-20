//! The tests of the `--routes websocket` mode of the test-only server (`server_websocket.zig`,
//! design §8 step 130), on one worker with no socket (`server_worker_test_support.zig`).
//!
//! A client's `websocket.Connection` writes each frame with its mask. A test hands the worker
//! those frames in runs of a length it names, so that a run cuts a frame at each place. It then
//! reads what the worker holds to send: each echo, and the frames that hold it. No test ends a
//! tunnel, so the server's log gets no line. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const websocket = @import("websocket");
const constants = @import("../constants.zig");
const cpu = @import("../cpu.zig");
const server_mode = @import("server_mode.zig");
const server_worker = @import("server_worker.zig");
const support = @import("server_worker_test_support.zig");

const testing = std.testing;
const Kind = websocket.Kind;

const upgrade = "GET /echo HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" ++
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
const offer = "Sec-WebSocket-Extensions: " ++ websocket.deflate.offer ++ "\r\n";
const switched = "HTTP/1.1 101 ";
/// The masking key of each frame of the client: RFC 6455 §5.7's.
const mask_key: websocket.frame.MaskKey = "\x37\xfa\x21\x3d".*;

const message_len_max = constants.websocket.message_len_max;
/// The most bytes of payload in one frame of an echo.
const payload_len_max = constants.websocket.frame_payload_len;
/// The most bytes of one run: what the worker's socket reads at once.
const run_len_max: usize = constants.wire_read_len;
/// Room for the frames a test's client writes before it hands them, and for what the worker
/// sends back: the longest message this many times.
const messages_held_max = 4;
const frames_len_max = messages_held_max * message_len_max;
/// Room for the bytes of a compressed echo that one call inflates.
const decoded_len = 4096;
/// Calls that one message takes at most: of `write_data` for a frame of the client, of
/// `receive` for an echo, and sends of the worker for one run.
const writes_max = 4;
const passes_max = 256;
const sends_max = 64;
/// The frames that hold one echo, at most.
const echo_frames_max = message_len_max / payload_len_max + writes_max;

const Decoders = websocket.deflate.Pool(.{ .count = 1 });

comptime {
    // One run holds a frame with the longest payload of an echo's frame, whole.
    assert(run_len_max >= payload_len_max + websocket.frame.header_len(payload_len_max, true));
}

/// The client of the test that runs, and the bytes it holds.
var client: websocket.Connection align(@alignOf(websocket.Connection)) = undefined;
var decoders: Decoders align(@alignOf(Decoders)) = .{};
var encoder: websocket.deflate.Encoder align(@alignOf(websocket.deflate.Encoder)) = undefined;
/// The frames the client wrote and has not handed.
var frames: [frames_len_max]u8 = undefined;
var frames_len: usize = 0;
/// The bytes the worker sent, and how many of them the client read.
var sent: [frames_len_max]u8 = undefined;
var sent_len: usize = 0;
var read_len: usize = 0;
/// The Pongs the client read, and the payload of the Ping that each answers.
var pongs: usize = 0;
const ping_payload = "between";
/// The bytes of each message a test sends.
var plain: [message_len_max]u8 = undefined;

/// A worker in the mode, and its one socket.
const Tunnel = struct {
    worker: *server_worker.Worker,
    index: usize,
};

/// Starts worker 0 in the `--routes websocket` mode, and opens a tunnel to `GET /echo`, with
/// permessage-deflate when `deflate` asks. The test sets the mode back. Test-only.
fn open(deflate: bool) !Tunnel {
    server_mode.routes_mode = .websocket;
    const worker = try support.fresh_worker();
    const index = support.accept(worker, 0);
    const request = if (deflate) upgrade ++ offer ++ "\r\n" else upgrade ++ "\r\n";
    support.deliver(worker, index, request, constants.tick_ns);
    const answer = support.staged(worker, index);
    try testing.expectStringStartsWith(answer, switched);
    try testing.expectEqual(deflate, std.mem.find(u8, answer, websocket.deflate.name) != null);
    support.send_took(worker, index, answer.len);
    decoders.init();
    client.init(.{
        .role = .client,
        .message_len_max = message_len_max,
        .deflate = if (deflate) .{} else null,
        .decoders = if (deflate) decoders.storage() else null,
        .cpu_features = cpu.features(),
    });
    frames_len = 0;
    sent_len = 0;
    read_len = 0;
    pongs = 0;
    return .{ .worker = worker, .index = index };
}

/// `len` bytes that no period of a frame or of a key repeats. Test-only.
fn bytes_of(len: usize) []const u8 {
    const period = 251;
    for (plain[0..len], 0..) |*octet, index| octet.* = @intCast(index % period);
    return plain[0..len];
}

/// `len` bytes of text, which compress. Test-only.
fn text_of(len: usize) []const u8 {
    const words = "colibri echoes each message. ";
    for (plain[0..len], 0..) |*octet, index| octet.* = words[index % words.len];
    return plain[0..len];
}

/// Adds one frame of a message to the client's frames, with `payload` whole. A compressed
/// message's last frame may be two: an encoder may end a message with a frame of its own.
/// Test-only.
fn add_frame(kind: Kind, payload: []const u8, last: bool, compress: bool) !void {
    const coder: ?*websocket.deflate.Encoder = if (compress) &encoder else null;
    var rest = payload;
    for (0..writes_max) |_| {
        const wrote = try client.write_data(frames[frames_len..], rest, .{ .kind = kind, .last = last, .mask_key = mask_key, .encoder = coder });
        frames_len += wrote.written;
        rest = rest[wrote.consumed..];
        if (rest.len == 0 and (wrote.ended or !last)) return;
    }
    return error.TestUnexpectedResult;
}

/// Adds a Ping with `payload` to the client's frames. Test-only.
fn add_ping(payload: []const u8) !void {
    frames_len += try client.write_ping(frames[frames_len..], payload, mask_key);
}

/// Hands the worker the client's frames in runs of `run_len` bytes, and takes what it sends
/// after each run. Test-only.
fn hand(tunnel: Tunnel, run_len: usize) !void {
    assert(run_len > 0 and run_len <= run_len_max);
    var offset: usize = 0;
    // Bounded: each pass hands one byte at least.
    for (0..frames_len) |_| {
        if (offset == frames_len) break;
        const len = @min(run_len, frames_len - offset);
        support.deliver(tunnel.worker, tunnel.index, frames[offset..][0..len], constants.tick_ns);
        offset += len;
        try take_sent(tunnel);
    }
    assert(offset == frames_len);
    frames_len = 0;
}

/// Takes each byte the worker holds to send. Test-only.
fn take_sent(tunnel: Tunnel) !void {
    for (0..sends_max) |_| {
        const staged = support.staged(tunnel.worker, tunnel.index);
        if (staged.len == 0) return;
        @memcpy(sent[sent_len..][0..staged.len], staged);
        sent_len += staged.len;
        support.send_took(tunnel.worker, tunnel.index, staged.len);
    }
    return error.TestUnexpectedResult;
}

/// What the frames of the next message in `sent` are.
const Framing = struct {
    /// The data frames that hold the message, and the payload of the first.
    count: usize,
    first_payload_len: u64,
    /// The first frame's "Per-Message Compressed" bit (RFC 7692 §6.1).
    compressed: bool,
};

/// Reads the headers of the next message's frames, from the place the client read to. A
/// server masks no frame (RFC 6455 §5.1), so the headers are as the worker wrote them.
/// Test-only.
fn framing_of_next() !Framing {
    var framing: Framing = .{ .count = 0, .first_payload_len = 0, .compressed = false };
    var at = read_len;
    for (0..echo_frames_max) |_| {
        const read = (try websocket.frame.read_header(sent[at..sent_len])) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(null, read.header.mask_key);
        at += read.len + @as(usize, @intCast(read.header.payload_len));
        // A Pong may stand before a message, or between its frames (RFC 6455 §5.4).
        if (read.header.opcode.is_control()) continue;
        if (framing.count == 0) {
            framing.first_payload_len = read.header.payload_len;
            framing.compressed = read.header.rsv1;
        }
        framing.count += 1;
        if (read.header.fin) return framing;
    }
    return error.TestUnexpectedResult;
}

/// Requires the bytes of one `data` event to be the next bytes of `expected`, and returns the
/// bytes of the message read so far. Test-only.
fn expect_data(expected: []const u8, echo_len: usize, bytes: []const u8) !usize {
    try testing.expect(bytes.len <= expected.len - echo_len);
    try testing.expectEqualSlices(u8, expected[echo_len..][0..bytes.len], bytes);
    return echo_len + bytes.len;
}

/// Reads the next message the worker sent with the client's connection, and requires it to be
/// `expected`, of `kind`. It counts each Pong before the message's end. Test-only.
fn expect_message(kind: Kind, expected: []const u8) !void {
    var decoded: [decoded_len]u8 = undefined;
    var echo_len: usize = 0;
    for (0..passes_max) |_| {
        const received = try client.receive(sent[read_len..sent_len], &decoded);
        read_len += received.consumed;
        const event = received.event orelse {
            // The worker sent less than a whole message.
            try testing.expect(received.consumed > 0);
            continue;
        };
        switch (event) {
            .message => |got| try testing.expectEqual(kind, got),
            .data => |bytes| echo_len = try expect_data(expected, echo_len, bytes),
            .end => return testing.expectEqual(expected.len, echo_len),
            .pong => |payload| try count_pong(payload),
            .ping, .close => return error.TestUnexpectedResult,
        }
    }
    return error.TestUnexpectedResult;
}

/// Counts a Pong, which returns the Ping's payload (RFC 6455 §5.5.3). Test-only.
fn count_pong(payload: []const u8) !void {
    try testing.expectEqualStrings(ping_payload, payload);
    pongs += 1;
}

/// Reads what the worker sent after the last echo, which holds Pongs alone. Test-only.
fn read_pongs() !void {
    var decoded: [decoded_len]u8 = undefined;
    for (0..passes_max) |_| {
        if (read_len == sent_len) return;
        const received = try client.receive(sent[read_len..sent_len], &decoded);
        read_len += received.consumed;
        const event = received.event orelse return error.TestUnexpectedResult;
        if (event != .pong) return error.TestUnexpectedResult;
        try count_pong(event.pong);
    }
    return error.TestUnexpectedResult;
}

/// Requires the next message the worker sent to be `expected`, of `kind`, in `frame_count`
/// data frames, the first with `first_payload_len` bytes and no compression. Test-only.
fn expect_echo(kind: Kind, expected: []const u8, frame_count: usize, first_payload_len: usize) !void {
    const framing = try framing_of_next();
    try testing.expectEqual(frame_count, framing.count);
    try testing.expectEqual(@as(u64, first_payload_len), framing.first_payload_len);
    try testing.expect(!framing.compressed);
    try expect_message(kind, expected);
}

/// Requires the client to have read each byte the worker sent, and empties what it sent.
/// Test-only.
fn expect_all_read() !void {
    try testing.expectEqual(sent_len, read_len);
    sent_len = 0;
    read_len = 0;
}

/// The frames an echo of `len` bytes takes with no compression: `payload_len_max` bytes each,
/// and the rest in the last (RFC 6455 §5.4). Test-only.
fn frames_of(len: usize) usize {
    return @max(1, std.math.divCeil(usize, len, payload_len_max) catch unreachable);
}

/// Sends one message in one frame, in runs of `run_len` bytes, and requires its echo.
/// Test-only.
fn expect_round(tunnel: Tunnel, kind: Kind, message: []const u8, run_len: usize) !void {
    try add_frame(kind, message, true, false);
    try hand(tunnel, run_len);
    try expect_echo(kind, message, frames_of(message.len), @min(message.len, payload_len_max));
    try expect_all_read();
}

test "RFC 6455 §5.2: a message that one run holds is echoed in one frame, at each length of a header" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // The lengths at which a frame's header changes, and the longest payload of one frame.
    const lengths = [_]usize{ 0, 1, 125, 126, 127, 4096, payload_len_max - 1, payload_len_max };
    for (lengths) |len| {
        try expect_round(tunnel, .binary, bytes_of(len), run_len_max);
        try expect_round(tunnel, .text, text_of(len), run_len_max);
    }
}

test "RFC 6455 §5.4: an echo of more bytes than one frame holds goes in frames of that length" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // Each message takes more runs than one, so the route reads it in pieces.
    const lengths = [_]usize{ payload_len_max + 1, 2 * payload_len_max, 65_535, 65_536, message_len_max };
    for (lengths) |len| try expect_round(tunnel, .binary, bytes_of(len), run_len_max);
    // The same lengths in runs that end at other places of each frame.
    const run_len = 4999;
    for (lengths) |len| try expect_round(tunnel, .binary, bytes_of(len), run_len);
    // A message longer than the input, one byte a run: a run of one byte meets a full input.
    try expect_round(tunnel, .binary, bytes_of(message_len_max), 1);
}

test "design §8 step 130: a frame that a run cuts at each place of its header and its payload is echoed whole" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // A frame of 17 bytes, then one with a header of 8 bytes, with a length of 16 bits and the
    // mask, and a payload of 300. So a run of 18 bytes ends one byte into the second header,
    // and each longer run ends at the next place of the second frame.
    const first = "eleven byte";
    const len = 300;
    const run_lens_end = 40;
    for (1..run_lens_end) |run_len| {
        try add_frame(.binary, first, true, false);
        try add_frame(.text, text_of(len), true, false);
        try hand(tunnel, run_len);
        try expect_echo(.binary, first, 1, first.len);
        try expect_echo(.text, text_of(len), 1, len);
        try expect_all_read();
    }
    // The longest payload of one frame, in three runs and in more.
    const run_lens = [_]usize{ payload_len_max / 2, 5000, 1021 };
    for (run_lens) |run_len| try expect_round(tunnel, .binary, bytes_of(payload_len_max), run_len);
}

test "RFC 6455 §5.4: a fragmented message is echoed whole, with a Ping between its frames answered" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const message = bytes_of(3 * payload_len_max);
    const first_len = 5000;
    const second_len = 1;
    const run_lens = [_]usize{ run_len_max, 4999, 600 };
    for (run_lens) |run_len| {
        try add_frame(.binary, message[0..first_len], false, false);
        try add_ping(ping_payload);
        try add_frame(.binary, message[first_len..][0..second_len], false, false);
        try add_frame(.binary, message[first_len + second_len ..], true, false);
        // The next message follows in the same runs.
        try add_frame(.text, "next", true, false);
        try hand(tunnel, run_len);
        pongs = 0;
        try expect_echo(.binary, message, frames_of(message.len), payload_len_max);
        try expect_echo(.text, "next", 1, "next".len);
        // RFC 6455 §5.5.2: one Pong answers the Ping, before the echoes or after them.
        try read_pongs();
        try testing.expectEqual(1, pongs);
        try expect_all_read();
    }
}

test "design §8 step 130: many messages in one run are echoed in their order" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const count = 60;
    const len_step = 37;
    const len_period = 700;
    const run_lens = [_]usize{ run_len_max, 1000, 13 };
    for (run_lens) |run_len| {
        for (0..count) |index| try add_frame(.binary, bytes_of(index * len_step % len_period), true, false);
        try hand(tunnel, run_len);
        for (0..count) |index| {
            const len = index * len_step % len_period;
            try expect_echo(.binary, bytes_of(len), 1, len);
        }
        try expect_all_read();
    }
}

test "design §8 step 130: messages that runs cut until the input is full are echoed whole" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // Each run ends in a payload, so the route holds bytes in its input after each, and the
    // input fills: twice its length in each round, in frames that one run does not hold.
    const len = payload_len_max;
    const count = 2 * constants.websocket.input_len / len;
    const run_lens = [_]usize{ len - 1, len / 2 + 1, len / 3 };
    for (run_lens) |run_len| {
        for (0..count) |index| try add_frame(if (index % 2 == 0) .binary else .text, text_of(len - index), true, false);
        try hand(tunnel, run_len);
        for (0..count) |index| try expect_echo(if (index % 2 == 0) .binary else .text, text_of(len - index), 1, len - index);
        try expect_all_read();
    }
}

test "design §8 step 130: a fragment's header that the input's end cuts is read after the input makes room" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // One whole message fills half of the input, in runs that each end in a payload, so the
    // route moves none of its bytes. The first fragment of the next message then ends
    // `cut_len` bytes before the input's end: the input is full inside the second header.
    const header_len = websocket.frame.header_len(payload_len_max, true);
    const input_len = constants.websocket.input_len;
    const before_len = input_len / 2;
    const held_start = before_len + 2 * header_len;
    const cut_len = 3;
    const first_len = input_len - held_start - cut_len;
    const second_len = 1000;
    const run_len = payload_len_max - 1;
    // The bytes the route holds are no more than the bytes before them, so it moves them to
    // the input's start. The rest of the run that filled the input then lies over the place
    // they left, before the route reads a byte more of the message.
    const run_rest_len = @min(run_len - input_len % run_len, header_len - cut_len + second_len);
    try testing.expect(first_len <= held_start and first_len + cut_len + run_rest_len > held_start);
    try testing.expectEqual(header_len, websocket.frame.header_len(before_len, true));
    try testing.expectEqual(header_len, websocket.frame.header_len(first_len, true));
    const message = text_of(first_len + second_len);
    try add_frame(.binary, message[0..before_len], true, false);
    try add_frame(.text, message[0..first_len], false, false);
    try add_frame(.text, message[first_len..], true, false);
    try hand(tunnel, run_len);
    try expect_echo(.binary, message[0..before_len], frames_of(before_len), payload_len_max);
    try expect_echo(.text, message, frames_of(message.len), payload_len_max);
    try expect_all_read();
}

test "decision 103: echoes that pass the end of the response's memory are whole" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // Three times the response's memory, in echoes of one frame and of two.
    const lengths = [_]usize{ payload_len_max, payload_len_max - 100, payload_len_max + 100 };
    const rounds = 3 * constants.websocket.response_buffer_bytes / (lengths.len * payload_len_max);
    for (0..rounds) |_| {
        for (lengths) |len| try expect_round(tunnel, .binary, bytes_of(len), run_len_max);
    }
}

/// Sends `count` messages of `len` bytes of text in each of `rounds` runs, and requires each
/// echo. Test-only.
fn expect_small_rounds(tunnel: Tunnel, len: usize, count: usize, rounds: usize) !void {
    const message = text_of(len);
    for (0..rounds) |_| {
        for (0..count) |_| try add_frame(.text, message, true, false);
        try hand(tunnel, run_len_max);
        for (0..count) |_| try expect_message(.text, message);
        try expect_all_read();
    }
}

test "decision 103: short echoes reach the end of the response's memory, as they are and compressed" {
    defer server_mode.routes_mode = .none;
    // A frame of 102 bytes: the memory at the writer falls under one frame's length before it
    // ends, and the route then writes each frame from its spare one.
    const len = 100;
    const count = 100;
    const frame_len = len + websocket.frame.header_len(len, false);
    const rounds = 2 * constants.websocket.response_buffer_bytes / (count * frame_len);
    try expect_small_rounds(try open(false), len, count, rounds);
    // A compressed echo of the same text is shorter, so more rounds reach the memory's end.
    const compressed_len_min = 8;
    const compressed_rounds = 2 * constants.websocket.response_buffer_bytes / (count * compressed_len_min);
    try expect_small_rounds(try open(true), len, count, compressed_rounds);
}

/// Sends one message of a tunnel with permessage-deflate, compressed when `compress` asks, in
/// runs of `run_len` bytes, and requires its echo: compressed from `compress_len_min` bytes.
/// Test-only.
fn expect_deflate_round(tunnel: Tunnel, kind: Kind, message: []const u8, compress: bool, run_len: usize) !void {
    try add_frame(kind, message, true, compress);
    try hand(tunnel, run_len);
    const framing = try framing_of_next();
    // RFC 7692 §6: each message is compressed or not, as its sender chooses.
    try testing.expectEqual(message.len >= constants.websocket.compress_len_min, framing.compressed);
    try expect_message(kind, message);
    try expect_all_read();
}

test "RFC 7692 §7.2.1: a tunnel with permessage-deflate echoes compressed and plain messages" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(true);
    const lengths = [_]usize{ 0, 1, constants.websocket.compress_len_min - 1, constants.websocket.compress_len_min, 1024, payload_len_max, message_len_max };
    const run_lens = [_]usize{ run_len_max, 100 };
    for (run_lens) |run_len| {
        for (lengths) |len| {
            try expect_deflate_round(tunnel, .text, text_of(len), true, run_len);
            try expect_deflate_round(tunnel, .binary, bytes_of(len), false, run_len);
        }
    }
}

test "RFC 7692 §7.2.1: a compressed message in fragments is echoed whole" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(true);
    const message = text_of(3 * payload_len_max);
    const first_len = 5000;
    const run_lens = [_]usize{ run_len_max, 333 };
    for (run_lens) |run_len| {
        try add_frame(.text, message[0..first_len], false, true);
        try add_frame(.text, message[first_len..], true, true);
        try hand(tunnel, run_len);
        try testing.expect((try framing_of_next()).compressed);
        try expect_message(.text, message);
        try expect_all_read();
    }
}
