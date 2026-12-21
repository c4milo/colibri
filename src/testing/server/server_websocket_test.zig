//! The tests of the `--routes websocket` mode of the test-only server (`server_websocket.zig`,
//! design §8 steps 130 and 132), over the tunnel of `server_websocket_test_support.zig`.
//! Test-only.
const std = @import("std");
const websocket = @import("websocket");
const constants = @import("../constants.zig");
const server_mode = @import("server_mode.zig");
const tunnels = @import("server_websocket_test_support.zig");

const testing = std.testing;
const Kind = websocket.Kind;
const Tunnel = tunnels.Tunnel;

const open = tunnels.open;
const bytes_of = tunnels.bytes_of;
const text_of = tunnels.text_of;
const add_frame = tunnels.add_frame;
const add_ping = tunnels.add_ping;
const hand = tunnels.hand;
const framing_of_next = tunnels.framing_of_next;
const expect_message = tunnels.expect_message;
const read_pongs = tunnels.read_pongs;
const expect_echo = tunnels.expect_echo;
const expect_all_read = tunnels.expect_all_read;
const frames_of = tunnels.frames_of;
const expect_round = tunnels.expect_round;
const message_len_max = tunnels.message_len_max;
const payload_len_max = tunnels.payload_len_max;
const run_len_max = tunnels.run_len_max;
const ping_payload = tunnels.ping_payload;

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
    // The longest message, one byte a run: each run adds a byte after the ones `message` holds.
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
        tunnels.pongs = 0;
        try expect_echo(.binary, message, frames_of(message.len), payload_len_max);
        try expect_echo(.text, "next", 1, "next".len);
        // RFC 6455 §5.5.2: one Pong answers the Ping, before the echoes or after them.
        try read_pongs();
        try testing.expectEqual(1, tunnels.pongs);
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

test "design §8 step 132: messages of one frame that runs cut are echoed whole, past the memory's end" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // Each run ends in a payload, so the route places each message over two runs or more. The
    // messages of a round hold three times the response's memory, so the memory at the writer
    // falls under a frame's length, and the route takes a message into `message` there.
    const len = payload_len_max;
    const count = 3 * constants.websocket.response_buffer_bytes / len;
    const run_lens = [_]usize{ len - 1, len / 2 + 1, len / 3 };
    for (run_lens) |run_len| {
        for (0..count) |index| {
            const kind: Kind = if (index % 2 == 0) .binary else .text;
            try expect_round(tunnel, kind, text_of(len - index), run_len);
        }
    }
}

/// Requires the next frame the worker tunnels.sent to be a Pong, and the one after it a data frame.
/// Test-only.
fn expect_pong_first() !void {
    const pong = (try websocket.frame.read_header(tunnels.sent[tunnels.read_len..tunnels.sent_len])).?;
    try testing.expectEqual(websocket.frame.Opcode.pong, pong.header.opcode);
    const after = tunnels.read_len + pong.len + @as(usize, @intCast(pong.header.payload_len));
    const echo = (try websocket.frame.read_header(tunnels.sent[after..tunnels.sent_len])).?;
    try testing.expect(!echo.header.opcode.is_control());
}

test "design §8 step 132: a header and a control frame that a run cuts at each place wait for the next run" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    defer tunnels.ping_expected = ping_payload;
    // The longest control frame, between the fragments of a message and before a message of
    // one frame: a run ends at each place of its header and of its 125 bytes.
    const ping: [websocket.constants.protocol.control_payload_len_max]u8 = @splat('p');
    tunnels.ping_expected = &ping;
    const fragments = text_of(400);
    const first_len = 20;
    const whole = "one frame";
    const run_lens_end = ping.len + 2 * websocket.constants.protocol.frame_header_len_max;
    for (1..run_lens_end) |run_len| {
        try add_frame(.text, fragments[0..first_len], false, false);
        try add_ping(&ping);
        try add_frame(.text, fragments[first_len..], true, false);
        try add_ping(&ping);
        try add_frame(.binary, whole, true, false);
        try hand(tunnel, run_len);
        tunnels.pongs = 0;
        try expect_echo(.text, fragments, 1, fragments.len);
        try expect_echo(.binary, whole, 1, whole.len);
        try read_pongs();
        // RFC 6455 §5.5.3: a Pong answers the most recent Ping, so one run may hold one
        // unsent Pong for two Pings.
        try testing.expect(tunnels.pongs >= 1 and tunnels.pongs <= 2);
        try expect_all_read();
    }
}

test "RFC 6455 §5.5.2: the Pong of a Ping before a message of one frame leaves before the echo" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    // One run holds the Ping and the message's first bytes, so the Pong waits unsent when the
    // route starts to place the echo. The Pong goes before the bytes placed, and not over them.
    const message = bytes_of(1000);
    const run_lens = [_]usize{ run_len_max, 500, 20 };
    for (run_lens) |run_len| {
        try add_ping(ping_payload);
        try add_frame(.binary, message, true, false);
        try hand(tunnel, run_len);
        tunnels.pongs = 0;
        try expect_pong_first();
        try expect_echo(.binary, message, 1, message.len);
        try testing.expectEqual(1, tunnels.pongs);
        try expect_all_read();
    }
}

test "RFC 6455 §8.1: a message of one frame that is not UTF-8 gets the Close frame 1007, and no byte of an echo" {
    defer server_mode.routes_mode = .none;
    // The bytes that are not UTF-8 arrive in the second run, after the route placed the first.
    const run_lens = [_]usize{ run_len_max, 300 };
    for (run_lens) |run_len| {
        const tunnel = try open(false);
        var message: [600]u8 = @splat('a');
        message[message.len - 2] = 0xc3;
        message[message.len - 1] = 0x28;
        try add_frame(.text, &message, true, false);
        try hand(tunnel, run_len);
        // RFC 6455 §7.4.1: 1007, data that is not consistent with the type of the message.
        const close = (try websocket.frame.read_header(tunnels.sent[0..tunnels.sent_len])).?;
        try testing.expectEqual(websocket.frame.Opcode.close, close.header.opcode);
        try testing.expectEqual(tunnels.sent_len, close.len + @as(usize, @intCast(close.header.payload_len)));
        try testing.expectEqualSlices(u8, &.{ 0x03, 0xef }, tunnels.sent[close.len..tunnels.sent_len]);
    }
}

test "RFC 6455 §7.4.1: `GET /close` answers a message of one frame with the Close frame 1001, and no echo" {
    defer server_mode.routes_mode = .none;
    // The message whole in one run, and cut by a run's end: the route echoes neither.
    const run_lens = [_]usize{ run_len_max, 300 };
    for (run_lens) |run_len| {
        const tunnel = try tunnels.open_route("/close", false);
        try add_frame(.binary, bytes_of(600), true, false);
        try hand(tunnel, run_len);
        const close = (try websocket.frame.read_header(tunnels.sent[0..tunnels.sent_len])).?;
        try testing.expectEqual(websocket.frame.Opcode.close, close.header.opcode);
        try testing.expectEqual(tunnels.sent_len, close.len + @as(usize, @intCast(close.header.payload_len)));
        // RFC 6455 §7.4.1: 1001, an endpoint that goes away.
        try testing.expectEqualSlices(u8, &.{ 0x03, 0xe9 }, tunnels.sent[close.len..][0..websocket.constants.protocol.close_code_len]);
    }
}

test "decision 192: the Ping at the timer of `GET /ping` is whole between two runs of a message" {
    defer server_mode.routes_mode = .none;
    const tunnel = try tunnels.open_route("/ping", false);
    const message = bytes_of(1000);
    try add_frame(.binary, message, true, false);
    // The first run ends inside the message's bytes. Then the timer passes, and the route
    // writes its Ping: `GET /ping` places no message where the Ping goes.
    const first_len = 500;
    try tunnels.hand_part(tunnel, first_len);
    try testing.expectEqual(0, tunnels.sent_len);
    try tunnels.pass_time(tunnel, constants.websocket.ping_interval_ns + constants.tick_ns);
    const ping = (try websocket.frame.read_header(tunnels.sent[0..tunnels.sent_len])).?;
    try testing.expectEqual(websocket.frame.Opcode.ping, ping.header.opcode);
    const ping_len = ping.len + @as(usize, @intCast(ping.header.payload_len));
    try testing.expectEqual(tunnels.sent_len, ping_len);
    try testing.expectEqualStrings("colibri", tunnels.sent[ping.len..ping_len]);
    // The message's other bytes arrive, and its echo follows the Ping.
    try hand(tunnel, run_len_max);
    tunnels.read_len = ping_len;
    try expect_echo(.binary, message, 1, message.len);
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
