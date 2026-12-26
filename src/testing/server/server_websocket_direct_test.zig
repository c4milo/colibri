//! The tests of the echoes that `GET /echo` writes where the connection's next bytes go
//! (decision 195, design §8 step 135): which echoes take that space, and that each byte written
//! another way leaves in its place among them. A worker in the `--routes websocket` mode takes
//! a client's frames as a socket's reads would bring them.
const std = @import("std");
const websocket = @import("websocket");
const server = @import("server");
const constants = @import("../constants.zig");
const server_mode = @import("server_mode.zig");
const tunnels = @import("server_websocket_test_support.zig");

const testing = std.testing;
const open = tunnels.open;
const bytes_of = tunnels.bytes_of;
const add_frame = tunnels.add_frame;
const add_ping = tunnels.add_ping;
const hand = tunnels.hand;
const hand_part = tunnels.hand_part;
const expect_echo = tunnels.expect_echo;
const expect_all_read = tunnels.expect_all_read;
const read_pongs = tunnels.read_pongs;
const writer_start = tunnels.writer_start;
const run_len_max = tunnels.run_len_max;

/// Bytes of the frame that echoes a message of `len` bytes: a server masks no frame (RFC 6455
/// §5.1).
fn echo_len(len: usize) usize {
    return websocket.frame.header_len(len, false) + len;
}

test "decision 195: the echoes of the messages that a run holds whole pass no byte through the response's memory" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const start = writer_start(tunnel);
    const lens = [_]usize{ 0, 1, 64, 125, 126, 1000, 16_384 };
    // The second run asks for the space again, after the first gave it back.
    const runs = 2;
    for (0..runs) |_| {
        for (lens) |len| try add_frame(.binary, bytes_of(len), true, false);
        try hand(tunnel, run_len_max);
        for (lens) |len| try expect_echo(.binary, bytes_of(len), 1, len);
        try expect_all_read();
        try testing.expectEqual(start, writer_start(tunnel));
    }
}

test "decision 195: an echo after a Pong and a message in fragments takes the space again, after their bytes" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const start = writer_start(tunnel);
    const first = 300;
    const second = 200;
    const third = 100;
    // One run holds a whole message, a Ping, a message in two frames, and a whole message.
    try add_frame(.binary, bytes_of(first), true, false);
    try add_ping(tunnels.ping_payload);
    try add_frame(.binary, bytes_of(second)[0 .. second / 2], false, false);
    try add_frame(.binary, bytes_of(second)[second / 2 ..], true, false);
    try add_frame(.binary, bytes_of(third), true, false);
    try hand(tunnel, run_len_max);
    tunnels.pongs = 0;
    try expect_echo(.binary, bytes_of(first), 1, first);
    try expect_echo(.binary, bytes_of(second), 1, second);
    try expect_echo(.binary, bytes_of(third), 1, third);
    // RFC 6455 §5.5.2: one Pong answers the Ping, among the echoes or after them.
    try read_pongs();
    try testing.expectEqual(1, tunnels.pongs);
    try expect_all_read();
    // The Pong and the echo of the message in fragments went through the writer. The route
    // sent them to the engine, and the last echo took the space after them.
    const pong_len = echo_len(tunnels.ping_payload.len);
    try testing.expectEqual(start + pong_len + echo_len(second), writer_start(tunnel));
}

test "decision 195: the echoes past the space of the connection's output go through the writer, in their order" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const start = writer_start(tunnel);
    const long = 16_000;
    const short = 100;
    // The output holds three of the long echoes and not four. The short one after them would
    // fit the space that is left, and goes after the fourth.
    const long_count = server.constants.limits.output_len / echo_len(long) + 1;
    try testing.expect(server.constants.limits.output_len - (long_count - 1) * echo_len(long) >= echo_len(short));
    for (0..long_count) |_| try add_frame(.binary, bytes_of(long), true, false);
    try add_frame(.binary, bytes_of(short), true, false);
    tunnels.hand_held(tunnel);
    // The response refused the fourth echo, so the route asked no space for the short one: the
    // two wait in one run, which one flush cut.
    try testing.expectEqual(1, tunnels.runs_waiting(tunnel));
    try tunnels.take_sent(tunnel);
    for (0..long_count) |_| try expect_echo(.binary, bytes_of(long), 1, long);
    try expect_echo(.binary, bytes_of(short), 1, short);
    try expect_all_read();
    const moved = start + echo_len(long) + echo_len(short);
    try testing.expectEqual(moved, writer_start(tunnel));
    // The next run asks again, and the response gives the space.
    try add_frame(.binary, bytes_of(short), true, false);
    try hand(tunnel, run_len_max);
    try expect_echo(.binary, bytes_of(short), 1, short);
    try testing.expectEqual(moved, writer_start(tunnel));
}

test "decision 195: the echo of a message that a run cut leaves first, and the next takes the space" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const start = writer_start(tunnel);
    const cut = 1000;
    const whole = 500;
    try add_frame(.binary, bytes_of(cut), true, false);
    try add_frame(.binary, bytes_of(whole), true, false);
    // The first run ends in the first message's payload.
    try hand_part(tunnel, cut / 2);
    try hand(tunnel, run_len_max);
    try expect_echo(.binary, bytes_of(cut), 1, cut);
    try expect_echo(.binary, bytes_of(whole), 1, whole);
    try expect_all_read();
    // The message that the run cut went through the writer, and the whole one after it did not.
    try testing.expectEqual(start + echo_len(cut), writer_start(tunnel));
}

test "RFC 6455 §8.1: text that is not UTF-8 after an echo in the space gets the Close frame 1007 after that echo" {
    defer server_mode.routes_mode = .none;
    const tunnel = try open(false);
    const good = "colibri";
    const bad = "\xc3\x28";
    try add_frame(.text, good, true, false);
    try add_frame(.text, bad, true, false);
    try add_frame(.text, good, true, false);
    try hand(tunnel, run_len_max);
    try expect_echo(.text, good, 1, good.len);
    // RFC 6455 §7.4.1: 1007, data that is not consistent with the type of the message. No byte
    // of the second message's echo comes before it, and no echo after it (§7.1.7).
    const rest = tunnels.sent[tunnels.read_len..tunnels.sent_len];
    const close = (try websocket.frame.read_header(rest)).?;
    try testing.expectEqual(websocket.frame.Opcode.close, close.header.opcode);
    try testing.expectEqual(rest.len, close.len + @as(usize, @intCast(close.header.payload_len)));
    try testing.expectEqualSlices(u8, &.{ 0x03, 0xef }, rest[close.len..]);
}
