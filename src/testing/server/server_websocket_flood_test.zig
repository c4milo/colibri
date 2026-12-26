//! The test of a tunnel whose client sends as fast as the worker reads (decision 196, design §8
//! step 135). A read of the worker's socket brings more echoes than one send takes, so the
//! tunnel's response waits for space. The engine then consumes no byte of the tunnel, and the
//! socket holds the client's bytes until the response waits no more. The connection stays open,
//! and each echo arrives in its order.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const server_mode = @import("server_mode.zig");
const tunnels = @import("server_websocket_test_support.zig");

const testing = std.testing;

/// The turns of the flood. With no hold, the echoes that no send took filled the response's
/// memory within them, and the router cancelled the tunnel.
const flood_turns = 64;
/// The turns in which the worker sends what the flood left, at most.
const drain_turns_max = 16;

comptime {
    // The flood is one: a read brings more bytes than the connection's output holds.
    assert(tunnels.run_len_max > server.constants.limits.output_len);
}

test "decision 196: a tunnel whose client sends as fast as the worker reads stays open, and each echo arrives" {
    defer server_mode.routes_mode = .none;
    const tunnel = try tunnels.open(false);
    const socket = &tunnel.worker.sockets[tunnel.index];
    const entry = &tunnel.worker.session.entries[tunnel.index];
    // The client's one frame and its echo, which the flood repeats.
    const message = tunnels.bytes_of(tunnels.payload_len_max);
    try tunnels.add_frame(.binary, message, true, false);
    const frame_len = tunnels.frames_len;
    try tunnels.hand_part(tunnel, frame_len);
    try tunnels.expect_echo(.binary, message, 1, message.len);
    const echo_len = tunnels.sent_len;
    var held_turns: usize = 0;
    for (0..flood_turns) |_| {
        try tunnels.flood_turn(tunnel, true);
        try testing.expect(entry.attached and !entry.closing);
        held_turns += @intFromBool(socket.unread().len > 0);
    }
    // The socket held bytes that the engine did not consume, in some turns.
    try testing.expect(held_turns > 0);
    // The client sends no more, and the worker echoes each frame that it read whole.
    for (0..drain_turns_max) |_| try tunnels.flood_turn(tunnel, false);
    try testing.expect(entry.attached and !entry.closing);
    try testing.expectEqual(0, socket.unread().len);
    const whole_frames = tunnels.flood_read_len / frame_len;
    try testing.expect(whole_frames > flood_turns);
    try testing.expectEqual(whole_frames * echo_len, tunnels.flood_sent_len);
}
