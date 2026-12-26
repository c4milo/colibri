//! What a route of the `--routes websocket` mode holds for one tunnel (design §8 step 127), and
//! the two ways its bytes leave: through the writer of the response's body, and where the
//! connection's next bytes go, for the echoes that one run of bytes holds whole (decision 195,
//! design §8 step 135). Split out of `server_websocket.zig` for length.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const websocket = @import("websocket");
const constants = @import("../constants.zig");

const protocol = websocket.constants.protocol;

/// The unsent frames a connection holds at once, at most: a Pong and a Close frame.
const unsent_frames_max = 2;

/// Bytes of a frame that a tunnel holds between two pieces, at most: a header whole, and a
/// control frame whole (RFC 6455 §5.2, §5.5). The connection reads each byte of a payload.
pub const cut_len_max = protocol.frame_header_len_max + protocol.control_payload_len_max;

/// What a route holds for one tunnel, in the request's pool entry.
pub const Tunnel = struct {
    /// The route answered 101, so `connection` is set.
    upgraded: bool = false,
    /// The connection failed (RFC 6455 §7.1.7): the route sends the unsent Close frame and ends.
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
    /// The space that the response gave this run of the tunnel's bytes, where the connection's
    /// next bytes go (decision 195), and the bytes at its start that hold echoes. `count_direct`
    /// counts them and gives the space back before the route writes a byte another way.
    direct: []u8 = &.{},
    direct_len: usize = 0,
    /// The response gave no space in this run of bytes. It gives none before the run ends: bytes
    /// wait for the engine, or the connection's output is full.
    direct_refused: bool = false,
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

/// Space for an echo of `len` bytes: where the connection's next bytes go, while the response
/// gives it (decision 195), or the response's memory at the writer. The route asks the
/// response after the bytes that wait in the writer went to the engine, and asks no more in a
/// run of the tunnel's bytes once the response refused. The space may hold fewer than `len`
/// bytes.
pub fn echo_space(state: *Tunnel, response: *server.Response, len: usize) ![]u8 {
    assert(len > 0 and state.direct_len <= state.direct.len);
    if (state.direct.len - state.direct_len >= len) return state.direct[state.direct_len..];
    // The space holds no echo more: the bytes after its echoes go through the writer.
    try count_direct(state, response);
    const writer = response.body();
    if (state.direct_refused) return writer.unusedCapacitySlice();
    if (writer.end > 0) try writer.flush();
    if (response.place(len)) |space| {
        state.direct = space;
        return space;
    }
    state.direct_refused = true;
    return writer.unusedCapacitySlice();
}

/// Counts the echoes that the route wrote where the connection's next bytes go, as bytes of the
/// response's body, and gives that space back. Each write through the writer comes after it.
pub fn count_direct(state: *Tunnel, response: *server.Response) !void {
    if (state.direct.len == 0) return;
    const len = state.direct_len;
    state.direct = &.{};
    state.direct_len = 0;
    try response.placed(len);
}

/// Writes each unsent frame of the connection: the Pong of the last Ping, and the Close frame
/// that answers the client's or names a failure.
pub fn write_unsent_frames(state: *Tunnel, response: *server.Response) !void {
    // Bounded: a connection holds two unsent frames at most, a Pong and a Close frame.
    for (0..unsent_frames_max) |_| {
        if (!state.connection.has_unsent_frames()) return;
        // A frame waits unsent before a message of one frame starts, or once a failure dropped the
        // bytes placed: no frame goes over them. `receive_into` read the frame that this one
        // answers, or failed the connection, and the route counted the echoes before that call.
        assert(!state.placing and state.direct.len == 0);
        // The frame's memory is declared here, so a run of bytes with no unsent frame fills none.
        var frame: [protocol.frame_header_len_max + protocol.control_payload_len_max]u8 = undefined;
        const written = state.connection.write_pending(&frame, null);
        try response.body().writeAll(frame[0..written]);
    }
}
