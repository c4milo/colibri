//! The sizes of the WebSocket modes of the test-only endpoints (design §8 step 127): the
//! server's `--routes websocket` (`server/server_websocket.zig`) and the client's `--websocket`
//! (`client/websocket_tunnel.zig`). Split off `constants.zig` for length.
const std = @import("std");
const assert = std.debug.assert;

/// The tunnels one worker's router holds at once in the `--routes websocket` mode (design §8 step
/// 127). `tools/websocket_interop.sh` opens four at once at most.
pub const requests_max: u32 = 8;

/// The longest message a route of the `--routes websocket` mode reads, after decompression. It is
/// past 65,535 bytes, so a frame's 64-bit length is read and written (RFC 6455 §5.2).
pub const message_len_max: usize = 70_000;

/// Bytes of a tunnel that a route of the `--routes websocket` mode holds until it read them, and
/// bytes of a compressed message that it decompresses in one pass.
pub const input_len: usize = 16_384;
pub const decoded_len: usize = 4096;

/// Passes over one run of a tunnel's bytes, at most. A pass reads a byte, gives up to
/// `decoded_len` bytes of a message, or gives an event at a frame's end. A message of
/// `message_len_max` bytes that compressed to a few takes 18 passes. A run that takes
/// more ends its tunnel with an error that the server's log names.
pub const passes_max: usize = input_len;

/// Bytes of the payload of one frame that a route of the `--routes websocket` mode writes. A
/// longer echo goes in several frames (RFC 6455 §5.4).
pub const frame_payload_len: usize = 4096;

/// Bytes of each request's response memory in the `--routes websocket` mode, twice
/// `message_len_max`: the copies of the 101's lines, and the frames of one echo, which a route
/// writes whole.
pub const response_buffer_bytes: usize = 140_000;

/// Bytes of the frames that the client's `--websocket` mode holds for its pool: its longest
/// message in three frames, and 2,000 more for the control frames written while the pool holds
/// a piece.
pub const client_frames_len: usize = 72_000;

/// A route of the `--routes websocket` mode compresses the echo of a message of this many bytes
/// or more, once the handshake agreed permessage-deflate (RFC 7692 §6).
pub const compress_len_min: usize = 64;

/// The time between two Pings of `GET /ping` in the `--routes websocket` mode, in nanoseconds.
pub const ping_interval_ns: u64 = 50_000_000;

comptime {
    // RFC 6455 §5.2: a frame of more than 65,535 bytes holds a 64-bit length.
    assert(message_len_max > std.math.maxInt(u16));
    assert(requests_max > 0 and input_len > 0 and decoded_len > 0 and passes_max > 0);
    assert(frame_payload_len > 0 and response_buffer_bytes > message_len_max);
    assert(client_frames_len > message_len_max and ping_interval_ns > 0);
}
