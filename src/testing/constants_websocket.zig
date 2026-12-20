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

/// Bytes of the largest message of `bench/run.sh --websocket`, which a client sends in one frame.
const bench_message_len: usize = 16_384;

/// Bytes of the longest header of a frame: two bytes, a 64-bit length, and a masking key (RFC
/// 6455 §5.2).
const frame_header_len_max: usize = 14;

/// The frames of `bench_message_len` bytes of payload that one piece of the client's
/// `--websocket` mode holds whole.
const client_piece_frames: usize = 4;

/// Bytes of a tunnel that the client's `--websocket` mode takes from its pool at a time. A
/// connection unmasks a payload in place there, so the client reads each piece from memory of
/// its own. A route of the `--routes websocket` mode held as many until design §8 step 132:
/// it reads each piece where the engine gives it, and holds the bytes of a header or of a
/// control frame that a piece cut, and no more.
pub const client_piece_len: usize = client_piece_frames * (bench_message_len + frame_header_len_max);

/// Bytes of a compressed message that the client's `--websocket` mode decompresses in one
/// pass.
pub const decoded_len: usize = 4096;

/// Passes over one run of a tunnel's bytes, at most, in either mode. A pass reads a byte, gives
/// bytes of a message, or gives an event at a frame's end. A message of `message_len_max` bytes
/// that compressed to a few takes 18 passes of the client. A run that takes more ends its
/// tunnel with an error that the server's log names.
pub const passes_max: usize = client_piece_len;

/// Bytes of the payload of one frame that a route of the `--routes websocket` mode writes. A
/// longer echo goes in several frames (RFC 6455 §5.4). The echo of the benchmark's largest
/// message is one frame, as the message is (design §8 step 130).
pub const frame_payload_len: usize = bench_message_len;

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
    assert(requests_max > 0 and client_piece_len > 0 and decoded_len > 0 and passes_max > 0);
    assert(frame_payload_len > 0 and response_buffer_bytes > message_len_max);
    assert(client_frames_len > message_len_max and ping_interval_ns > 0);
}
