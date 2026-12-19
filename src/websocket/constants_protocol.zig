//! The values RFC 6455 and RFC 7692 fix for `websocket`, which no one may change.
//! Decision 137 groups them, and `constants.zig` exports this file as `protocol`.
const std = @import("std");
const assert = std.debug.assert;

/// The first two bytes of each frame: FIN, RSV1 to RSV3 and the opcode, then MASK and the
/// 7-bit payload length (RFC 6455 §5.2).
pub const frame_head_len: usize = 2;

/// The bit of a frame's first byte that marks the final fragment of a message (RFC 6455 §5.2).
pub const fin_bit: u8 = 0x80;
/// The three reserved bits of a frame's first byte (RFC 6455 §5.2). RFC 7692 §6 names RSV1 the
/// "Per-Message Compressed" bit.
pub const rsv1_bit: u8 = 0x40;
pub const rsv2_bit: u8 = 0x20;
pub const rsv3_bit: u8 = 0x10;
/// The four bits of a frame's first byte that hold its opcode (RFC 6455 §5.2).
pub const opcode_mask: u8 = 0x0f;
/// The bit of an opcode that marks a control frame (RFC 6455 §5.5).
pub const opcode_control_bit: u4 = 0x8;

/// The bit of a frame's second byte that says a masking key follows (RFC 6455 §5.2).
pub const mask_bit: u8 = 0x80;
/// The seven bits of a frame's second byte that hold the payload length, or one of the two
/// values that say an extended length follows (RFC 6455 §5.2).
pub const length_mask: u8 = 0x7f;
/// The most bytes of payload the 7-bit length holds itself (RFC 6455 §5.2).
pub const length_short_max: u8 = 125;
/// The 7-bit length that says a 16-bit length follows (RFC 6455 §5.2).
pub const length_is_16: u8 = 126;
/// The 7-bit length that says a 64-bit length follows (RFC 6455 §5.2).
pub const length_is_64: u8 = 127;
/// The most bytes of payload a 64-bit length holds: its most significant bit MUST be 0 (RFC
/// 6455 §5.2).
pub const length_max: u64 = std.math.maxInt(i64);

/// The bytes of a masking key (RFC 6455 §5.2).
pub const mask_key_len: usize = 4;

/// The longest frame header: the two first bytes, a 64-bit length, and a masking key (RFC 6455
/// §5.2).
pub const frame_header_len_max: usize = frame_head_len + @sizeOf(u64) + mask_key_len;

/// The most bytes of payload a control frame holds (RFC 6455 §5.5).
pub const control_payload_len_max: usize = 125;

/// The bytes of the status code that starts the body of a Close frame (RFC 6455 §5.5.1).
pub const close_code_len: usize = 2;
/// The most bytes of the reason that follows the status code of a Close frame.
pub const close_reason_len_max: usize = control_payload_len_max - close_code_len;

/// The first status code a Close frame carries: codes 0 to 999 are not used (RFC 6455 §7.4.2).
pub const close_code_min: u16 = 1000;
/// The last status code of the ranges RFC 6455 §7.4.2 defines: 4000 to 4999 are for private use,
/// and no range holds a greater code.
pub const close_code_max: u16 = 4999;
/// The three status codes that RFC 6455 §7.4.1 reserves for an endpoint's own reports, which
/// MUST NOT be set in a Close frame: no status code, an abnormal closure, and a failed TLS
/// handshake.
pub const close_code_no_status: u16 = 1005;
pub const close_code_abnormal: u16 = 1006;
pub const close_code_tls_handshake: u16 = 1015;

/// The bytes of the nonce a client draws for its Sec-WebSocket-Key (RFC 6455 §4.1).
pub const nonce_len: usize = 16;
/// The bytes of a Sec-WebSocket-Key: the base64 of 16 bytes, with its padding (RFC 6455 §4.1).
pub const key_len: usize = 24;
/// The bytes of a SHA-1 digest (RFC 6455 §4.2.2 item 5.4).
pub const digest_len: usize = 20;
/// The bytes of a Sec-WebSocket-Accept: the base64 of a SHA-1 digest (RFC 6455 §4.2.2).
pub const accept_len: usize = 28;
/// The text a server joins to the key before it hashes both (RFC 6455 §1.3, §4.2.2 item 5.4).
pub const accept_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The one version of the protocol, which Sec-WebSocket-Version names (RFC 6455 §4.1 item 9).
pub const version = "13";

/// The four bytes that end a DEFLATE stream at an empty stored block, which a sender removes
/// from the end of a compressed message and a receiver appends (RFC 7692 §7.2.1, §7.2.2).
pub const deflate_tail = [_]u8{ 0x00, 0x00, 0xff, 0xff };
/// The payload of a compressed message of no bytes: the header bits of an empty stored block
/// (RFC 7692 §7.2.3.6).
pub const deflate_empty = [_]u8{0x00};
/// The least and the greatest value of `server_max_window_bits` and `client_max_window_bits`
/// (RFC 7692 §7.1.2.1, §7.1.2.2).
pub const window_bits_min: u4 = 8;
pub const window_bits_max: u4 = 15;

comptime {
    assert(frame_header_len_max == 14);
    assert(std.base64.standard.Encoder.calcSize(nonce_len) == key_len);
    assert(std.base64.standard.Encoder.calcSize(digest_len) == accept_len);
    assert(length_short_max == control_payload_len_max);
}
