//! The values the RFCs fix for tls_provider, which no one may change.
//! Decision 137 groups them, and `constants.zig` exports this file as `protocol`.
const std = @import("std");
const assert = std.debug.assert;

/// RFC 9846 §5.1: the length of TLSPlaintext.fragment MUST NOT exceed 2^14 bytes.
pub const record_plaintext_len_max: u32 = 1 << 14;

/// The ContentType, the legacy record version and the length (RFC 9846 §5.1).
pub const record_header_len: u32 = 5;

/// RFC 9846 §5.2: the length of TLSCiphertext.length MUST NOT exceed 2^14 + 256 bytes, which is
/// the plaintext, the content type and the AEAD tag.
pub const record_ciphertext_len_max: u32 = (1 << 14) + 256;

/// The smallest output buffer a provider never answers with `error.NoSpaceLeft`: one whole record.
pub const record_write_len_min: u32 = record_header_len + record_ciphertext_len_max;

/// RFC 9846 §4: a handshake message's header, its type and its 24-bit length.
pub const handshake_header_len: u32 = 4;

/// RFC 9846 §4.7.3: a KeyUpdate's body, its one `request_update` byte.
pub const key_update_body_len: u32 = 1;

/// RFC 9846 §5.2: TLSInnerPlaintext's content type, the one byte after the content.
pub const inner_content_type_len: u32 = 1;

/// RFC 9846 §5.2 and RFC 5116 §5.1: the tag of each AEAD that colibri admits, 16 bytes
/// (decision 45).
pub const aead_tag_len: u32 = 16;

/// The bytes of a record that carries a KeyUpdate (RFC 9846 §4.7.3): its header, the message, the
/// content type and the tag. A provider writes one in front of its records when it owes one.
pub const key_update_record_len: u32 = record_header_len + handshake_header_len + key_update_body_len +
    inner_content_type_len + aead_tag_len;

/// RFC 9846 Appendix B.1: the ProtocolVersion codepoint of TLS 1.2.
pub const version_tls_1_2: u16 = 0x0303;

/// RFC 9846 Appendix B.1: the ProtocolVersion codepoint of TLS 1.3, which §4.3.1 carries in the
/// supported_versions extension rather than in legacy_version.
pub const version_tls_1_3: u16 = 0x0304;

/// The cipher suites colibri admits, by their RFC 9846 Appendix B.4 codepoints. These are the
/// three RFC 9846 §9.1 names: a compliant application MUST implement TLS_AES_128_GCM_SHA256 and
/// SHOULD implement the other two. They are also the three RFC 9001 §5.3 permits for QUIC, which
/// excludes TLS_AES_128_CCM_8_SHA256 by name for its 64-bit tag (decision 45).
pub const cipher_suite_aes_128_gcm_sha256: u16 = 0x1301;
pub const cipher_suite_aes_256_gcm_sha384: u16 = 0x1302;
pub const cipher_suite_chacha20_poly1305_sha256: u16 = 0x1303;
pub const cipher_suite_aes_128_ccm_sha256: u16 = 0x1304;
pub const cipher_suite_aes_128_ccm_8_sha256: u16 = 0x1305;

/// The key-exchange groups chapulin's sessions negotiate, by their NamedGroup codepoints.
/// secp256r1 and x25519 are RFC 9846 §4.3.7's. X25519MLKEM768 is the hybrid a Web PKI client of
/// chapulin offers first (chapulin's decisions 53 and 54), 0x11EC in the TLS Supported Groups
/// registry.
pub const group_secp256r1: u16 = 0x0017;
pub const group_x25519: u16 = 0x001D;
pub const group_x25519_mlkem768: u16 = 0x11EC;

/// RFC 7301 §3.1: a ProtocolName is `opaque ProtocolName<1..2^8-1>`, so it is at most 255 bytes.
pub const alpn_protocol_name_len_max: u32 = 255;

/// RFC 9846 §4.7.3: a sender MUST NOT let its epoch, and so its count of key updates, exceed
/// 2^48-1. A receiver MUST NOT enforce it, so this binds what a provider sends alone.
pub const key_updates_max: u64 = (1 << 48) - 1;

/// RFC 9113 §3.1: the "h2" protocol identifier, serialized as the two bytes 0x68 and 0x32.
pub const alpn_h2: [2]u8 = .{ 0x68, 0x32 };

/// RFC 9114 §3.1: the "h3" protocol identifier, serialized as the two bytes 0x68 and 0x33.
/// RFC 9001 §8.1 makes ALPN mandatory in QUIC, so a connection carrying h3 always names it.
pub const alpn_h3: [2]u8 = .{ 0x68, 0x33 };

/// RFC 7301 §6: the "http/1.1" protocol identifier, which h11 runs under (decision 88).
pub const alpn_http_1_1 = "http/1.1";

comptime {
    // RFC 9113 §3.1 and RFC 9114 §3.1 spell the two tokens, which differ in their last byte.
    assert(alpn_h2[0] == 'h' and alpn_h2[1] == '2');
    assert(alpn_h3[0] == 'h' and alpn_h3[1] == '3');
    // RFC 9846 §5.2: the protected record is the plaintext, one content-type byte and the tag, so
    // it is longer than the plaintext it carries.
    assert(record_ciphertext_len_max > record_plaintext_len_max);
    // RFC 7301 §3.1: "h2" is two bytes, well inside what a ProtocolName may carry.
    assert(alpn_h2.len <= alpn_protocol_name_len_max);
    // RFC 9846 Appendix B.1: the codepoints order by version, which is what a floor compares.
    assert(version_tls_1_3 > version_tls_1_2);
    assert(cipher_suite_aes_128_ccm_8_sha256 > cipher_suite_chacha20_poly1305_sha256);
}
