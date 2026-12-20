//! The bounds colibri chose for `websocket`, which size memory or bound a loop. Design §8 step
//! 122 chose each value, and decision 191 records it. Ask the owner before changing one
//! (CLAUDE.md): the test at the end pins each value.
//! Decision 137 groups them, and `constants.zig` exports this file as `limits`.
const std = @import("std");
const protocol = @import("constants_protocol.zig");

/// The most bytes of one message a connection reads by default, after decompression. A
/// compressed message's frames hold this many payload bytes and zlib's margin, at most
/// (decision 191 as amended on 2026-12-20).
/// RFC 6455 §10.4 lets an implementation limit the size of a message after reassembly, so this
/// is policy. A program sets its own in `Connection.Options.message_len_max`.
pub const message_len_default: u64 = 4 * 1024 * 1024;

/// The decoders of a pool by default: the most compressed messages that the connections given
/// it read at once (RFC 7692 §7.2.2).
pub const decoders_default: usize = 16;

/// The members of one `Sec-WebSocket-Extensions` line that colibri reads. A line with more
/// offers none that colibri takes. RFC 6455 §9.1 places no limit, so this is policy.
pub const extensions_max: usize = 16;

/// The parameters of one extension that colibri reads. RFC 7692 §7 defines four for
/// permessage-deflate, and refuses one that appears twice.
pub const extension_parameters_max: usize = 8;

test "decision 137: each limit holds the value that decision 191 records" {
    try std.testing.expectEqual(4_194_304, message_len_default);
    try std.testing.expectEqual(16, decoders_default);
    try std.testing.expectEqual(16, extensions_max);
    try std.testing.expectEqual(8, extension_parameters_max);
    _ = protocol;
}
