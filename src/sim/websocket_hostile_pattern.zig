//! The bytes that the messages of the websocket hostile check hold
//! (`websocket_hostile_check.zig`): three patterns, each whole cycles of a few bytes, so that
//! a message of any length is a prefix of one, or a piece from any place of a cycle.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const websocket_hostile_expected = @import("websocket_hostile_expected.zig");

const limits = sim.constants.websocket_hostile;

/// One cycle of the text a peer's message holds: characters of one to four bytes (RFC 3629 §3).
const text_cycle = "a\u{e9}\u{20ac}\u{1f600}z";
/// The peer's text. A prefix that ends between two characters is UTF-8.
pub const text: [text_cycle.len * (limits.pattern_len / text_cycle.len)]u8 = (text_cycle ** (limits.pattern_len / text_cycle.len)).*;

/// One cycle of the text the program writes: ASCII, so a piece from any place is UTF-8.
pub const ascii_cycle = "abcdefghijklmnopqrstuvwxyz";
pub const ascii: [ascii_cycle.len * (limits.pattern_len / ascii_cycle.len)]u8 = (ascii_cycle ** (limits.pattern_len / ascii_cycle.len)).*;

/// The bytes of one cycle of a binary message: each value below this, so that none is the byte
/// that ends a message in the records.
pub const binary_cycle_len = 251;
const binary_cycle: [binary_cycle_len]u8 = blk: {
    var bytes: [binary_cycle_len]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = index;
    break :blk bytes;
};
pub const binary: [binary_cycle_len * (limits.pattern_len / binary_cycle_len)]u8 = (binary_cycle ** (limits.pattern_len / binary_cycle_len));

comptime {
    assert(binary_cycle_len <= websocket_hostile_expected.tag_end);
    // A payload of the longest length starts at any place of a cycle.
    assert(text.len >= limits.payload_len_long and ascii.len >= limits.payload_len_long + ascii_cycle.len);
    assert(binary.len >= limits.payload_len_long + binary_cycle_len);
}
