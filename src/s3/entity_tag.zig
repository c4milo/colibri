//! The entity tag of an object, which names one version of it (RFC 9110 §8.8.3). A program reads the
//! tag in a response, and sends it back in `if-match` to replace that version and no other.
const std = @import("std");
const http = @import("http");
const constants = @import("constants.zig");

/// The strong entity tag of a response with its quotes, or null when the response has none that
/// `if-match` can send. The slice is of the section.
pub fn from_section(section: *const http.FieldSection) ?[]const u8 {
    const field = section.find(constants.protocol.names.entity_tag) orelse return null;
    return if (is_entity_tag(field.value)) field.value else null;
}

/// Whether `value` is a strong entity tag of `entity_tag_len_max` bytes or fewer: `DQUOTE *etagc
/// DQUOTE` (RFC 9110 §8.8.3). A weak tag starts with `W/`, and `if-match` never matches one (§13.1.1).
pub fn is_entity_tag(value: []const u8) bool {
    if (value.len < "\"\"".len or value.len > constants.limits.entity_tag_len_max) return false;
    if (value[0] != '"' or value[value.len - 1] != '"') return false;
    for (value[1 .. value.len - 1]) |byte| if (!is_etagc(byte)) return false;
    return true;
}

/// `etagc = %x21 / %x23-7E / obs-text` (RFC 9110 §8.8.3), where obs-text is %x80-FF (§5.5).
fn is_etagc(byte: u8) bool {
    return byte != '"' and (std.ascii.isGraphical(byte) or !std.ascii.isAscii(byte));
}

const testing = std.testing;

test "RFC 9110 §8.8.3: a response's strong tag is read with its quotes, and a weak one is not" {
    var section: http.FieldSection = undefined;
    section.init();
    try testing.expectEqual(null, from_section(&section));
    try section.append("ETag", "\"9b2cf535f27731c974343645a3985328\"");
    try testing.expectEqualStrings("\"9b2cf535f27731c974343645a3985328\"", from_section(&section).?);
    section.init();
    try section.append("etag", "W/\"9b2c\"");
    try testing.expectEqual(null, from_section(&section));
}

test "RFC 9110 §8.8.3: a tag has its quotes, none inside, and no space or control byte" {
    for ([_][]const u8{ "\"\"", "\"9b2c-12\"", "\"!#~\x80\xff\"" }) |tag| try testing.expect(is_entity_tag(tag));
    for ([_][]const u8{ "", "\"", "9b2c", "\"9b2c", "9b2c\"", "\"9b\"2c\"", "\"9b 2c\"", "\"\x7f\"", "\"\n\"" }) |tag| {
        try testing.expect(!is_entity_tag(tag));
    }
    const longest = "\"" ++ ("a" ** (constants.limits.entity_tag_len_max - 2)) ++ "\"";
    try testing.expect(is_entity_tag(longest));
    try testing.expect(!is_entity_tag("\"a" ++ longest[1..]));
}
