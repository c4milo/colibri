//! The text of an XML element, with each reference in it decoded (XML 1.0 §4.1). A store writes "&" in
//! a key as `&amp;`, and a byte that XML cannot hold as a number, such as `&#x1;`.
//!
//! A reference is one of the five names that XML 1.0 §4.6 gives each document, or the number of a
//! character. A store's response declares no other name.
const std = @import("std");
const core = @import("core");
const constants = @import("constants.zig");

const Writer = core.Writer;
const reference_len_max = constants.limits.reference_len_max;

const decimal_radix = 10;
const hex_radix = 16;
/// The most bytes of a character in UTF-8 (RFC 3629 §3).
const utf8_len_max = 4;

const Name = struct { []const u8, u8 };
/// XML 1.0 §4.6: the names that need no declaration.
const names = [_]Name{ .{ "amp", '&' }, .{ "lt", '<' }, .{ "gt", '>' }, .{ "quot", '"' }, .{ "apos", '\'' } };

/// Whether `text` has a reference, so that its bytes are not the ones that it stands for.
pub fn has_reference(text: []const u8) bool {
    return std.mem.indexOfScalar(u8, text, '&') != null;
}

/// Writes `text` with each reference decoded. Gives null when a reference is no reference, or when the
/// writer is full.
pub fn decode(writer: *Writer, text: []const u8) ?void {
    var rest = text;
    // Bounded: each pass takes one byte of `text` or more.
    while (std.mem.indexOfScalar(u8, rest, '&')) |start| {
        writer.write_bytes(rest[0..start]) catch return null;
        const after = rest[start + 1 ..];
        const len = std.mem.indexOfScalar(u8, after[0..@min(after.len, reference_len_max)], ';') orelse return null;
        write_character(writer, after[0..len]) orelse return null;
        rest = after[len + 1 ..];
    }
    writer.write_bytes(rest) catch return null;
}

/// Writes what the reference between "&" and ";" stands for.
fn write_character(writer: *Writer, reference: []const u8) ?void {
    for (names) |name| {
        if (std.mem.eql(u8, name[0], reference)) return writer.write_byte(name[1]) catch null;
    }
    const digits = std.mem.cutPrefix(u8, reference, "#") orelse return null;
    // XML 1.0 §4.1: "x" stands before a number in hex, and only in lowercase.
    const number = if (std.mem.cutPrefix(u8, digits, "x")) |hex| parse(hex, hex_radix) else parse(digits, decimal_radix);
    const character = number orelse return null;
    var bytes: [utf8_len_max]u8 = undefined;
    // RFC 3629 §3: no character is above U+10FFFF, and the surrogates are none.
    const len = std.unicode.utf8Encode(character, &bytes) catch return null;
    writer.write_bytes(bytes[0..len]) catch return null;
}

/// The number that `digits` alone name, but 0. `std.fmt.parseInt` alone takes a sign and "_" too.
fn parse(digits: []const u8, radix: u8) ?u21 {
    for (digits) |digit| _ = std.fmt.charToDigit(digit, radix) catch return null;
    const number = std.fmt.parseInt(u21, digits, radix) catch return null;
    return if (number == 0) null else number;
}

const testing = std.testing;

/// The bytes of the longest text that a test expects, and more.
const test_buffer_len = 32;

fn decoded(text: []const u8, buffer: []u8) ?[]const u8 {
    var writer = Writer.init(buffer);
    decode(&writer, text) orelse return null;
    return writer.written();
}

test "XML 1.0 §4.1 and §4.6: each name and each number gives its character" {
    const cases = [_][2][]const u8{
        .{ "", "" },                             .{ "a/b c", "a/b c" },
        .{ "R&amp;D/1.pdf", "R&D/1.pdf" },       .{ "&lt;&gt;&quot;&apos;&amp;", "<>\"'&" },
        .{ "&amp;amp;", "&amp;" },               .{ "a&#38;b&#x26;", "a&b&" },
        .{ "&#x1;&#13;&#xe9;", "\x01\r\u{e9}" }, .{ "&#x1F426;&#x10FFFF;", "\u{1f426}\u{10ffff}" },
        .{ "&#00000065;", "A" },
    };
    for (cases) |case| {
        var buffer: [test_buffer_len]u8 = undefined;
        try testing.expectEqualStrings(case[1], decoded(case[0], &buffer) orelse return error.TestExpectedText);
    }
}

test "a reference that is none gives null, and so does a buffer that is too short" {
    var buffer: [test_buffer_len]u8 = undefined;
    for ([_][]const u8{
        "&",      "a&b",    "&amp",   "&;",         "&AMP;",        "&nbsp;", "&#;",      "&#x;",
        "&#X26;", "&#+38;", "&#3_8;", "&#2f;",      "&#xg;",        "&#0;",   "&#xD800;", "&#x110000;",
        "&38;",   "&x26;",  "& amp;", "&#9999999;", "&#000000065;",
    }) |text| try testing.expectEqual(null, decoded(text, &buffer));
    try testing.expectEqualStrings("a&b", decoded("a&amp;b", buffer[0..3]).?);
    for ([_][]const u8{ "a&amp;bc", "abc&amp;", "ab&#xe9;", "abcd" }) |text| {
        try testing.expectEqual(null, decoded(text, buffer[0..3]));
    }
}
