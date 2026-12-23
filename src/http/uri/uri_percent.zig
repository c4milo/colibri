//! Percent-decoding of one byte (RFC 3986 §2.1), which a query's pairs and the server's router
//! share (decision 127), and the percent-encoding of bytes that go into a path or a query (decision
//! 201).
const std = @import("std");
const core = @import("core");

/// The bytes of one percent-encoded byte: "%" and two hex digits (RFC 3986 §2.1).
pub const encoded_len = 3;
/// The bytes of its hex digits.
const digits_len = encoded_len - 1;
/// The base of a hex digit.
const hex_radix = 16;

/// The byte that the "%" at `index` and the two hex digits after it name, or null when no such
/// "%" stands there. A "%" that two hex digits do not follow is no encoded byte, and its caller
/// keeps it as written (decision 127).
pub fn decoded_at(encoded: []const u8, index: usize) ?u8 {
    if (encoded[index] != '%' or index + encoded_len > encoded.len) return null;
    const digits = encoded[index + 1 ..][0..digits_len];
    const high = std.fmt.charToDigit(digits[0], hex_radix) catch return null;
    const low = std.fmt.charToDigit(digits[1], hex_radix) catch return null;
    return high * hex_radix + low;
}

/// The capitals that a percent-encoded byte is written with (RFC 3986 §2.1 asks for them).
const hex_digits = "0123456789ABCDEF";

/// The bytes that `write_encoded` writes as they are.
pub const Kept = enum {
    /// `unreserved` (RFC 3986 §2.3), for one segment of a path, or a name or a value in a query.
    unreserved,
    /// `unreserved` and "/", for a path whose separators stay (RFC 3986 §3.3).
    unreserved_and_slash,
};

/// Writes `octets` with each byte that `kept` does not name as "%" and two hex digits (RFC 3986
/// §2.1). Writes all of them, or none. A buffer of `encoded_len` bytes for each byte holds any text.
/// A space is "%20", and never the "+" of a form (`QueryParameters.write` writes a form).
pub fn write_encoded(writer: *core.Writer, octets: []const u8, kept: Kept) core.Writer.Error!void {
    var attempt = writer.*;
    for (octets) |octet| {
        if (is_unreserved(octet) or (octet == '/' and kept == .unreserved_and_slash)) {
            try attempt.write_byte(octet);
        } else {
            try attempt.write_bytes(&.{ '%', hex_digits[octet / hex_radix], hex_digits[octet % hex_radix] });
        }
    }
    writer.* = attempt;
}

/// `unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"` (RFC 3986 §2.3).
pub fn is_unreserved(octet: u8) bool {
    return std.ascii.isAlphanumeric(octet) or octet == '-' or octet == '.' or octet == '_' or octet == '~';
}

const testing = std.testing;

/// The bytes of the longest text that a test expects, and more.
const test_buffer_len = 64;

fn expect_encoded(expected: []const u8, octets: []const u8, kept: Kept) !void {
    var buffer: [test_buffer_len]u8 = undefined;
    var writer = core.Writer.init(&buffer);
    try write_encoded(&writer, octets, kept);
    try testing.expectEqualStrings(expected, writer.written());
}

test "RFC 3986 §2.1 and §2.3: every byte outside unreserved is %XX in capitals" {
    try expect_encoded("aZ09-_.~", "aZ09-_.~", .unreserved);
    try expect_encoded("%2B%3D%26%25%2A%20%00%FF%AB", "+=&%* \x00\xff\xab", .unreserved);
    try expect_encoded("a%2Fb%20c", "a/b c", .unreserved);
    try expect_encoded("a/b%20c", "a/b c", .unreserved_and_slash);
}

test "every byte that write_encoded writes comes back, and a short buffer gets none" {
    for (0..std.math.maxInt(u8) + 1) |value| {
        const octet: u8 = @intCast(value);
        var buffer: [encoded_len]u8 = undefined;
        var writer = core.Writer.init(&buffer);
        try write_encoded(&writer, &.{octet}, .unreserved);
        const written = writer.written();
        try testing.expectEqual(octet, if (written.len == 1) written[0] else decoded_at(written, 0).?);
    }
    var short: [4]u8 = undefined;
    var writer = core.Writer.init(&short);
    try writer.write_byte('x');
    try testing.expectError(error.NoSpaceLeft, write_encoded(&writer, "ab/", .unreserved));
    try testing.expectEqualStrings("x", writer.written());
}

test "RFC 3986 §2.1: %XX names its octet in either case, and a short or bad % names none" {
    try testing.expectEqual(0x2f, decoded_at("%2F", 0).?);
    try testing.expectEqual(0xab, decoded_at("x%aB", 1).?);
    try testing.expectEqual(null, decoded_at("%2", 0));
    try testing.expectEqual(null, decoded_at("%zz", 0));
    try testing.expectEqual(null, decoded_at("%2g", 0));
    try testing.expectEqual(null, decoded_at("a%41", 0));
}
