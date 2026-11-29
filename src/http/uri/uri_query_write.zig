//! The writer of `name=value` pairs: the body of a form with no file, or a query (decision 177,
//! design §8 step 82). `QueryParameters.write` is `write`, and `QueryParameters.Pair` is `Pair`.
//!
//! `write` follows the WHATWG URL Standard's `application/x-www-form-urlencoded` serializer
//! (`urlencoded-serializing`, in `docs/rfcs/whatwg/url.bs`): it writes each name and value with a
//! space as "+", and with every byte as "%" and two hex digits in capitals, except the ASCII
//! letters and digits and `*`, `-`, `.` and `_`. It joins a name and its value with "=", and the
//! pairs with "&". The serializer takes strings and encodes them as UTF-8 first. `write` takes
//! bytes, and writes them as they are: colibri checks no UTF-8, as `read` checks none.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const percent = @import("uri_percent.zig");

/// A name and its value, as the program holds them: not encoded.
pub const Pair = struct { name: []const u8, value: []const u8 };

/// The capitals a percent-encoded byte is written with (URL Standard, `percent-encode`: "two
/// ASCII upper hex digits").
const hex_digits = "0123456789ABCDEF";
/// The bits of one hex digit, and the mask that keeps them.
const hex_digit_bits = 4;
const hex_digit_mask = 0xf;

/// Writes `pairs` into `buffer` as the serializer writes them, and returns the bytes written:
/// the body of a request whose Content-Type is `application/x-www-form-urlencoded`, or a query.
/// A buffer of `percent.encoded_len` bytes for each byte of the names and the values, and 2 for
/// each pair, holds any pairs. `QueryParameters.read` reads the bytes back.
pub fn write(buffer: []u8, pairs: []const Pair) core.Writer.Error![]const u8 {
    var writer = core.Writer.init(buffer);
    for (pairs, 0..) |pair, index| {
        // `urlencoded-serializing` step 3.4: "&" before each pair but the first.
        if (index > 0) try writer.write_byte('&');
        try encode(&writer, pair.name);
        try writer.write_byte('=');
        try encode(&writer, pair.value);
    }
    return writer.written();
}

/// Writes `bytes` as `percent-encode after encoding` writes a name or a value under the
/// `application/x-www-form-urlencoded percent-encode set`.
fn encode(writer: *core.Writer, bytes: []const u8) core.Writer.Error!void {
    for (bytes) |byte| {
        if (byte == ' ') {
            try writer.write_byte('+');
        } else if (is_unreserved(byte)) {
            try writer.write_byte(byte);
        } else {
            const encoded = [percent.encoded_len]u8{
                '%',
                hex_digits[byte >> hex_digit_bits],
                hex_digits[byte & hex_digit_mask],
            };
            try writer.write_bytes(&encoded);
        }
    }
}

/// The URL Standard's note on the set: it "contains all code points, except the ASCII
/// alphanumeric, U+002A (*), U+002D (-), U+002E (.), and U+005F (_)".
fn is_unreserved(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '*' or byte == '-' or byte == '.' or byte == '_';
}

const testing = std.testing;
const QueryParameters = @import("uri_query.zig").QueryParameters;

test "URL Standard: write joins pairs with & and =, a space is +, and the rest is %XX in capitals" {
    var buffer: [128]u8 = undefined;
    const written = try write(&buffer, &.{
        .{ .name = "q", .value = "a b+c" },
        .{ .name = "na me", .value = "&=%" },
        .{ .name = "x", .value = "\xe2\x82\xac" },
        .{ .name = "", .value = "" },
        .{ .name = "keep", .value = "AZaz09*-._" },
        .{ .name = "set", .value = "!'()~" },
    });
    try testing.expectEqualStrings(
        "q=a+b%2Bc&na+me=%26%3D%25&x=%E2%82%AC&=&keep=AZaz09*-._&set=%21%27%28%29%7E",
        written,
    );
    try testing.expectEqualStrings("", try write(&buffer, &.{}));
}

test "URL Standard: every byte that write writes comes back from QueryParameters.read" {
    var every: [std.math.maxInt(u8) + 1]u8 = undefined;
    for (&every, 0..) |*byte, value| byte.* = @intCast(value);
    var buffer: [percent.encoded_len * every.len * 2 + 2]u8 = undefined;
    const written = try write(&buffer, &.{.{ .name = &every, .value = &every }});
    for (written) |byte| try testing.expect(is_unreserved(byte) or std.mem.indexOfScalar(u8, "%+=", byte) != null);
    var parameters: QueryParameters = .{};
    var storage: [every.len * 2]u8 = undefined;
    try parameters.read(written, &storage);
    try testing.expectEqual(1, parameters.count);
    try testing.expectEqualSlices(u8, &every, parameters.names[0]);
    try testing.expectEqualSlices(u8, &every, parameters.values[0]);
}

test "URL Standard: write refuses a buffer that is a byte short, at each place" {
    const pairs = [_]Pair{ .{ .name = "a", .value = "é" }, .{ .name = "b c", .value = "" } };
    var buffer: [32]u8 = undefined;
    const whole = try write(&buffer, &pairs);
    try testing.expectEqualStrings("a=%C3%A9&b+c=", whole);
    for (0..whole.len) |len| {
        var short: [32]u8 = undefined;
        try testing.expectError(error.NoSpaceLeft, write(short[0..len], &pairs));
    }
}
