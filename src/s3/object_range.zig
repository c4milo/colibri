//! Bytes of an object that follow each other: the range that a read asks for, and the check that a
//! response has those bytes (RFC 9110 §14).
//!
//! A store may answer with another range than a request asks for. It ends a range at the object's end
//! (RFC 9110 §14.1.2), and it may ignore Range (§14.2). So a program holds each 206 to the range that
//! it asked for, and takes no other bytes.
const std = @import("std");
const http = @import("http");
const constants = @import("constants.zig");

const names = constants.protocol.names;
const range_len_max = constants.limits.range_len_max;

/// `len` bytes of an object, the first of them at `offset`.
pub const ObjectRange = struct {
    offset: u64,
    len: u64,

    /// Whether the Content-Range of a 206 names this range, in an object that has all of it
    /// (RFC 9110 §14.4). A response that states no length for the object passes too.
    pub fn is_answered_by(range: ObjectRange, section: *const http.FieldSection) bool {
        const last = last_position(range) orelse return false;
        const field = section.find(names.content_range) orelse return false;
        var buffer: [range_len_max + 1]u8 = undefined;
        const start = std.fmt.bufPrint(&buffer, "bytes {d}-{d}/", .{ range.offset, last }) catch unreachable;
        const complete_length = std.mem.cutPrefix(u8, field.value, start) orelse return false;
        // RFC 9110 §14.4: "*" stands for a length that the server does not know.
        if (std.mem.eql(u8, complete_length, "*")) return true;
        // RFC 9110 §14.4: a last position at the length or past it is invalid.
        return (parse_decimal(complete_length) orelse return false) > last;
    }
};

/// The position of the last byte of a range, or null for a range of no bytes and for one whose last
/// byte has no position in 64 bits.
pub fn last_position(range: ObjectRange) ?u64 {
    if (range.len == 0) return null;
    return std.math.add(u64, range.offset, range.len - 1) catch null;
}

/// The value of Range, `bytes=<first>-<last>` (RFC 9110 §14.1.2 and §14.2), or null for a range that
/// `last_position` refuses.
pub fn write(range: ObjectRange, buffer: *[range_len_max]u8) ?[]const u8 {
    const last = last_position(range) orelse return null;
    return std.fmt.bufPrint(buffer, "bytes={d}-{d}", .{ range.offset, last }) catch unreachable;
}

/// The value of `complete-length = 1*DIGIT` (RFC 9110 §14.4), or null for any other text and for one
/// past 64 bits. `std.fmt.parseInt` alone takes a sign and underscores too.
fn parse_decimal(digits: []const u8) ?u64 {
    for (digits) |digit| if (!std.ascii.isDigit(digit)) return null;
    return std.fmt.parseInt(u64, digits, http.constants.protocol.content_length_radix) catch null;
}

const testing = std.testing;

fn is_answered(range: ObjectRange, content_range: []const u8) !bool {
    var section: http.FieldSection = undefined;
    section.init();
    try section.append("Content-Range", content_range);
    return range.is_answered_by(&section);
}

test "RFC 9110 §14.1.2: a range is written with the positions of its first and its last byte" {
    var buffer: [range_len_max]u8 = undefined;
    try testing.expectEqualStrings("bytes=0-0", write(.{ .offset = 0, .len = 1 }, &buffer).?);
    try testing.expectEqualStrings("bytes=32768-65535", write(.{ .offset = 32768, .len = 32768 }, &buffer).?);
    const highest = write(.{ .offset = std.math.maxInt(u64), .len = 1 }, &buffer).?;
    try testing.expectEqualStrings("bytes=18446744073709551615-18446744073709551615", highest);
    try testing.expectEqual(null, write(.{ .offset = 0, .len = 0 }, &buffer));
    try testing.expectEqual(null, write(.{ .offset = std.math.maxInt(u64), .len = 2 }, &buffer));
}

test "RFC 9110 §14.4: a response with the range asked for passes, with the object's length or without" {
    const range: ObjectRange = .{ .offset = 5, .len = 10 };
    for ([_][]const u8{ "bytes 5-14/64", "bytes 5-14/15", "bytes 5-14/*" }) |value| {
        try testing.expect(try is_answered(range, value));
    }
}

test "RFC 9110 §14.4: a response with another range, another unit or a wrong length does not pass" {
    const range: ObjectRange = .{ .offset = 5, .len = 10 };
    for ([_][]const u8{
        "bytes 5-9/10",  "bytes 4-13/64",  "bytes 5-15/64",  "bytes 5-140/200",
        "bytes 5-14/14", "bytes 5-14/",    "bytes 5-14",     "bytes 5-14/+64",
        "bytes 5-14/**", "bytes 5-14/6_4", "bytes */64",     "items 5-14/64",
        "",              "bytes=5-14/64",  "bytes 5-14/ 64", "bytes 5-14/18446744073709551616",
    }) |value| try testing.expect(!try is_answered(range, value));
    var empty: http.FieldSection = undefined;
    empty.init();
    try testing.expect(!range.is_answered_by(&empty));
    try testing.expect(!try is_answered(.{ .offset = 5, .len = 0 }, "bytes 5-4/64"));
}
