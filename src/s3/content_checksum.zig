//! The CRC-32C of a content, which a store checks a write against (decision 213).
//!
//! S3 API Reference, "PutObject": `x-amz-checksum-crc32c` holds the checksum's four bytes in base 64, and the
//! answer to a write holds the checksum that the store has.
//! S3 User Guide, "Checking object integrity for data uploads": a trailer has the most significant byte
//! first. MinIO takes the same order in the field (decision 213).
const std = @import("std");
const http = @import("http");
const constants = @import("constants.zig");

const base64 = std.base64.standard.Encoder;
const text_len = constants.protocol.crc32c_text_len;

/// The value of `x-amz-checksum-crc32c` for `crc32c`, in `buffer`.
pub fn write(crc32c: u32, buffer: *[text_len]u8) []const u8 {
    var bytes: [@sizeOf(u32)]u8 = undefined;
    std.mem.writeInt(u32, &bytes, crc32c, .big);
    return base64.encode(buffer, &bytes);
}

/// Whether the answer to a write names `crc32c`. Check first that its status is 200. A store that checks no
/// checksum leaves the field out, and this is then false.
pub fn is_in_section(section: *const http.FieldSection, crc32c: u32) bool {
    const field = section.find(constants.protocol.names.checksum_crc32c) orelse return false;
    var buffer: [text_len]u8 = undefined;
    return std.mem.eql(u8, field.value, write(crc32c, &buffer));
}

const testing = std.testing;

test "a checksum is written with its most significant byte first" {
    var buffer: [text_len]u8 = undefined;
    // The CRC-32C of "123456789" is 0xe3069283.
    try testing.expectEqualStrings("4waSgw==", write(0xe306_9283, &buffer));
    try testing.expectEqualStrings("AAAAAA==", write(0, &buffer));
}

test "an answer has the checksum of the content only when its field holds the same bytes" {
    var section: http.FieldSection = undefined;
    section.init();
    try testing.expect(!is_in_section(&section, 0xe306_9283));
    try section.append("X-Amz-Checksum-Crc32c", "4waSgw==");
    try testing.expect(is_in_section(&section, 0xe306_9283));
    try testing.expect(!is_in_section(&section, 0xe306_9282));
    for ([_][]const u8{ "", "4waSgw", "4waSgw==-2" }) |value| {
        section.init();
        try section.append("x-amz-checksum-crc32c", value);
        try testing.expect(!is_in_section(&section, 0xe306_9283));
    }
}
