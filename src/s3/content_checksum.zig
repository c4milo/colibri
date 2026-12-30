//! The checksum of a content, which a store checks a write against (decision 213).
//!
//! S3 API Reference, "PutObject": each kind of checksum has a field of its own, `x-amz-checksum-crc32c` for a
//! CRC-32C. It holds the checksum's bytes in base 64, and the answer to a write holds the checksum that the
//! store has.
//! S3 User Guide, "Checking object integrity for data uploads": a trailer has the most significant byte
//! first. MinIO takes the same order in the field (decision 213).
const std = @import("std");
const http = @import("http");
const constants = @import("constants.zig");

const base64 = std.base64.standard.Encoder;
const text_len = constants.protocol.crc32c_text_len;

/// The checksum of a content, which the program computes. S3 takes more kinds, and each one that a program
/// needs becomes a member here.
pub const Checksum = union(enum) {
    /// The number that `stdx.hash.crc32c` gives. `put` writes its bytes in the order that a store reads.
    crc32c: u32,
};

/// The field of `checksum` in a write and in its answer, whose value is in `buffer`.
pub fn field(checksum: Checksum, buffer: *[text_len]u8) http.Field {
    switch (checksum) {
        .crc32c => |value| {
            var bytes: [@sizeOf(u32)]u8 = undefined;
            std.mem.writeInt(u32, &bytes, value, .big);
            return .{ .name = constants.protocol.names.checksum_crc32c, .value = base64.encode(buffer, &bytes) };
        },
    }
}

/// Whether the answer to a write names `checksum`. Check first that its status is 200. A store that checks no
/// checksum leaves the field out, and this is then false.
pub fn is_in_section(section: *const http.FieldSection, checksum: Checksum) bool {
    var buffer: [text_len]u8 = undefined;
    const expected = field(checksum, &buffer);
    const answered = section.find(expected.name) orelse return false;
    return std.mem.eql(u8, answered.value, expected.value);
}

const testing = std.testing;

test "a checksum is written with its most significant byte first" {
    var buffer: [text_len]u8 = undefined;
    // The CRC-32C of "123456789" is 0xe3069283.
    try testing.expectEqualStrings("4waSgw==", field(.{ .crc32c = 0xe306_9283 }, &buffer).value);
    try testing.expectEqualStrings("AAAAAA==", field(.{ .crc32c = 0 }, &buffer).value);
}

test "an answer has the checksum of the content only when its field holds the same bytes" {
    var section: http.FieldSection = undefined;
    section.init();
    try testing.expect(!is_in_section(&section, .{ .crc32c = 0xe306_9283 }));
    try section.append("X-Amz-Checksum-Crc32c", "4waSgw==");
    try testing.expect(is_in_section(&section, .{ .crc32c = 0xe306_9283 }));
    try testing.expect(!is_in_section(&section, .{ .crc32c = 0xe306_9282 }));
    for ([_][]const u8{ "", "4waSgw", "4waSgw==-2" }) |value| {
        section.init();
        try section.append("x-amz-checksum-crc32c", value);
        try testing.expect(!is_in_section(&section, .{ .crc32c = 0xe306_9283 }));
    }
}
