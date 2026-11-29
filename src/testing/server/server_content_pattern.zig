//! The content pattern of the test-only server's `--pattern` mode (design §8 step 81): byte `i` of
//! a content is `i % constants.request_content_period`, as the test-only client's request content
//! is. A content whose every byte says where it is lets the other side find a byte that is lost,
//! added, changed or moved. `fill` writes the pattern for a response, and `matches` checks the
//! bytes of a request against it.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");

const period: usize = constants.request_content_period;

/// The most bytes `matches` compares in one pass.
const piece_len_max: usize = 4096;
/// The branches the compiler takes to write one byte of `table`: the loop's test, and its body.
const branches_per_octet: u32 = 2;

/// The pattern from each phase of its period, as long as one piece.
const table: [period + piece_len_max]u8 = filled: {
    @setEvalBranchQuota(branches_per_octet * (period + piece_len_max));
    var octets: [period + piece_len_max]u8 = undefined;
    for (&octets, 0..) |*octet, index| octet.* = @intCast(index % period);
    break :filled octets;
};

/// Writes the pattern's first `buffer.len` bytes into `buffer`.
pub fn fill(buffer: []u8) void {
    for (buffer, 0..) |*octet, index| octet.* = @intCast(index % period);
}

/// Whether `bytes` are the pattern's bytes from `offset` on.
pub fn matches(bytes: []const u8, offset: u64) bool {
    var checked: usize = 0;
    // Bounded: each pass checks one piece, and the last piece may be short.
    for (0..bytes.len / piece_len_max + 1) |_| {
        const piece = bytes[checked..][0..@min(piece_len_max, bytes.len - checked)];
        const phase: usize = @intCast((offset + checked) % period);
        if (!std.mem.eql(u8, piece, table[phase..][0..piece.len])) return false;
        checked += piece.len;
    }
    assert(checked == bytes.len);
    return true;
}

const testing = std.testing;

/// A content longer than two pieces, which a test fills with the pattern. Test-only.
var test_content: [test_pieces * piece_len_max + period + 1]u8 = undefined;
const test_pieces: usize = 2;

test "design §8 step 81: the pattern's byte is its index modulo the period" {
    fill(&test_content);
    for ([_]usize{ 0, 1, period - 1, period, period + 7, piece_len_max, test_content.len - 1 }) |index| {
        try testing.expectEqual(index % period, test_content[index]);
    }
}

test "design §8 step 81: bytes match the pattern only at the offset they hold" {
    fill(&test_content);
    // A content matches from each offset, whatever piece or period its end falls in.
    for ([_]usize{ 0, 1, period - 1, period, piece_len_max - 1, piece_len_max, piece_len_max + period }) |offset| {
        try testing.expect(matches(test_content[offset..], offset));
        try testing.expect(matches(test_content[offset..][0..1], offset));
    }
    try testing.expect(matches("", period + 1));
    // The same bytes one offset later are a content that lost a byte.
    try testing.expect(!matches(test_content[1..], 0));
    try testing.expect(!matches(test_content[0..period], 1));
    // A whole period later the bytes are the same, so an offset is checked modulo the period.
    try testing.expect(matches(test_content[0..period], period));
    try testing.expect(matches(test_content[period..], std.math.maxInt(u32) - std.math.maxInt(u32) % period));
}

test "design §8 step 81: one changed byte fails the match, in the first piece, a later one and the last" {
    for ([_]usize{ 0, piece_len_max - 1, piece_len_max, test_pieces * piece_len_max, test_content.len - 1 }) |index| {
        fill(&test_content);
        test_content[index] +%= 1;
        try testing.expect(!matches(&test_content, 0));
        // The bytes before the changed one still match, and so do those after it.
        try testing.expect(matches(test_content[0..index], 0));
        try testing.expect(matches(test_content[index + 1 ..], index + 1));
    }
}
