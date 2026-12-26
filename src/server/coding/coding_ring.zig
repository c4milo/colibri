//! Where a coded response's bytes wait (decision 101, design §8 step 17e): the ring of its
//! encoder's slot, and how far the response has written and freed it. Both counts run from the
//! response's start, so a byte's place in the ring is its count modulo the ring's length.
//!
//! h11 and h2 free bytes as they copy them into the connection's output. h3 frees them only once
//! the peer acknowledges them, because QUIC reads them in place for as long as it may send them
//! again (RFC 9000 §3.1, decision 57).
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");

/// The bytes of one encoder's ring.
pub const Octets = [constants.limits.encoder_ring_len]u8;

pub const Ring = struct {
    /// Bytes the encoder wrote into the ring, and bytes freed, since the response started.
    written: u64 = 0,
    freed: u64 = 0,

    /// Bytes written and not yet freed.
    pub fn held(ring: Ring) usize {
        assert(ring.freed <= ring.written);
        const held_len = ring.written - ring.freed;
        assert(held_len <= constants.limits.encoder_ring_len);
        return @intCast(held_len);
    }

    /// The free bytes after the last one written, up to the ring's end: where the encoder writes
    /// next.
    pub fn space(ring: Ring, octets: *Octets) []u8 {
        const start = place(ring.written);
        const free_len = octets.len - ring.held();
        return octets[start..][0..@min(free_len, octets.len - start)];
    }

    /// Counts the `len` bytes the encoder wrote at the front of `space`.
    pub fn wrote(ring: *Ring, len: usize) void {
        assert(len <= constants.limits.encoder_ring_len - ring.held());
        ring.written += len;
    }

    /// The bytes held, from the oldest, up to the ring's end.
    pub fn oldest(ring: Ring, octets: *const Octets) []const u8 {
        const start = place(ring.freed);
        return octets[start..][0..@min(ring.held(), octets.len - start)];
    }

    /// Frees the `len` oldest bytes held.
    pub fn free(ring: *Ring, len: usize) void {
        assert(len <= ring.held());
        ring.freed += len;
    }

    fn place(count: u64) usize {
        return @intCast(count % constants.limits.encoder_ring_len);
    }
};

const testing = std.testing;

/// A ring's bytes, outside any stack frame. Test-only.
threadlocal var test_octets: Octets align(@alignOf(Octets)) = undefined;

test "decision 101: the encoder writes after the octets held, and they leave oldest first" {
    var ring: Ring = .{};
    try testing.expectEqual(test_octets.len, ring.space(&test_octets).len);
    try testing.expectEqual(0, ring.oldest(&test_octets).len);
    @memcpy(ring.space(&test_octets)[0..5], "hello");
    ring.wrote(5);
    try testing.expectEqualStrings("hello", ring.oldest(&test_octets));
    try testing.expectEqual(test_octets.len - 5, ring.space(&test_octets).len);
    ring.free(2);
    try testing.expectEqualStrings("llo", ring.oldest(&test_octets));
    try testing.expectEqual(3, ring.held());
}

test "decision 101: the octets held and the space each stop at the ring's end, and go on from its start" {
    const tail_len = 4;
    // Written and freed up to four bytes short of the end.
    var ring: Ring = .{ .written = test_octets.len - tail_len, .freed = test_octets.len - tail_len };
    try testing.expectEqual(tail_len, ring.space(&test_octets).len);
    @memcpy(ring.space(&test_octets), "abcd");
    ring.wrote(tail_len);
    // Past the end, the space starts again at the ring's start, short of the bytes held.
    try testing.expectEqual(test_octets.len - tail_len, ring.space(&test_octets).len);
    @memcpy(ring.space(&test_octets)[0..2], "ef");
    ring.wrote(2);
    try testing.expectEqualStrings("abcd", ring.oldest(&test_octets));
    ring.free(tail_len);
    try testing.expectEqualStrings("ef", ring.oldest(&test_octets));
    // A full ring has no space until a byte is freed.
    ring.wrote(ring.space(&test_octets).len);
    try testing.expectEqual(test_octets.len, ring.held());
    try testing.expectEqual(0, ring.space(&test_octets).len);
    ring.free(1);
    try testing.expectEqual(1, ring.space(&test_octets).len);
}
