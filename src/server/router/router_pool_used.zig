//! Which entries of a router's pool hold a request: one bit for each entry, 64 to a word, in the
//! pool's `used`. A request takes the lowest free entry, as a scan of the entries finds it. The
//! scan read each entry's own flag, and each entry holds its response's memory, so each read was
//! in a cache line of its own. A word holds the bits of 64 entries
//! (https://github.com/c4milo/colibri/issues/174).
const std = @import("std");
const assert = std.debug.assert;

/// The word that holds 64 entries' bits.
pub const Word = u64;

/// The entries one `Word` holds.
const word_bits: u32 = @bitSizeOf(Word);

/// The words that hold the bits of `entries` entries.
pub fn word_count(comptime entries: u32) u32 {
    return std.math.divCeil(u32, entries, word_bits) catch unreachable;
}

/// The bit of `index` in its word.
fn bit_of(index: u32) Word {
    const shift: std.math.Log2Int(Word) = @intCast(index % word_bits);
    return @as(Word, 1) << shift;
}

/// Whether entry `index` holds a request.
pub fn is_used(used: []const Word, index: u32) bool {
    assert(index / word_bits < used.len);
    return used[index / word_bits] & bit_of(index) != 0;
}

/// Marks entry `index` as holding a request, or as free.
pub fn set(used: []Word, index: u32, value: bool) void {
    assert(index / word_bits < used.len);
    if (value) {
        used[index / word_bits] |= bit_of(index);
    } else {
        used[index / word_bits] &= ~bit_of(index);
    }
    assert(is_used(used, index) == value);
}

/// The lowest entry below `entries` that holds no request, or null when each one holds one.
pub fn first_free(used: []const Word, entries: u32) ?u32 {
    assert(entries <= used.len * word_bits);
    // Bounded by `used.len`, the words of the pool's entries.
    for (used, 0..) |word, word_index| {
        // A set bit of `~word` is a free entry, or a bit past the last entry.
        if (~word == 0) continue;
        const index: u32 = @intCast(word_index * word_bits + @ctz(~word));
        return if (index < entries) index else null;
    }
    return null;
}

const testing = std.testing;

/// Entries in the tests: past two words, so the last word holds two entries. Test-only.
const test_entries: u32 = 130;

/// The entries at each end of a word that the tests free and take again. Test-only.
const edge_width: u32 = 2;

/// Whether `index` is one of the first or the last `edge_width` entries of its word: entries 0,
/// 1, 62, 63, 64, 65, 126, 127, 128 and 129, the last two among them. Test-only.
fn is_edge(index: usize) bool {
    const offset = index % word_bits;
    return offset < edge_width or offset >= word_bits - edge_width;
}

/// The lowest entry a scan of one flag an entry finds free, or null. Test-only.
fn first_free_by_scan(flags: []const bool) ?u32 {
    for (flags, 0..) |flag, index| {
        if (!flag) return @intCast(index);
    }
    return null;
}

/// Takes the lowest free entry in both, and requires the bits to name the scan's entry. Test-only.
fn take_as_scanned(used: []Word, flags: []bool) !void {
    const expected = first_free_by_scan(flags);
    try testing.expectEqual(expected, first_free(used, test_entries));
    const index = expected orelse return;
    set(used, index, true);
    flags[index] = true;
}

test "a request takes the lowest free entry across three words, and none once each is used" {
    var used: [word_count(test_entries)]Word = @splat(0);
    var flags: [test_entries]bool = @splat(false);
    try testing.expectEqual(3, used.len);
    for (0..test_entries) |_| try take_as_scanned(&used, &flags);
    // Each entry holds a request: the bits past the last entry are not one to take.
    try testing.expectEqual(null, first_free(&used, test_entries));
    for (0..test_entries) |index| {
        if (!is_edge(index)) continue;
        set(&used, @intCast(index), false);
        flags[index] = false;
        try take_as_scanned(&used, &flags);
        try testing.expectEqual(null, first_free(&used, test_entries));
    }
    // Every third entry is freed, and the requests take them from the lowest up.
    for (0..test_entries) |index| {
        if (index % 3 != 0) continue;
        set(&used, @intCast(index), false);
        flags[index] = false;
    }
    for (0..test_entries / 3 + 2) |_| try take_as_scanned(&used, &flags);
    for (flags, 0..) |flag, index| try testing.expectEqual(flag, is_used(&used, @intCast(index)));
}

test "an entry freed and taken again changes its bit alone" {
    var used: [word_count(test_entries)]Word = @splat(0);
    for (0..test_entries) |edge| {
        if (!is_edge(edge)) continue;
        const index: u32 = @intCast(edge);
        set(&used, index, true);
        try testing.expect(is_used(&used, index));
        for (0..test_entries) |other| {
            if (other == index) continue;
            try testing.expect(!is_used(&used, @intCast(other)));
        }
        set(&used, index, false);
    }
    try testing.expectEqual(0, first_free(&used, test_entries));
}
