//! The tests of `slots.zig` in a pool whose live bits fill more than one word: 130 slots, two full
//! words and two bits of a third. They hold the iterator, `open` and `get` to a model of one flag
//! a slot, at the edges of the words.
const std = @import("std");
const assert = std.debug.assert;
const slots = @import("slots.zig");

const testing = std.testing;

/// Slots in the pool of these tests: past two words, so the last word holds two slots. Test-only.
const words_capacity: u32 = 130;

/// An entry that holds its identifier alone. Test-only.
const WordsEntry = struct { id: u64 };

/// Every identifier of these tests is in one class. Test-only.
fn one_class(id: u64) u32 {
    _ = id;
    return 0;
}

const WordsPool = slots.Pool(WordsEntry, words_capacity, 1, one_class);

/// The slots of one live word. Test-only.
const word_bits: u32 = @bitSizeOf(slots.LiveWord);

/// The slots at each end of a word that the tests close and open again. Test-only.
const edge_width: u32 = 2;

/// Whether `slot` is one of the first or the last `edge_width` slots of its word: slots 0, 1, 62,
/// 63, 64, 65, 126, 127, 128 and 129, the pool's last two among them. Test-only.
fn is_edge(slot: usize) bool {
    const offset = slot % word_bits;
    return offset < edge_width or offset >= word_bits - edge_width;
}

/// A pool and the model it is held to: which slots are live, and the identifier each holds.
/// Test-only.
const Model = struct {
    pool: WordsPool,
    live: [words_capacity]bool,
    ids: [words_capacity]u64,
    /// The next identifier `open` takes. Identifiers rise, as the class's watermark requires.
    next_id: u64,

    fn init(model: *Model) void {
        model.pool.init();
        model.live = @splat(false);
        model.ids = @splat(0);
        model.next_id = 0;
    }

    /// Opens the next identifier, and requires it to take the model's lowest free slot.
    fn open(model: *Model) !void {
        const expected = std.mem.indexOfScalar(bool, &model.live, false).?;
        const entry = try model.pool.open(model.next_id);
        try testing.expectEqual(expected, model.pool.index_of(entry));
        model.live[expected] = true;
        model.ids[expected] = model.next_id;
        model.next_id += 1;
    }

    fn close_slot(model: *Model, slot: u32) void {
        assert(model.live[slot]);
        model.pool.close(model.ids[slot]);
        model.live[slot] = false;
    }

    /// Requires the iterator to visit the model's live slots in order, `get` to find each live
    /// identifier, and the pool's bits to equal the model's flags.
    fn expect_matches(model: *Model) !void {
        var iterator = model.pool.iterator();
        var count: u32 = 0;
        for (model.live, 0..) |live, slot| {
            try testing.expectEqual(live, slots.is_live(&model.pool.live, @intCast(slot)));
            if (!live) continue;
            count += 1;
            const entry = iterator.next() orelse return error.TestExpectedEqual;
            try testing.expectEqual(model.ids[slot], entry.id);
            try testing.expectEqual(entry, model.pool.get(model.ids[slot]).?);
        }
        try testing.expectEqual(null, iterator.next());
        try testing.expectEqual(count, model.pool.len());
    }
};

test "a pool of three words opens, walks and closes like one flag a slot, at every word's edge" {
    var model: Model = undefined;
    model.init();
    try model.expect_matches();
    for (0..words_capacity) |_| try model.open();
    try model.expect_matches();
    try testing.expectError(error.Full, model.pool.open(model.next_id));
    // Each edge slot closes, and its slot is the lowest free one for the next open.
    for (0..words_capacity) |slot| {
        if (!is_edge(slot)) continue;
        model.close_slot(@intCast(slot));
        try model.expect_matches();
        try model.open();
        try model.expect_matches();
    }
    // Every third slot closes, and the opens fill them from the lowest up.
    for (0..words_capacity) |slot| {
        if (slot % 3 == 0) model.close_slot(@intCast(slot));
    }
    try model.expect_matches();
    for (0..words_capacity / 3 + 1) |_| try model.open();
    try model.expect_matches();
    for (0..words_capacity) |slot| model.close_slot(@intCast(slot));
    try model.expect_matches();
}

test "get finds an identifier in each word when the slots it reads first hold another" {
    var model: Model = undefined;
    model.init();
    for (0..words_capacity) |_| try model.open();
    // Identifier 130 takes slot 0 and the bucket of identifier 0, so `get` of each edge's
    // identifier other than 0 reads two slots that hold another before it walks the bits.
    model.close_slot(0);
    try model.open();
    for (1..words_capacity) |slot| {
        if (!is_edge(slot)) continue;
        const id = model.ids[slot];
        model.pool.last_slot = 0;
        model.pool.slot_by_bucket[id % words_capacity] = 0;
        try testing.expectEqual(slot, model.pool.index_of(model.pool.get(id).?));
    }
    try model.expect_matches();
}

test "a walk skips an entry closed after it passed that entry's word, and keeps the rest" {
    var model: Model = undefined;
    model.init();
    for (0..words_capacity) |_| try model.open();
    var iterator = model.pool.iterator();
    try testing.expectEqual(model.ids[0], iterator.next().?.id);
    // The walk holds word 0's bits. Slot 1 shares the word, and slot 64 is in the next one.
    model.close_slot(1);
    model.close_slot(64);
    // The caller may close the entry the walk returned last, as `acknowledge_reset` does.
    model.close_slot(0);
    var visited: u32 = 1;
    while (iterator.next()) |entry| : (visited += 1) {
        try testing.expect(entry.id != 1 and entry.id != 64);
    }
    try testing.expectEqual(words_capacity - 2, visited);
    try model.expect_matches();
}
