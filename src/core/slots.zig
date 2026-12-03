//! The bounded slot pool with a per-class watermark of decision 14 and invariant 13.
//!
//! h2 and QUIC both keep a table of streams whose identifiers are never reused, and in both one
//! frame can implicitly close or open every lower identifier of its class (RFC 9113 §5.1.1,
//! RFC 9000 §3.2), so a map keyed by identifier can grow by the whole identifier space from one
//! frame. The pool stores what is live and nothing else: a fixed array of `capacity` entries, a
//! live bit per slot, and one watermark per identifier class, which is the highest identifier
//! ever opened in that class, or none. An identifier at or below its class's watermark with no
//! live entry is closed, and nothing records it. An identifier above the watermark, or in a class
//! with none, is new.
//!
//! The pool owns no memory (decision 35): the caller places it, and its storage is inside it.
//! `get` scans the live entries in slot order, because `capacity` is small and
//! named, and a scan is deterministic (non-negotiable 5). `iterator` visits the live entries in
//! the same order, which the settings sweep of invariant 15 requires. The live bits are kept 64 to
//! a word, so a scan reads a word for 64 slots, and the iterator takes the next live slot from the
//! word it holds with one count of trailing zeros. The scans are in file-scope functions over the
//! word and entry slices, so each is scored on its own.
//! Slot numbers the pool keeps shorten two of them and choose nothing: `get` reads the slot it
//! found last, then the slot `slot_by_bucket` names for the identifier, before it scans, and `open`
//! starts its scan for the lowest free slot at `free_from`.
//!
//! Nothing here is a protocol rule. Which class an identifier is in, which identifiers a peer
//! may open, and when a stream closes are h2's and QUIC's (decision 14). The protocol module
//! refuses a peer's identifier at or below the watermark and returns its own error before the
//! identifier is passed to `open`, so every assertion here is on colibri's own bookkeeping
//! (invariant 24).
const std = @import("std");
const assert = std.debug.assert;

pub const Error = error{
    /// Every slot holds a live entry. The pool is unchanged.
    Full,
};

/// A pool of at most `capacity` live entries of the caller's `Entry`, whose identifiers fall into
/// `class_count` classes, with `class_of(id)` naming the class of an identifier. `Entry` must
/// have a field `id: u64`, and every other field must have a default value: `open` writes a fresh
/// entry whole, so no field of a live entry is ever unwritten (invariant 5).
///
/// A watermark is optional because 0 is an identifier: h2 stream identifiers start at 1
/// (RFC 9113 §5.1.1), but QUIC's start at 0 (RFC 9000 §2.1), and the client-initiated
/// bidirectional QUIC stream 0 must open on a fresh pool. `null` alone means no identifier in
/// that class was ever opened.
pub fn Pool(
    comptime Entry: type,
    comptime capacity: u32,
    comptime class_count: u32,
    comptime class_of: fn (u64) u32,
) type {
    comptime assert(capacity > 0);
    comptime assert(class_count > 0);
    comptime assert(@hasField(Entry, "id"));
    comptime assert(@FieldType(Entry, "id") == u64);
    return struct {
        const Self = @This();

        /// A slot's number, or `capacity`, in the narrowest integer that holds both.
        const Slot = std.math.IntFittingRange(0, capacity);

        /// The words of the live bits: bit `slot % 64` of word `slot / 64` is set while `slot`
        /// holds a live entry. Bits at or above `capacity` stay clear.
        const word_count = std.math.divCeil(u32, capacity, word_bits) catch unreachable;

        /// The live entries in slot order. Valid until the next `open` or `close`, except that the
        /// caller may close the entry `next` returned last.
        pub const Iterator = struct {
            pool: *Self,
            /// The word whose bits `bits` holds. `word_count` once every word has been read.
            word: u32,
            /// The live bits of `word` that `next` has not returned yet. Each `next` clears the one
            /// it returns, so its slot is never returned twice.
            bits: LiveWord,

            /// The next live entry in slot order, or null once every slot has been passed.
            pub fn next(self: *Iterator) ?*Entry {
                assert(self.word <= word_count);
                const slot = next_live(&self.pool.live, &self.word, &self.bits) orelse return null;
                assert(slot < capacity);
                assert(is_live(&self.pool.live, slot));
                return &self.pool.entries[slot];
            }
        };

        /// Slot storage. `open` writes `entries[slot]` before it sets `live[slot]`, and nothing
        /// reads a slot whose flag is clear, so a slot never opened is never read.
        entries: [capacity]Entry,
        live: [word_count]LiveWord,
        /// Live entries: the number of set bits in `live`. Never exceeds `capacity`.
        count: u32,
        /// `watermark[class]` is the highest identifier ever opened in that class, or null when
        /// none was. It never decreases (invariant 13).
        watermark: [class_count]?u64,
        /// The slot `get` last found an entry in, or `open` last wrote. `get` reads it before it
        /// scans, because a frame and its answer look one stream up several times in a row.
        last_slot: Slot,
        /// `slot_by_bucket[id % capacity]` is the slot that `open` last wrote, or `get` last found,
        /// an identifier of that bucket in. `get` reads it after `last_slot` and before it scans.
        /// A slot that has closed since, or holds another identifier, fails the same check, and
        /// the scan runs, so a stale slot number costs one check and never a wrong answer. Live
        /// identifiers less than `capacity` apart fall into different buckets.
        slot_by_bucket: [capacity]Slot,
        /// No slot below this one is free. `open` scans for the lowest free slot from here and
        /// leaves it one past the slot it took, and a close lowers it to the slot it frees when
        /// that slot is below it. An `open` after a close at or below it then reads one word,
        /// where a scan from the first slot reads every word below the free slot.
        free_from: Slot,

        /// Empties the pool and clears every watermark. `entries` is not written: see its
        /// comment.
        pub fn init(pool: *Self) void {
            pool.live = @splat(0);
            pool.count = 0;
            pool.watermark = @splat(null);
            pool.last_slot = 0;
            pool.slot_by_bucket = @splat(0);
            pool.free_from = 0;
            assert(pool.len() == 0);
            assert(pool.free_slot() == 0);
        }

        /// Live entries.
        pub fn len(pool: *const Self) u32 {
            assert(pool.count <= capacity);
            return pool.count;
        }

        /// The live entry with `id`, or null when none is live. The pointer is valid until the
        /// entry is closed.
        pub fn get(pool: *Self, id: u64) ?*Entry {
            const slot = pool.slot_of(id) orelse return null;
            assert(is_live(&pool.live, slot));
            assert(pool.entries[slot].id == id);
            pool.last_slot = @intCast(slot);
            pool.slot_by_bucket[bucket_of(id)] = @intCast(slot);
            return &pool.entries[slot];
        }

        /// Whether `id` is above its class's watermark: neither it nor any identifier above it in
        /// its class was ever opened. An identifier at or below the watermark is open or closed,
        /// never new. Every identifier of a class with no watermark is new, 0 included.
        pub fn is_above_watermark(pool: *const Self, id: u64) bool {
            return is_above(id, pool.watermark[class_index(id)]);
        }

        /// Opens `id`: writes a fresh entry holding it into the lowest free slot, marks the slot
        /// live, and moves its class's watermark up to `id`. A full pool returns `error.Full`
        /// and changes nothing, so the protocol module decides whether the refused identifier
        /// still moves the watermark, through `advance_watermark`.
        pub fn open(pool: *Self, id: u64) Error!*Entry {
            const class = class_index(id);
            const previous = pool.watermark[class];
            // The protocol module refused a peer identifier at or below the watermark before
            // this call (invariant 24); calling `open` with one is programmer error.
            assert(is_above(id, previous));
            assert(pool.count <= capacity);
            // A full pool is a limit reached, which CLAUDE.md calls operational: `capacity` is a
            // comptime parameter, not a rule of any RFC, and the protocol module maps
            // `error.Full` to its own error.
            if (pool.count == capacity) return error.Full;
            const slot = pool.free_slot();
            pool.entries[slot] = .{ .id = id };
            assert(!is_live(&pool.live, slot));
            set_live(&pool.live, slot, true);
            pool.count += 1;
            pool.watermark[class] = id;
            pool.last_slot = @intCast(slot);
            pool.slot_by_bucket[bucket_of(id)] = @intCast(slot);
            // No slot below `free_from` was free, the scan passed the rest below this one, and
            // this one is live now.
            pool.free_from = @intCast(slot + 1);
            // Invariant 13's runtime assertion: a watermark never decreases.
            assert(is_above(pool.watermark[class].?, previous));
            assert(pool.count <= capacity);
            assert(!pool.is_above_watermark(id));
            return &pool.entries[slot];
        }

        /// Closes `id`: frees its slot. The identifier stays at or below its class's watermark,
        /// so from now on it is closed without a record.
        pub fn close(pool: *Self, id: u64) void {
            const slot = pool.slot_of(id);
            // Closing an identifier with no live entry is programmer error: the protocol module
            // holds the entry it closes.
            assert(slot != null);
            assert(pool.count > 0);
            set_live(&pool.live, slot.?, false);
            pool.count -= 1;
            pool.free_from = @min(pool.free_from, @as(Slot, @intCast(slot.?)));
            assert(!pool.is_above_watermark(id));
            // No other slot holds `id`: `open` takes only an identifier above its class's
            // watermark (invariant 13), so the slot just freed was its one (design §8 step 29d.11).
            assert(!pool.holds(slot.?, id));
        }

        /// Whether slot `index` holds the live entry of `id`. An identifier leaves its slot only
        /// when it closes, and `open` never takes it again, so a slot that held `id` and holds it
        /// no more says `id` closed.
        pub fn holds(pool: *const Self, index: u32, id: u64) bool {
            assert(index < capacity);
            return is_live(&pool.live, index) and pool.entries[index].id == id;
        }

        /// The slot that holds `entry`, a live entry of this pool. Where the entry lies in the
        /// pool's storage gives it, so no slot is read to find it.
        pub fn index_of(pool: *const Self, entry: *const Entry) u32 {
            const first: [*]const Entry = &pool.entries;
            const index = @as([*]const Entry, @ptrCast(entry)) - first;
            assert(index < capacity);
            assert(is_live(&pool.live, @intCast(index)) and &pool.entries[index] == entry);
            return @intCast(index);
        }

        /// The live entry in slot `index`, which `index_of` gave. Valid until the entry is closed.
        pub fn at(pool: *Self, index: u32) *Entry {
            assert(index < capacity);
            assert(is_live(&pool.live, index));
            return &pool.entries[index];
        }

        /// Closes the live entry in slot `index`, as `close` closes the entry of an identifier.
        /// The caller names the slot, so no scan finds it, and every assertion reads that slot
        /// alone.
        pub fn close_at(pool: *Self, index: u32) void {
            assert(index < capacity);
            assert(is_live(&pool.live, index));
            assert(pool.count > 0);
            set_live(&pool.live, index, false);
            pool.count -= 1;
            pool.free_from = @min(pool.free_from, @as(Slot, @intCast(index)));
            assert(!pool.is_above_watermark(pool.entries[index].id));
        }

        /// The live entries in slot order, for a sweep over every one of them (invariant 15).
        pub fn iterator(pool: *Self) Iterator {
            assert(pool.count <= capacity);
            return .{ .pool = pool, .word = 0, .bits = pool.live[0] };
        }

        /// Moves `class`'s watermark up to `id` without opening an entry, for a protocol that
        /// closes every identifier up to `id` without opening it (RFC 9113 §5.1.1's implicit
        /// close). `id` must be in `class`, and the watermark never decreases (invariant 13): an
        /// `id` below it is programmer error, and an `id` equal to it changes nothing.
        pub fn advance_watermark(pool: *Self, class: u32, id: u64) void {
            assert(class < class_count);
            assert(class_index(id) == class);
            const previous = pool.watermark[class];
            // Invariant 13's runtime assertion: a watermark never decreases.
            assert(previous == null or id >= previous.?);
            pool.watermark[class] = id;
            assert(!pool.is_above_watermark(id));
        }

        /// The highest identifier ever opened in `class`, or null when it has opened none. A
        /// caller that must create every identifier below one, as RFC 9000 §3.2 requires of QUIC
        /// streams, reads this to know where to start.
        pub fn watermark_of(pool: *const Self, class: u32) ?u64 {
            assert(class < class_count);
            return pool.watermark[class];
        }

        /// The slot holding the live entry with `id`, or null when none is live.
        fn slot_of(pool: *const Self, id: u64) ?u32 {
            assert(pool.count <= capacity);
            assert(pool.last_slot < capacity);
            // No two live entries hold one identifier, so the slot the scan would find is this
            // one whenever this one holds `id`.
            if (is_live(&pool.live, pool.last_slot) and pool.entries[pool.last_slot].id == id) return pool.last_slot;
            const bucketed = pool.slot_by_bucket[bucket_of(id)];
            assert(bucketed < capacity);
            if (is_live(&pool.live, bucketed) and pool.entries[bucketed].id == id) return bucketed;
            return live_slot_holding(Entry, &pool.entries, &pool.live, id);
        }

        /// The index of `id` in `slot_by_bucket`.
        fn bucket_of(id: u64) u32 {
            return @intCast(id % capacity);
        }

        /// The lowest free slot. The caller has checked that one exists.
        fn free_slot(pool: *const Self) u32 {
            assert(pool.count < capacity);
            assert(pool.free_from <= capacity);
            const slot = first_free(&pool.live, capacity, pool.free_from);
            // `count` counts the set bits and is below `capacity`, and no slot below `free_from` is
            // free, so a clear bit below `capacity` exists at or above it.
            assert(slot < capacity);
            assert(!is_live(&pool.live, slot));
            return slot;
        }

        /// `class_of(id)`, checked against `class_count`. A class at or above it is programmer
        /// error in the caller's `class_of`, whatever the identifier.
        fn class_index(id: u64) u32 {
            const class = class_of(id);
            assert(class < class_count);
            return class;
        }
    };
}

/// Whether `id` is above `watermark`. A class with no watermark has opened nothing, so every
/// identifier in it is above, 0 included.
fn is_above(id: u64, watermark: ?u64) bool {
    return id > (watermark orelse return true);
}

/// The word that holds 64 slots' live bits.
pub const LiveWord = u64;

/// The slots one `LiveWord` holds.
const word_bits: u32 = @bitSizeOf(LiveWord);

/// The bit of `slot` in its word.
fn bit_of(slot: u32) LiveWord {
    const shift: std.math.Log2Int(LiveWord) = @intCast(slot % word_bits);
    return @as(LiveWord, 1) << shift;
}

/// Whether `slot`'s live bit is set. A test reads the bits through this, as the pool does.
pub fn is_live(live: []const LiveWord, slot: u32) bool {
    assert(slot / word_bits < live.len);
    return live[slot / word_bits] & bit_of(slot) != 0;
}

/// Sets or clears `slot`'s live bit.
fn set_live(live: []LiveWord, slot: u32, value: bool) void {
    assert(slot / word_bits < live.len);
    if (value) {
        live[slot / word_bits] |= bit_of(slot);
    } else {
        live[slot / word_bits] &= ~bit_of(slot);
    }
    assert(is_live(live, slot) == value);
}

/// The lowest live slot in `bits`, the live bits of word `word.*` that the walk has not taken, and
/// past them in the words above it. It clears the bit it returns, and moves `word.*` and `bits.*`
/// to the word that holds it. Null once no word holds a bit. Each step ANDs `bits.*` with the
/// word as it is now, so an entry closed after the walk passed its word's first slot is skipped,
/// as a walk that reads each bit when it gets to it would skip it.
fn next_live(live: []const LiveWord, word: *u32, bits: *LiveWord) ?u32 {
    assert(word.* <= live.len);
    // Bounded by `live.len`, the pool's words: each step that finds no bit reads the next word.
    for (0..live.len + 1) |_| {
        if (word.* == live.len) return null;
        bits.* &= live[word.*];
        if (bits.* != 0) {
            const slot: u32 = word.* * word_bits + @ctz(bits.*);
            bits.* &= bits.* - 1;
            return slot;
        }
        word.* += 1;
        if (word.* < live.len) bits.* = live[word.*];
    }
    unreachable;
}

/// The lowest slot whose live bit is clear, read from the word of `from`. No slot below `from` is
/// free, and a free slot below `capacity` exists: the caller has checked both.
fn first_free(live: []const LiveWord, capacity: u32, from: u32) u32 {
    assert(from < capacity);
    assert(capacity <= live.len * word_bits);
    const first_word = from / word_bits;
    // Bounded by `live.len`, the pool's words.
    for (live[first_word..], first_word..) |word, word_index| {
        // A set bit of `~word` is a clear live bit.
        if (~word == 0) continue;
        const slot: u32 = @intCast(word_index * word_bits + @ctz(~word));
        assert(slot >= from);
        assert(slot < capacity);
        return slot;
    }
    unreachable;
}

/// The slot whose live bit is set and whose entry holds `id`, or null when none is. The walk reads
/// the live slots alone, and is bounded by `live.len`, the pool's words.
fn live_slot_holding(comptime Entry: type, entries: []const Entry, live: []const LiveWord, id: u64) ?u32 {
    assert(entries.len <= live.len * word_bits);
    for (live, 0..) |word, word_index| {
        var bits = word;
        // Bounded by the bits of one word: each step clears one.
        for (0..word_bits) |_| {
            if (bits == 0) break;
            const slot: u32 = @intCast(word_index * word_bits + @ctz(bits));
            if (entries[slot].id == id) return slot;
            bits &= bits - 1;
        }
    }
    return null;
}

test {
    _ = @import("slots_test.zig");
    _ = @import("slots_words_test.zig");
}
