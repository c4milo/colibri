//! The payload of a compressed message (RFC 7692 §7.2), over stdx's DEFLATE (decision 191
//! ruling 3).
//!
//! A sender compresses a message, ends it with an empty stored block, and removes that block's
//! last four bytes, 0x00 0x00 0xff 0xff (RFC 7692 §7.2.1). A receiver appends the four bytes and
//! decompresses (§7.2.2). Each side starts each message with an empty window, as both context
//! takeover parameters ask (§7.1.1), so a coder holds no state between two messages.
//!
//! A decoder holds a window of 32,768 bytes, so a connection keeps none. Decoders wait in a pool
//! that the caller places, and a connection takes one while it reads a compressed message, as
//! h11 does for its transfer codings (decision 91). An encoder is the caller's too: a write call
//! names the one that compresses its message.
const std = @import("std");
const assert = std.debug.assert;
const codec = @import("stdx").codec;
const platform = @import("stdx").platform;
const stdx_deflate = @import("stdx").compress.deflate;
const constants = @import("constants.zig");

const protocol = constants.protocol;
const tail = protocol.deflate_tail;

/// The CPU features the coders run on, which the caller states once (decision 169).
pub const CpuFeatures = platform.CpuFeatures;

/// The decoder of one compressed message.
pub const Decoder = stdx_deflate.Decoder;

/// The encoder that compresses a message, which the caller places: about 163 KiB.
pub const Encoder = stdx_deflate.Encoder(.{ .level = constants.policy.deflate_level });

pub const Error = error{
    /// The payload of a compressed message breaks RFC 1951.
    DeflateCorrupt,
    /// Every decoder of the pool is taken.
    DecodersExhausted,
};

/// A slot's place in the pool.
const Index = u16;
/// The index that names no slot: the end of the free list, and a message with no decoder.
const no_slot: Index = std.math.maxInt(Index);

/// One decoder of a pool.
pub const Slot = struct {
    /// The next free slot, while this one is free.
    next: Index,
    decoder: Decoder,
};

/// What the pool keeps beside its slots.
pub const Header = struct {
    free_head: Index,
};

/// The sizes of a `Pool` (decision 158 ruling 3).
pub const PoolOptions = struct {
    /// The decoders of the pool: the most compressed messages that the connections given it
    /// read at once.
    count: usize = constants.limits.decoders_default,
};

/// A pool of `options.count` decoders. The caller places it (decision 35), calls `init` once,
/// and then gives its `storage` to each connection.
pub fn Pool(comptime options: PoolOptions) type {
    comptime assert(options.count > 0 and options.count < no_slot);
    return struct {
        header: Header = undefined,
        slots: [options.count]Slot = undefined,

        /// Every slot free. Called once, before the storage is given to any connection.
        pub fn init(pool: *@This()) void {
            const pool_storage = pool.storage();
            // Bounded by the pool's slots.
            for (pool_storage.slots, 0..) |*slot, index| {
                const following = index + 1;
                slot.next = if (following < pool_storage.slots.len) @intCast(following) else no_slot;
            }
            pool_storage.header.free_head = 0;
        }

        pub fn storage(pool: *@This()) Storage {
            return .{ .header = &pool.header, .slots = &pool.slots };
        }
    };
}

/// A pool as a connection holds it, whatever its size.
pub const Storage = struct {
    header: *Header,
    slots: []Slot,

    /// The decoders that no message holds.
    pub fn free_count(storage: Storage) usize {
        var free: usize = 0;
        var index = storage.header.free_head;
        // Bounded by the pool's slots, each on the free list once.
        for (0..storage.slots.len) |_| {
            if (index == no_slot) break;
            free += 1;
            index = storage.slots[index].next;
        }
        assert(index == no_slot);
        return free;
    }

    fn take(storage: Storage) ?Index {
        const index = storage.header.free_head;
        if (index == no_slot) return null;
        assert(index < storage.slots.len);
        storage.header.free_head = storage.slots[index].next;
        return index;
    }

    fn give_back(storage: Storage, index: Index) void {
        assert(index < storage.slots.len);
        storage.slots[index].next = storage.header.free_head;
        storage.header.free_head = index;
    }
};

/// Bytes of one call: compressed ones taken, and message bytes written.
pub const Progress = struct {
    consumed: usize,
    written: usize,
};

/// The decompression of one message that a connection reads.
pub const Inflating = struct {
    slot: Index = no_slot,
    /// The base-2 logarithm of the window the peer's compressor uses at most.
    window_bits: u4 = protocol.window_bits_max,
    /// Bytes of the four that end the message which the decoder took.
    tail_taken: u8 = 0,

    /// Takes a decoder for one compressed message, and starts it with an empty window (RFC
    /// 7692 §7.2.2).
    pub fn start(inflating: *Inflating, storage: Storage, window_bits: u4, cpu_features: CpuFeatures) Error!void {
        assert(inflating.slot == no_slot);
        assert(window_bits >= protocol.window_bits_min);
        // RFC 6455 §7.4.1 and decision 191: with every decoder taken, the endpoint cannot read
        // the message, which is the unexpected condition that 1011 reports.
        inflating.slot = storage.take() orelse return error.DecodersExhausted;
        inflating.window_bits = window_bits;
        inflating.tail_taken = 0;
        begin_stream(inflating, storage, cpu_features);
    }

    /// Whether a message holds a decoder.
    pub fn active(inflating: *const Inflating) bool {
        return inflating.slot != no_slot;
    }

    /// Decompresses as much of the payload bytes `input` into `output` as both allow.
    pub fn decode(inflating: *Inflating, storage: Storage, input: []const u8, output: []u8, cpu_features: CpuFeatures) Error!Progress {
        assert(inflating.active() and inflating.tail_taken == 0);
        const ran = try run(inflating, storage, input, output, cpu_features);
        return .{ .consumed = ran.consumed, .written = ran.written };
    }

    /// The message's payload ended. Decompresses the four bytes that end it (RFC 7692 §7.2.2)
    /// into `output`, and returns the bytes written and whether the message is whole. A caller
    /// with more to read calls again with more space.
    pub fn finish(inflating: *Inflating, storage: Storage, output: []u8, cpu_features: CpuFeatures) Error!Finished {
        assert(inflating.active() and inflating.tail_taken <= tail.len);
        const ran = try run(inflating, storage, tail[inflating.tail_taken..], output, cpu_features);
        inflating.tail_taken += @intCast(ran.consumed);
        return .{ .written = ran.written, .whole = inflating.tail_taken == tail.len and !ran.pending };
    }

    /// Gives the decoder back, whether the message ended or the connection did.
    pub fn release(inflating: *Inflating, storage: ?Storage) void {
        if (inflating.slot != no_slot) storage.?.give_back(inflating.slot);
        inflating.* = .{};
    }
};

/// What `Inflating.finish` did.
pub const Finished = struct {
    written: usize,
    /// The decoder took the four bytes and holds no byte that the output had no space for.
    whole: bool,
};

fn decoder_of(inflating: *const Inflating, storage: Storage) *Decoder {
    assert(inflating.slot != no_slot);
    return &storage.slots[inflating.slot].decoder;
}

fn begin_stream(inflating: *const Inflating, storage: Storage, cpu_features: CpuFeatures) void {
    const decoder = decoder_of(inflating, storage);
    decoder.init(cpu_features);
    // RFC 7692 §7.2.2: with `server_max_window_bits` agreed, a client MAY reduce its window to
    // that size, so a distance past it is refused.
    if (inflating.window_bits < protocol.window_bits_max) decoder.limit_window(@as(usize, 1) << inflating.window_bits);
}

/// What one run of the decoder did, and whether it holds bytes that the output had no space for.
const Ran = struct {
    consumed: usize,
    written: usize,
    pending: bool,
};

fn run(inflating: *Inflating, storage: Storage, input: []const u8, output: []u8, cpu_features: CpuFeatures) Error!Ran {
    var consumed: usize = 0;
    var written: usize = 0;
    var pending = false;
    // Bounded: a pass that ends a stream takes a byte of the input at least, and each other
    // pass is the last.
    for (0..input.len + 1) |_| {
        // RFC 7692 §7.2.2: the payload is DEFLATE (RFC 1951 §3.2), and bytes that break it fail
        // the connection.
        const progress = decoder_of(inflating, storage).decode(input[consumed..], output[written..]) catch return error.DeflateCorrupt;
        consumed += progress.consumed;
        written += progress.written;
        pending = progress.status == .needs_space;
        if (progress.status != .done) break;
        // RFC 7692 §7.2.1: a sender MAY use a block with BFINAL set to 1, pads it to a byte
        // boundary, and the next block follows the padded data. RFC 1951 ends a stream at such
        // a block, so the next block starts a stream.
        begin_stream(inflating, storage, cpu_features);
        if (consumed == input.len) break;
    }
    assert(consumed <= input.len and written <= output.len);
    return .{ .consumed = consumed, .written = written, .pending = pending };
}

/// The compression of one message that a connection writes.
pub const Deflating = struct {
    /// The last bytes that the encoder wrote, which are not sent until more follow: at the
    /// message's end they are the four bytes a sender removes (RFC 7692 §7.2.1).
    held: [tail.len]u8 = undefined,
    held_len: u8 = 0,
    /// Whether the encoder holds a message.
    started: bool = false,
    /// Whether the encoder wrote a byte of this message.
    wrote: bool = false,

    /// What one call did: the message's bytes it took, the payload bytes it wrote at the start
    /// of the output, and whether the message's payload is whole.
    pub const Compressed = struct {
        consumed: usize,
        written: usize,
        ended: bool,
    };

    /// Compresses as much of `input` into `output` as both allow. With `last`, `input` ends the
    /// message, and the call ends the payload once the output holds it all.
    pub fn compress(deflating: *Deflating, encoder: *Encoder, input: []const u8, output: []u8, last: bool, cpu_features: CpuFeatures) Compressed {
        if (!deflating.started) {
            // RFC 7692 §7.2.1: with `client_no_context_takeover` or `server_no_context_takeover`
            // agreed, each message starts with an empty window.
            encoder.init(cpu_features);
            deflating.* = .{ .started = true };
        }
        const none: Compressed = .{ .consumed = 0, .written = 0, .ended = false };
        if (output.len <= tail.len) return none;
        const held_len = deflating.held_len;
        @memcpy(output[0..held_len], deflating.held[0..held_len]);
        const progress = encoder.encode(input, output[held_len..], if (last) .flush else .none);
        deflating.wrote = deflating.wrote or progress.written > 0;
        var len = held_len + progress.written;
        // RFC 7692 §7.2.1 step 3: the four bytes at the end of the compressed message are not
        // sent. Until the message ends, the last four bytes written may be those.
        const hold = @min(len, tail.len);
        @memcpy(deflating.held[0..hold], output[len - hold .. len]);
        deflating.held_len = @intCast(hold);
        len -= hold;
        const ended = last and progress.status == .needs_input;
        if (ended) len = end_payload(deflating, output, len);
        assert(progress.status != .done);
        return .{ .consumed = progress.consumed, .written = len, .ended = ended };
    }

    /// Forgets a message that the connection does not end.
    pub fn reset(deflating: *Deflating) void {
        deflating.* = .{};
    }
};

/// Ends a message's payload of `len` bytes in `output`, and returns its length.
fn end_payload(deflating: *Deflating, output: []u8, len: usize) usize {
    const wrote = deflating.wrote;
    // stdx's flush ends at an empty stored block (RFC 1951 §3.2.4), whose last four bytes are
    // the ones RFC 7692 §7.2.1 removes: the bytes held back.
    assert(!wrote or std.mem.eql(u8, deflating.held[0..deflating.held_len], &tail));
    deflating.* = .{};
    if (wrote) return len;
    // RFC 7692 §7.2.3.6: an encoder that writes nothing for a message of no bytes is given the
    // header bits of an empty stored block as that message's payload.
    assert(len == 0 and output.len >= protocol.deflate_empty.len);
    @memcpy(output[0..protocol.deflate_empty.len], &protocol.deflate_empty);
    return protocol.deflate_empty.len;
}

const testing = std.testing;

/// Decoders in the pool the tests run on: two, so a third message finds none. Test-only.
const test_pool_count = 2;
threadlocal var test_pool: Pool(.{ .count = test_pool_count }) align(@alignOf(Pool(.{ .count = test_pool_count }))) = undefined;
threadlocal var test_encoder: Encoder align(@alignOf(Encoder)) = undefined;

/// Copies of the sentence in `test_text`: enough for DEFLATE to use back-references. Test-only.
const test_text_repeats = 40;
const test_text = "colibri compresses each message from an empty window. " ** test_text_repeats;
/// Space for any compressed or decompressed form of `test_text`. Test-only.
const test_space = 8192;

/// Decompresses `payload` in pieces of `piece_len` into `output`, with space for `space_len`
/// bytes a call. Test-only.
fn inflate_in_pieces(storage: Storage, payload: []const u8, piece_len: usize, space_len: usize, output: []u8) !usize {
    var inflating: Inflating = .{};
    try inflating.start(storage, protocol.window_bits_max, CpuFeatures.none());
    defer inflating.release(storage);
    var taken: usize = 0;
    var written: usize = 0;
    // Bounded: every pass takes or writes at least one byte.
    for (0..payload.len + output.len + 1) |_| {
        if (taken == payload.len) break;
        const piece = payload[taken..@min(payload.len, taken + piece_len)];
        const progress = try inflating.decode(storage, piece, output[written..@min(output.len, written + space_len)], CpuFeatures.none());
        try testing.expect(progress.consumed + progress.written > 0);
        taken += progress.consumed;
        written += progress.written;
    }
    try testing.expectEqual(payload.len, taken);
    // Bounded: every pass writes a byte or ends the message.
    for (0..output.len + tail.len + 1) |_| {
        const finished = try inflating.finish(storage, output[written..@min(output.len, written + space_len)], CpuFeatures.none());
        written += finished.written;
        if (finished.whole) return written;
    }
    return error.TestUnexpectedResult;
}

/// Passes of `deflate_in_pieces` past one for each byte: the first and the last. Test-only.
const test_passes_spare = 2;

/// Compresses `text` in pieces of `piece_len` into `payload`, with space for `space_len` bytes a
/// call. Test-only.
fn deflate_in_pieces(text: []const u8, piece_len: usize, space_len: usize, payload: []u8) !usize {
    var deflating: Deflating = .{};
    var taken: usize = 0;
    var written: usize = 0;
    // Bounded: every pass takes or writes at least one byte, or ends the message.
    for (0..text.len + payload.len + test_passes_spare) |_| {
        const piece = text[taken..@min(text.len, taken + piece_len)];
        const last = taken + piece.len == text.len;
        const compressed = deflating.compress(&test_encoder, piece, payload[written..@min(payload.len, written + space_len)], last, CpuFeatures.none());
        taken += compressed.consumed;
        written += compressed.written;
        if (compressed.ended) {
            try testing.expectEqual(text.len, taken);
            return written;
        }
    }
    return error.TestUnexpectedResult;
}

test "RFC 7692 §7.2.3.1: the example message decompresses to Hello, whole and in fragments" {
    test_pool.init();
    const storage = test_pool.storage();
    const payload = [_]u8{ 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
    for ([_]usize{ 1, 3, payload.len }) |piece_len| {
        var output: [16]u8 = undefined;
        try testing.expectEqualStrings("Hello", output[0..try inflate_in_pieces(storage, &payload, piece_len, output.len, &output)]);
    }
    try testing.expectEqual(test_pool_count, storage.free_count());
}

test "RFC 7692 §7.2.3: a stored block, a block with BFINAL, two blocks, and the empty message" {
    test_pool.init();
    const storage = test_pool.storage();
    var output: [16]u8 = undefined;
    // §7.2.3.3: a DEFLATE block with no compression.
    const stored = [_]u8{ 0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00 };
    try testing.expectEqualStrings("Hello", output[0..try inflate_in_pieces(storage, &stored, stored.len, output.len, &output)]);
    // §7.2.3.4: a block with BFINAL set to 1, then the header bits of an empty stored block.
    const final = [_]u8{ 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00 };
    for ([_]usize{ 1, final.len }) |piece_len| {
        try testing.expectEqualStrings("Hello", output[0..try inflate_in_pieces(storage, &final, piece_len, output.len, &output)]);
    }
    // §7.2.3.5: two DEFLATE blocks in one message.
    const two = [_]u8{ 0xf2, 0x48, 0x05, 0x00, 0x00, 0x00, 0xff, 0xff, 0xca, 0xc9, 0xc9, 0x07, 0x00 };
    try testing.expectEqualStrings("Hello", output[0..try inflate_in_pieces(storage, &two, 2, 1, &output)]);
    // §7.2.3.6: the payload of a message of no bytes.
    try testing.expectEqual(@as(usize, 0), try inflate_in_pieces(storage, &protocol.deflate_empty, 1, output.len, &output));
    try testing.expectEqual(test_pool_count, storage.free_count());
}

test "RFC 7692 §7.2.1: a message compresses in any pieces to a payload without the four bytes" {
    test_pool.init();
    const storage = test_pool.storage();
    for ([_]usize{ 1, 7, test_text.len }) |piece_len| {
        for ([_]usize{ tail.len + 1, 9, test_space }) |space_len| {
            var payload: [test_space]u8 = undefined;
            const len = try deflate_in_pieces(test_text, piece_len, space_len, &payload);
            try testing.expect(len < test_text.len / 2);
            // The payload ends with the header bits of the empty stored block, and not with the
            // four bytes that follow them.
            try testing.expect(!std.mem.endsWith(u8, payload[0..len], &tail));
            var output: [test_space]u8 = undefined;
            try testing.expectEqualStrings(test_text, output[0..try inflate_in_pieces(storage, payload[0..len], 5, 11, &output)]);
        }
    }
    // Two messages compress to the same bytes: the second starts with an empty window.
    var first: [test_space]u8 = undefined;
    var second: [test_space]u8 = undefined;
    const first_len = try deflate_in_pieces("Hello", 5, test_space, &first);
    const second_len = try deflate_in_pieces("Hello", 5, test_space, &second);
    try testing.expectEqualSlices(u8, first[0..first_len], second[0..second_len]);
}

test "RFC 7692 §7.2.3.6: a message of no bytes compresses to one byte" {
    var payload: [8]u8 = undefined;
    const len = try deflate_in_pieces("", 1, payload.len, &payload);
    try testing.expectEqualSlices(u8, &protocol.deflate_empty, payload[0..len]);
    // Space for the four held bytes and no more takes nothing and writes nothing.
    var deflating: Deflating = .{};
    try testing.expectEqual(Deflating.Compressed{ .consumed = 0, .written = 0, .ended = false }, deflating.compress(&test_encoder, "Hello", payload[0..tail.len], true, CpuFeatures.none()));
}

/// Bytes of history before the match of the two payloads below. Test-only.
const test_history_len = 300;
/// A stored block of `test_history_len` bytes (RFC 1951 §3.2.4), then a block of the fixed
/// codes with one match of three bytes (§3.2.6) at distance 256, and at distance 257. Test-only.
const test_history = "\x00\x2c\x01\xd3\xfe" ++ "a" ** test_history_len;
const test_match_near = test_history ++ "\x02\xfa\x1f\x00";
const test_match_far = test_history ++ "\x02\x06\x00\x00";

/// Decompresses `payload` whole with a decoder of `window_bits`. Test-only.
fn inflate_window(storage: Storage, window_bits: u4, payload: []const u8, output: []u8) !usize {
    var inflating: Inflating = .{};
    try inflating.start(storage, window_bits, CpuFeatures.none());
    defer inflating.release(storage);
    const progress = try inflating.decode(storage, payload, output, CpuFeatures.none());
    try testing.expectEqual(payload.len, progress.consumed);
    const finished = try inflating.finish(storage, output[progress.written..], CpuFeatures.none());
    try testing.expect(finished.whole);
    return progress.written + finished.written;
}

test "RFC 7692 §7.2.2: a distance past the agreed window is refused" {
    test_pool.init();
    const storage = test_pool.storage();
    var output: [test_space]u8 = undefined;
    const message_len = test_history_len + 3;
    // A window of 2^8 bytes holds distance 256, and not distance 257.
    try testing.expectEqual(message_len, try inflate_window(storage, protocol.window_bits_min, test_match_near, &output));
    try testing.expectError(error.DeflateCorrupt, inflate_window(storage, protocol.window_bits_min, test_match_far, &output));
    try testing.expectEqual(message_len, try inflate_window(storage, protocol.window_bits_max, test_match_far, &output));
    try testing.expectEqual(test_pool_count, storage.free_count());
}

/// A payload whose block stays open, so the four bytes a receiver appends decode as matches.
/// A stored block holds "a". A block of dynamic codes (RFC 1951 §3.2.7) follows: length 258 is
/// the code 0, the end of block 10, and length 3 the code 11; distance 1 is 0 and distance 2
/// is 1. Its last seven bits are two matches of 258 bytes and one of 3. The sixteen 0 bits of
/// the four bytes are then eight matches of 258 bytes, and fifteen of the sixteen 1 bits are
/// five matches of 3. Test-only.
const test_open_block = "\x00\x01\x00\xfe\xff\x61\xec\xc1\x81\x00\x00\x00\x00\x80\x20\x7f\xeb\x07\xa9\xe0";
/// The bytes `test_open_block` decompresses to, each one "a": 520 from the payload, and 2,079
/// from the four bytes. Test-only.
const test_open_block_len = 2599;

test "RFC 7692 §7.2.2: the four appended bytes may decode to more bytes than a call's space" {
    test_pool.init();
    const storage = test_pool.storage();
    for ([_]usize{ 1, 64, test_space }) |space_len| {
        var output: [test_space]u8 = undefined;
        const len = try inflate_in_pieces(storage, test_open_block, test_open_block.len, space_len, &output);
        try testing.expectEqual(test_open_block_len, len);
        try testing.expect(std.mem.allEqual(u8, output[0..len], 'a'));
    }
    try testing.expectEqual(test_pool_count, storage.free_count());
}

test "a payload that breaks RFC 1951 is refused, and a pool with no free decoder says so" {
    test_pool.init();
    const storage = test_pool.storage();
    var output: [16]u8 = undefined;
    // BTYPE 11 is reserved (RFC 1951 §3.2.3).
    try testing.expectError(error.DeflateCorrupt, inflate_in_pieces(storage, &.{0x06}, 1, output.len, &output));
    try testing.expectEqual(test_pool_count, storage.free_count());
    var first: Inflating = .{};
    var second: Inflating = .{};
    var third: Inflating = .{};
    try first.start(storage, protocol.window_bits_max, CpuFeatures.none());
    try second.start(storage, protocol.window_bits_min, CpuFeatures.none());
    try testing.expectError(error.DecodersExhausted, third.start(storage, protocol.window_bits_max, CpuFeatures.none()));
    try testing.expect(first.active() and !third.active());
    first.release(storage);
    try third.start(storage, protocol.window_bits_max, CpuFeatures.none());
    second.release(storage);
    third.release(storage);
    third.release(null);
    try testing.expectEqual(test_pool_count, storage.free_count());
}
