//! A frame's header, and the mask of its payload (RFC 6455 §5.2 and §5.3).
//!
//! A header is two bytes, then a 16-bit or a 64-bit payload length when the 7-bit one says so,
//! then a masking key when the MASK bit is set. Each multibyte length is in network byte order
//! (RFC 6455 §5.2).
//!
//! `read_header` holds a header to the rules that need no state: the opcode, the length's form,
//! and the bounds of a control frame. The rules of the reserved bits, of the mask and of the
//! order of the frames need the connection, so `connection.zig` holds them.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("../constants.zig");

const protocol = constants.protocol;
const mask_word_len = constants.policy.mask_word_len;
const mask_block_len = constants.policy.mask_block_len;

/// The masking key of one frame (RFC 6455 §5.3).
pub const MaskKey = [protocol.mask_key_len]u8;

/// What a frame's payload is (RFC 6455 §5.2).
pub const Opcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xa,
    _,

    /// Whether the opcode is one of the six that RFC 6455 §5.2 defines.
    pub fn is_defined(opcode: Opcode) bool {
        return switch (opcode) {
            .continuation, .text, .binary, .close, .ping, .pong => true,
            _ => false,
        };
    }

    /// Whether the opcode's most significant bit is set, which marks a control frame (RFC 6455
    /// §5.5).
    pub fn is_control(opcode: Opcode) bool {
        return @intFromEnum(opcode) & protocol.opcode_control_bit != 0;
    }
};

/// One frame's header (RFC 6455 §5.2).
pub const Header = struct {
    /// The final fragment of a message.
    fin: bool = true,
    rsv1: bool = false,
    rsv2: bool = false,
    rsv3: bool = false,
    opcode: Opcode,
    /// The masking key, when the MASK bit is set.
    mask_key: ?MaskKey = null,
    /// The bytes of payload that follow the header.
    payload_len: u64,
};

pub const ReadError = error{
    /// An opcode that RFC 6455 does not define.
    OpcodeUnknown,
    /// A control frame with more than 125 bytes of payload.
    ControlTooLong,
    /// A control frame that is not a final fragment.
    ControlFragmented,
    /// A length in more bytes than it needs.
    LengthNotMinimal,
    /// A 64-bit length whose most significant bit is set.
    LengthInvalid,
};

/// A header and the bytes it took.
pub const Read = struct {
    header: Header,
    len: usize,
};

/// Reads the header at the start of `input`. It returns null while the header's bytes have not
/// all arrived, and takes none of them then.
///
/// The function is inline: `receive` and `receive_into` each read a header in code of their
/// own, as `receive` did when it was the one caller (design §8 step 132).
pub inline fn read_header(input: []const u8) ReadError!?Read {
    var reader = core.Reader.init(input);
    const first = reader.take_byte() catch return null;
    const second = reader.take_byte() catch return null;
    const opcode: Opcode = @enumFromInt(@as(u4, @truncate(first & protocol.opcode_mask)));
    // RFC 6455 §5.2: if an unknown opcode is received, the receiving endpoint MUST fail the
    // connection.
    if (!opcode.is_defined()) return error.OpcodeUnknown;
    const fin = first & protocol.fin_bit != 0;
    const short = second & protocol.length_mask;
    if (opcode.is_control()) {
        // RFC 6455 §5.5: all control frames MUST have a payload length of 125 bytes or less.
        if (short > protocol.length_short_max) return error.ControlTooLong;
        // RFC 6455 §5.5: control frames MUST NOT be fragmented.
        if (!fin) return error.ControlFragmented;
    }
    const payload_len = (try read_length(&reader, short)) orelse return null;
    var mask_key: ?MaskKey = null;
    if (second & protocol.mask_bit != 0) {
        const key = reader.take(protocol.mask_key_len) catch return null;
        mask_key = key[0..protocol.mask_key_len].*;
    }
    return .{
        .header = .{
            .fin = fin,
            .rsv1 = first & protocol.rsv1_bit != 0,
            .rsv2 = first & protocol.rsv2_bit != 0,
            .rsv3 = first & protocol.rsv3_bit != 0,
            .opcode = opcode,
            .mask_key = mask_key,
            .payload_len = payload_len,
        },
        .len = reader.consumed().len,
    };
}

/// The payload length that the 7-bit length `short` gives or announces, or null while its bytes
/// have not all arrived.
fn read_length(reader: *core.Reader, short: u8) ReadError!?u64 {
    switch (short) {
        protocol.length_is_16 => {
            const len = reader.take_int_big(u16) catch return null;
            // RFC 6455 §5.2: the minimal number of bytes MUST be used to encode the length.
            if (len <= protocol.length_short_max) return error.LengthNotMinimal;
            return len;
        },
        protocol.length_is_64 => {
            const len = reader.take_int_big(u64) catch return null;
            // RFC 6455 §5.2: the most significant bit of the 64-bit length MUST be 0.
            if (len > protocol.length_max) return error.LengthInvalid;
            // RFC 6455 §5.2: the minimal number of bytes MUST be used to encode the length.
            if (len <= std.math.maxInt(u16)) return error.LengthNotMinimal;
            return len;
        },
        else => return short,
    }
}

/// The bytes of the header of a frame with `payload_len` bytes of payload (RFC 6455 §5.2).
pub fn header_len(payload_len: u64, masked: bool) usize {
    assert(payload_len <= protocol.length_max);
    const mask_len: usize = if (masked) protocol.mask_key_len else 0;
    if (payload_len <= protocol.length_short_max) return protocol.frame_head_len + mask_len;
    if (payload_len <= std.math.maxInt(u16)) return protocol.frame_head_len + @sizeOf(u16) + mask_len;
    return protocol.frame_head_len + @sizeOf(u64) + mask_len;
}

/// Writes `header` at the start of `output`, whole or not at all, and returns its bytes. The
/// length takes the least bytes that hold it (RFC 6455 §5.2).
///
/// The function is inline: a caller names most of a header's fields as constants, so its call
/// writes the two bytes of a short data frame in a few instructions (design §8 step 132).
pub inline fn write_header(output: []u8, header: Header) core.Writer.Error!usize {
    assert(header.opcode.is_defined());
    assert(header.payload_len <= protocol.length_max);
    // RFC 6455 §5.5: a control frame holds 125 bytes at most and is one fragment.
    assert(!header.opcode.is_control() or (header.fin and header.payload_len <= protocol.control_payload_len_max));
    const len = header_len(header.payload_len, header.mask_key != null);
    // One check of the space, so each byte below is written with none (design §8 step 132).
    if (output.len < len) return error.NoSpaceLeft;
    var first: u8 = @intFromEnum(header.opcode);
    if (header.fin) first |= protocol.fin_bit;
    if (header.rsv1) first |= protocol.rsv1_bit;
    if (header.rsv2) first |= protocol.rsv2_bit;
    if (header.rsv3) first |= protocol.rsv3_bit;
    output[0] = first;
    const mask_flag: u8 = if (header.mask_key != null) protocol.mask_bit else 0;
    const extended = output[protocol.frame_head_len..len];
    if (header.payload_len <= protocol.length_short_max) {
        output[1] = mask_flag | @as(u8, @intCast(header.payload_len));
    } else if (header.payload_len <= std.math.maxInt(u16)) {
        output[1] = mask_flag | protocol.length_is_16;
        std.mem.writeInt(u16, extended[0..@sizeOf(u16)], @intCast(header.payload_len), .big);
    } else {
        output[1] = mask_flag | protocol.length_is_64;
        std.mem.writeInt(u64, extended[0..@sizeOf(u64)], header.payload_len, .big);
    }
    // RFC 6455 §5.2: the masking key is the header's last bytes.
    if (header.mask_key) |key| extended[extended.len - protocol.mask_key_len ..][0..protocol.mask_key_len].* = key;
    return len;
}

/// Masks or unmasks `bytes` in place: the same steps do both (RFC 6455 §5.3). `offset` is the
/// place of the first byte in the frame's payload, so a payload is masked in pieces.
pub fn mask(bytes: []u8, key: MaskKey, offset: u64) void {
    const word = key_word(key, offset);
    // A block is a whole number of words, so the key starts each block at the same byte. Zig
    // 0.16 writes no vector code for a loop of words, so the block is a vector by name.
    const block: MaskBlock = @splat(word);
    const whole_len = bytes.len - bytes.len % mask_block_len;
    for (std.mem.bytesAsSlice([mask_block_len]u8, bytes[0..whole_len])) |*piece| {
        piece.* = @bitCast(@as(MaskBlock, @bitCast(piece.*)) ^ block);
    }
    const rest = bytes[whole_len..];
    assert(rest.len < mask_block_len);
    const words_len = rest.len - rest.len % mask_word_len;
    for (std.mem.bytesAsSlice([mask_word_len]u8, rest[0..words_len])) |*piece| {
        piece.* = @bitCast(@as(u64, @bitCast(piece.*)) ^ word);
    }
    const rotated: [mask_word_len]u8 = @bitCast(word);
    for (rest[words_len..], 0..) |*octet, index| octet.* ^= rotated[index];
}

/// Writes `input` into `output`, masked or unmasked as `mask` does it (RFC 6455 §5.3): one pass
/// reads the bytes and writes them. `output` holds as many bytes as `input`, and none of them.
/// `connection_receive.zig` reads with it an input that it does not write (design §8 step 132).
pub fn mask_copy(output: []u8, input: []const u8, key: MaskKey, offset: u64) void {
    assert(output.len == input.len);
    const word = key_word(key, offset);
    const block: MaskBlock = @splat(word);
    const whole_len = input.len - input.len % mask_block_len;
    const blocks = std.mem.bytesAsSlice([mask_block_len]u8, output[0..whole_len]);
    for (blocks, std.mem.bytesAsSlice([mask_block_len]u8, input[0..whole_len])) |*to, *from| {
        to.* = @bitCast(@as(MaskBlock, @bitCast(from.*)) ^ block);
    }
    // A payload of whole blocks ends here, with no pass over words and bytes.
    if (whole_len == input.len) return;
    mask_copy_rest(output[whole_len..], input[whole_len..], word);
}

/// Writes the bytes after the last whole block: words, then single bytes. A block is a whole
/// number of words, so the key starts at the same byte here.
fn mask_copy_rest(output: []u8, input: []const u8, word: u64) void {
    assert(output.len == input.len and input.len < mask_block_len);
    const words_len = input.len - input.len % mask_word_len;
    const words = std.mem.bytesAsSlice([mask_word_len]u8, output[0..words_len]);
    for (words, std.mem.bytesAsSlice([mask_word_len]u8, input[0..words_len])) |*to, *from| {
        to.* = @bitCast(@as(u64, @bitCast(from.*)) ^ word);
    }
    const rotated: [mask_word_len]u8 = @bitCast(word);
    for (output[words_len..], input[words_len..], 0..) |*to, from, index| to.* = from ^ rotated[index];
}

/// The key as the bytes from `offset` of a payload take it, twice in one word.
fn key_word(key: MaskKey, offset: u64) u64 {
    // RFC 6455 §5.3: byte i of the transformed data is byte i of the original data XOR byte
    // i modulo 4 of the masking key. So the bytes from `offset` take the key from its byte
    // `offset` modulo 4: the key turned by that many bytes.
    const turn = std.mem.byte_size_in_bits * (offset % protocol.mask_key_len);
    const turned = std.math.rotr(u32, std.mem.readInt(u32, &key, .little), turn);
    // The turned key twice, in the order of memory, is one word. Each word of the payload takes
    // it whole. The XOR of two loads of the same byte order is the XOR of their bytes, on either
    // byte order.
    const quad = std.mem.nativeToLittle(u32, turned);
    return @bitCast([_]u32{ quad, quad });
}

/// The words of one block of a long payload, which one XOR masks.
const MaskBlock = @Vector(mask_block_len / mask_word_len, u64);

comptime {
    // The key repeats twice through a word, and a word a whole number of times through a block.
    assert(mask_word_len == protocol.mask_key_len + protocol.mask_key_len);
    assert(mask_block_len % mask_word_len == 0);
}

const testing = std.testing;

fn expect_header(expected: Header, expected_len: usize, input: []const u8) !void {
    const read = (try read_header(input)).?;
    try testing.expectEqualDeep(expected, read.header);
    try testing.expectEqual(expected_len, read.len);
    // The writer gives the bytes back.
    var written: [protocol.frame_header_len_max]u8 = undefined;
    const len = try write_header(&written, expected);
    try testing.expectEqualSlices(u8, input[0..expected_len], written[0..len]);
    try testing.expectEqual(expected_len, header_len(expected.payload_len, expected.mask_key != null));
    // Each shorter run of the header's bytes is no header yet.
    for (0..expected_len) |short_len| try testing.expectEqual(null, try read_header(input[0..short_len]));
}

test "RFC 6455 §5.7: the headers of the example frames read and write" {
    // A single-frame unmasked text message, "Hello".
    try expect_header(.{ .opcode = .text, .payload_len = 5 }, 2, &.{ 0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f });
    // A single-frame masked text message.
    try expect_header(.{ .opcode = .text, .payload_len = 5, .mask_key = .{ 0x37, 0xfa, 0x21, 0x3d } }, 6, &.{ 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 });
    // A fragmented unmasked text message.
    try expect_header(.{ .fin = false, .opcode = .text, .payload_len = 3 }, 2, &.{ 0x01, 0x03, 0x48, 0x65, 0x6c });
    try expect_header(.{ .opcode = .continuation, .payload_len = 2 }, 2, &.{ 0x80, 0x02, 0x6c, 0x6f });
    // An unmasked Ping, and the masked Pong that answers it.
    try expect_header(.{ .opcode = .ping, .payload_len = 5 }, 2, &.{ 0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f });
    try expect_header(.{ .opcode = .pong, .payload_len = 5, .mask_key = .{ 0x37, 0xfa, 0x21, 0x3d } }, 6, &.{ 0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d });
    // 256 bytes of binary data in one unmasked frame, and 64 KiB.
    try expect_header(.{ .opcode = .binary, .payload_len = 256 }, 4, &.{ 0x82, 0x7e, 0x01, 0x00 });
    try expect_header(.{ .opcode = .binary, .payload_len = 65536 }, 10, &.{ 0x82, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 });
}

test "RFC 6455 §5.2: the reserved bits, a close, and each edge of the three length forms" {
    try expect_header(.{ .rsv1 = true, .opcode = .text, .payload_len = 7 }, 2, &.{ 0xc1, 0x07 });
    try expect_header(.{ .rsv2 = true, .opcode = .binary, .payload_len = 0 }, 2, &.{ 0xa2, 0x00 });
    try expect_header(.{ .rsv3 = true, .opcode = .binary, .payload_len = 0 }, 2, &.{ 0x92, 0x00 });
    try expect_header(.{ .opcode = .close, .payload_len = 2 }, 2, &.{ 0x88, 0x02 });
    try expect_header(.{ .opcode = .binary, .payload_len = 125 }, 2, &.{ 0x82, 0x7d });
    try expect_header(.{ .opcode = .binary, .payload_len = 126 }, 4, &.{ 0x82, 0x7e, 0x00, 0x7e });
    try expect_header(.{ .opcode = .binary, .payload_len = 65535 }, 4, &.{ 0x82, 0x7e, 0xff, 0xff });
    try expect_header(.{ .opcode = .binary, .payload_len = protocol.length_max }, 10, &.{ 0x82, 0x7f, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff });
    try expect_header(.{ .opcode = .binary, .payload_len = 65536, .mask_key = .{ 1, 2, 3, 4 } }, 14, &.{ 0x82, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 1, 2, 3, 4 });
}

test "RFC 6455 §5.2: an unknown opcode, a length in too many bytes, and a length past 63 bits are refused" {
    for ([_]u8{ 0x83, 0x84, 0x85, 0x86, 0x87, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f }) |first| {
        try testing.expectError(error.OpcodeUnknown, read_header(&.{ first, 0x00 }));
    }
    try testing.expectError(error.LengthNotMinimal, read_header(&.{ 0x82, 0x7e, 0x00, 0x7d }));
    try testing.expectError(error.LengthNotMinimal, read_header(&.{ 0x82, 0x7e, 0x00, 0x00 }));
    try testing.expectError(error.LengthNotMinimal, read_header(&.{ 0x82, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff }));
    try testing.expectError(error.LengthInvalid, read_header(&.{ 0x82, 0x7f, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }));
    try testing.expectError(error.LengthInvalid, read_header(&.{ 0x82, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }));
}

test "RFC 6455 §5.5: a control frame of more than 125 bytes, or in fragments, is refused" {
    for ([_]u8{ 0x88, 0x89, 0x8a }) |first| {
        try testing.expectError(error.ControlTooLong, read_header(&.{ first, 0x7e, 0x00, 0x7e }));
        try testing.expectError(error.ControlTooLong, read_header(&.{ first, 0x7f }));
        try testing.expectError(error.ControlFragmented, read_header(&.{ first & ~protocol.fin_bit, 0x00 }));
        try testing.expectEqual(@as(u64, 125), (try read_header(&.{ first, 0x7d })).?.header.payload_len);
    }
}

test "RFC 6455 §5.3: the mask of the example, whole and in pieces, and applied twice" {
    const key: MaskKey = .{ 0x37, 0xfa, 0x21, 0x3d };
    var whole = "Hello".*;
    mask(&whole, key, 0);
    try testing.expectEqualSlices(u8, &.{ 0x7f, 0x9f, 0x4d, 0x51, 0x58 }, &whole);
    mask(&whole, key, 0);
    try testing.expectEqualStrings("Hello", &whole);
    // A payload longer than a word, cut at each place, masks to the same bytes.
    const text = "the quick brown fox jumps over the lazy dog";
    var expected: [text.len]u8 = text.*;
    for (&expected, 0..) |*octet, index| octet.* ^= key[index % key.len];
    for (0..text.len + 1) |cut| {
        var pieces: [text.len]u8 = text.*;
        mask(pieces[0..cut], key, 0);
        mask(pieces[cut..], key, cut);
        try testing.expectEqualSlices(u8, &expected, &pieces);
    }
}

/// Masks `bytes` one byte at a time, as RFC 6455 §5.3 writes it. Test-only.
fn mask_each(bytes: []u8, key: MaskKey, offset: u64) void {
    for (bytes, 0..) |*octet, index| octet.* ^= key[@intCast((offset + index) % key.len)];
}

test "RFC 6455 §5.3: a payload of each length up to three blocks, from each place of the key" {
    const key: MaskKey = .{ 0x37, 0xfa, 0x21, 0x3d };
    const len_max = 3 * mask_block_len + mask_word_len;
    var plain: [len_max]u8 = undefined;
    for (&plain, 0..) |*octet, index| octet.* = @truncate(index *% 151 +% 7);
    for (0..len_max + 1) |len| {
        for (0..mask_word_len + 1) |offset| {
            var expected = plain;
            mask_each(expected[0..len], key, offset);
            var masked = plain;
            mask(masked[0..len], key, offset);
            // The bytes past the payload stay as they were.
            try testing.expectEqualSlices(u8, &expected, &masked);
        }
    }
    // A payload of two blocks and more, cut at each place, masks to the same bytes.
    var expected = plain;
    mask_each(&expected, key, 0);
    for (0..len_max + 1) |cut| {
        var pieces = plain;
        mask(pieces[0..cut], key, 0);
        mask(pieces[cut..], key, cut);
        try testing.expectEqualSlices(u8, &expected, &pieces);
    }
}

test "RFC 6455 §5.3: a copy of each length up to three blocks is masked as the bytes are in place" {
    const key: MaskKey = .{ 0x37, 0xfa, 0x21, 0x3d };
    const len_max = 3 * mask_block_len + mask_word_len;
    var plain: [len_max]u8 = undefined;
    for (&plain, 0..) |*octet, index| octet.* = @truncate(index *% 151 +% 7);
    for (0..len_max + 1) |len| {
        for (0..mask_word_len + 1) |offset| {
            var expected: [len_max]u8 = @splat(0xee);
            @memcpy(expected[0..len], plain[0..len]);
            mask_each(expected[0..len], key, offset);
            var copy: [len_max]u8 = @splat(0xee);
            mask_copy(copy[0..len], plain[0..len], key, offset);
            // The bytes past the copy stay as they were.
            try testing.expectEqualSlices(u8, &expected, &copy);
        }
    }
}

test "a header that does not fit is not written" {
    var space: [protocol.frame_header_len_max]u8 = undefined;
    const header: Header = .{ .opcode = .binary, .payload_len = 65536, .mask_key = .{ 1, 2, 3, 4 } };
    for (0..protocol.frame_header_len_max) |len| try testing.expectError(error.NoSpaceLeft, write_header(space[0..len], header));
    try testing.expectEqual(protocol.frame_header_len_max, try write_header(&space, header));
}
