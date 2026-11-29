//! The properties of the `multipart/form-data` reader and writer that every input must hold
//! (decision 29, design §8 step 82). Test-only.
//!
//! 1. A body gives the same events however it is cut into pieces, and no body halts the reader.
//!    The driver of `multipart_test_support.zig` checks each step on the way.
//! 2. The reader reads back the parts that the writer wrote, with each name as the HTML
//!    Standard's algorithm escapes it, and `unescape` gives the name back.
const std = @import("std");
const testing = std.testing;
const core = @import("core");
const multipart = @import("multipart.zig");
const MultipartWriter = @import("multipart_writer.zig").MultipartWriter;
const support = @import("multipart_test_support.zig");

/// Most bytes of a body that the fuzzer writes.
const fuzz_body_len_max = 256;
/// The boundaries of the fuzzed bodies: the shortest one, and one that holds a space.
const fuzz_boundaries = [_][]const u8{ "b", "a b" };

/// The pieces' lengths that a seed names: three lengths of up to 15, 15 and 64 bytes, the last
/// of them 1 at least.
const Pieces = struct {
    lens: [lens_len]usize,

    const lens_len = 3;
    const short_bits = 4;
    const long_bits = 6;
    const short_mask = (1 << short_bits) - 1;
    const long_mask = (1 << long_bits) - 1;

    fn from(seed: u32) Pieces {
        return .{ .lens = .{
            seed & short_mask,
            (seed >> short_bits) & short_mask,
            ((seed >> (short_bits + short_bits)) & long_mask) + 1,
        } };
    }
};

/// The bits of a seed that the piece lengths do not read.
const seed_choice_shift = 16;

fn fuzz_split(_: void, smith: *testing.Smith) anyerror!void {
    const seed = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
    var input: [fuzz_body_len_max]u8 = @splat(0);
    const body = input[0..smith.slice(&input)];
    const boundary = fuzz_boundaries[(seed >> seed_choice_shift) % fuzz_boundaries.len];
    const whole = try support.collect(boundary, body, &.{support.whole_len});
    const pieces = Pieces.from(seed);
    try support.expect_same(&whole, &try support.collect(boundary, body, &pieces.lens));
    try support.expect_same(&whole, &try support.collect(boundary, body, &.{1}));
}

test "fuzz: a body gives the same events however it is cut, and none halts the reader" {
    const disposition = "Content-Disposition: form-data; name=\"a\"";
    try testing.fuzz({}, fuzz_split, .{ .corpus = &.{
        core.fuzz.input_with_value(0x0123, "--b\r\n" ++ disposition ++ "\r\n\r\nvalue\r\n--b--\r\n"),
        core.fuzz.input_with_value(0x0731, "pre\r\n--b \r\n" ++ disposition ++ "; filename=\"f\"\r\nContent-Type: a/b\r\n\r\n\r\n--\r\n--b\r\n\r\n"),
        core.fuzz.input_with_value(0x1_0204, "--a b\r\n" ++ disposition ++ "\r\n\r\n--a b--epilogue"),
        core.fuzz.input_with_value(0x0f10, "--b\r\n" ++ disposition ++ "\nX: y\r\n\r\nv\r\n--b--"),
        core.fuzz.input_with_value(0x0001, "--b\r\nContent-Disposition: form-data; name=\"a\\\"\r\n\r\n\r\r\n--b-"),
        core.fuzz.input_with_value(0x0302, "\r\n--b\r\n" ++ disposition ++ "\r\nContent-Transfer-Encoding: base64\r\n\r\n"),
        core.fuzz.input_with_value(0x0a50, "--b--"),
        core.fuzz.input_with_value(0x0005, "--bx"),
    } });
}

test "fuzz: the sweep of the split property over every body of up to two bytes" {
    try core.fuzz.sweep(fuzz_split, .{ .min = 0, .max = 1 });
}

/// The bytes of a written body that the round trip holds: the fuzzed bytes as two parts' names,
/// file names and contents, each escaped at most, and the heads around them.
const round_trip_body_len_max = 1024;
/// The parts of a round trip.
const round_trip_parts = 2;
/// The slices that the fuzzed bytes are cut into: a name, a file name and a content for each
/// part, in that order.
const slices_per_part = 3;
const round_trip_slices = slices_per_part * round_trip_parts;
const filename_slice = 1;
const content_slice = 2;

fn fuzz_round_trip(_: void, smith: *testing.Smith) anyerror!void {
    const seed = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
    var input: [fuzz_body_len_max / round_trip_parts]u8 = @splat(0);
    const bytes = input[0..smith.slice(&input)];
    const boundary = fuzz_boundaries[(seed >> seed_choice_shift) % fuzz_boundaries.len];
    var parts: [round_trip_parts]Written = undefined;
    for (&parts, 0..) |*part, index| part.* = Written.cut(bytes, seed, index);
    // The writer reads no content. A program chooses a boundary that its content does not hold
    // at its start or after a CRLF, and the property skips the bytes that hold it there.
    for (parts) |part| if (holds_delimiter(part.content, boundary)) return;
    const pieces = Pieces.from(seed);
    try expect_round_trip(boundary, &parts, &pieces.lens);
}

/// Writes `parts` with a writer of `boundary`, reads the body back in pieces of `piece_lens`,
/// and requires the reader to report each part as it was written.
fn expect_round_trip(boundary: []const u8, parts: *const [round_trip_parts]Written, piece_lens: []const usize) !void {
    var body: [round_trip_body_len_max]u8 = undefined;
    var body_writer = core.Writer.init(&body);
    var writer = try MultipartWriter.init(boundary);
    var descriptions: [round_trip_parts]MultipartWriter.Part = undefined;
    for (parts.*, &descriptions) |part, *description| {
        description.* = .{ .name = part.name, .filename = part.filename, .content_len = part.content.len };
        var head: [round_trip_body_len_max]u8 = undefined;
        try body_writer.write_bytes(try writer.part(&head, description.*));
        try body_writer.write_bytes(part.content);
    }
    var close: [round_trip_body_len_max]u8 = undefined;
    try body_writer.write_bytes(try writer.finish(&close));
    try testing.expectEqual(body_writer.written().len, writer.body_len(&descriptions));

    const collected = try support.collect(boundary, body_writer.written(), piece_lens);
    try testing.expectEqual(null, collected.failure);
    try testing.expect(collected.ended);
    try testing.expectEqual(round_trip_parts, collected.count);
    for (parts.*, collected.parts()) |part, record| {
        try expect_name(part.name, collected.name(record));
        try testing.expectEqual(part.filename == null, record.filename == null);
        if (part.filename) |filename| try expect_name(filename, collected.filename(record).?);
        try support.expect_optional(if (part.filename != null) "application/octet-stream" else null, collected.content_type(record));
        try testing.expectEqualSlices(u8, part.content, collected.content(record));
        try testing.expect(record.ended);
    }
}

/// One part of a round trip: slices of the fuzzed bytes.
const Written = struct {
    name: []const u8,
    filename: ?[]const u8,
    content: []const u8,

    /// The part of `index`: three slices of `bytes` in a row, whose ends the seed's bits move.
    fn cut(bytes: []const u8, seed: u32, index: usize) Written {
        const first = index * slices_per_part;
        const filename = slice_at(bytes, seed, first + filename_slice);
        const with_file = (seed >> @intCast(seed_choice_shift + 1 + index)) & 1 == 1;
        return .{
            .name = slice_at(bytes, seed, first),
            .filename = if (with_file) filename else null,
            .content = slice_at(bytes, seed, first + content_slice),
        };
    }

    /// The slice of `index` of `round_trip_slices` equal ones, whose end the seed moves forward
    /// by up to 3 bytes, so two slices may share bytes.
    fn slice_at(bytes: []const u8, seed: u32, index: usize) []const u8 {
        const overlap_mask = 3;
        const start = bytes.len * index / round_trip_slices;
        const end = bytes.len * (index + 1) / round_trip_slices;
        return bytes[start..@min(bytes.len, end + ((seed >> @intCast(index)) & overlap_mask))];
    }
};

/// Whether `content` holds the delimiter of `boundary` where a reader finds one: at its start,
/// where the head's blank line stands before it, or after a CRLF.
fn holds_delimiter(content: []const u8, boundary: []const u8) bool {
    const line_end = "\r\n";
    const dashes = "--";
    var buffer: [dashes.len + fuzz_boundaries[1].len]u8 = undefined;
    const opening = std.fmt.bufPrint(&buffer, dashes ++ "{s}", .{boundary}) catch unreachable;
    if (std.mem.startsWith(u8, content, opening)) return true;
    var from: usize = 0;
    for (0..content.len) |_| {
        const at = std.mem.indexOfPos(u8, content, from, line_end) orelse return false;
        if (std.mem.startsWith(u8, content[at + line_end.len ..], opening)) return true;
        from = at + 1;
    }
    return false;
}

/// Requires `read` to be `written` as the HTML Standard's algorithm escapes it, and `unescape`
/// to give `written` back where it holds no text of an escape itself.
fn expect_name(written: []const u8, read: []const u8) !void {
    var escaped: [round_trip_body_len_max]u8 = undefined;
    var writer = core.Writer.init(&escaped);
    try multipart.write_escaped(&writer, written);
    try testing.expectEqualSlices(u8, writer.written(), read);
    for ([_][]const u8{ "%0A", "%0D", "%22" }) |text| {
        if (std.mem.indexOf(u8, written, text) != null) return;
    }
    var buffer: [round_trip_body_len_max]u8 = undefined;
    try testing.expectEqualSlices(u8, written, try multipart.unescape(read, &buffer));
}

test "fuzz: the reader reads back the parts that the writer wrote, however the body is cut" {
    try testing.fuzz({}, fuzz_round_trip, .{ .corpus = &.{
        core.fuzz.input_with_value(0x0000_0123, "name" ++ "file.txt" ++ "content" ++ "other" ++ "x" ++ "more content"),
        core.fuzz.input_with_value(0x0003_0731, "a\"b\r\nc" ++ "%22%0A" ++ "\r\n--\r\n-" ++ "\x00\xff" ++ "\\\"" ++ "\r\r\n"),
        core.fuzz.input_with_value(0x0007_0f0f, "--a b" ++ "\r\n--b" ++ "--bx"),
        core.fuzz.input_with_value(0x0006_0001, ""),
        core.fuzz.input_with_value(0x0004_ffff, "\r\n--a\r\n--a b\r"),
    } });
}

test "decision 177: each byte value comes back in a name, a file name and a content" {
    for (0..std.math.maxInt(u8) + 1) |value| {
        const byte: u8 = @intCast(value);
        const parts = [round_trip_parts]Written{
            .{ .name = &.{byte}, .filename = &.{ byte, 'x', byte }, .content = &.{byte} },
            .{ .name = &.{ 'x', byte }, .filename = null, .content = &.{ byte, byte, '\r', '\n', byte } },
        };
        try expect_round_trip("b", &parts, &.{support.whole_len});
        try expect_round_trip("a b", &parts, &.{ 1, 0, 2 });
    }
}
