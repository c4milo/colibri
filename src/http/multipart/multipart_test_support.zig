//! What the tests of `MultipartReader` share: a driver that passes a body to a reader in pieces,
//! as a route does, and the record of the events it got. Test-only: no file of the library
//! references it outside a `test` block.
//!
//! The driver passes each byte once. It checks what every step must hold, whatever the body: a
//! step reads no more than it was given, `more` reads every byte, the content of a `bytes` event
//! is the last bytes that the step read or bytes of the reader's own, a head's slices are parts
//! of the reader, and a refusal leaves the reader as it was.
const std = @import("std");
const testing = std.testing;
const MultipartReader = @import("multipart_reader.zig").MultipartReader;

/// The parts one record holds, and the bytes of their heads and contents together.
pub const parts_len_max = 16;
pub const storage_len_max = 2048;

/// Bytes of `Collected.storage`: where they begin, and how many they are.
const Span = struct { start: usize, len: usize = 0 };

/// One part as the reader reported it. The reader's slices are valid until its next call, so the
/// record holds copies.
pub const Record = struct {
    name: Span,
    filename: ?Span,
    content_type: ?Span,
    /// The bytes of the part's `bytes` events, in their order.
    content: Span,
    /// The part's `part_end` arrived.
    ended: bool = false,
};

/// Every event of one body.
pub const Collected = struct {
    records: [parts_len_max]Record = undefined,
    count: usize = 0,
    storage: [storage_len_max]u8 = undefined,
    storage_len: usize = 0,
    /// The `end` event arrived.
    ended: bool = false,
    /// What `next` or `finish` refused the body with.
    failure: ?MultipartReader.ReadError = null,

    pub fn parts(collected: *const Collected) []const Record {
        return collected.records[0..collected.count];
    }

    pub fn name(collected: *const Collected, record: Record) []const u8 {
        return collected.text(record.name);
    }

    pub fn filename(collected: *const Collected, record: Record) ?[]const u8 {
        return if (record.filename) |span| collected.text(span) else null;
    }

    pub fn content_type(collected: *const Collected, record: Record) ?[]const u8 {
        return if (record.content_type) |span| collected.text(span) else null;
    }

    pub fn content(collected: *const Collected, record: Record) []const u8 {
        return collected.text(record.content);
    }

    fn text(collected: *const Collected, span: Span) []const u8 {
        return collected.storage[span.start..][0..span.len];
    }

    fn keep(collected: *Collected, bytes: []const u8) !Span {
        try testing.expect(collected.storage_len + bytes.len <= storage_len_max);
        const span: Span = .{ .start = collected.storage_len, .len = bytes.len };
        @memcpy(collected.storage[span.start..][0..bytes.len], bytes);
        collected.storage_len += bytes.len;
        return span;
    }

    fn add(collected: *Collected, event: MultipartReader.Event) !void {
        // No event follows `end` but `end`.
        if (collected.ended) try testing.expect(event == .end);
        switch (event) {
            .more => {},
            .part => |part| {
                try testing.expect(collected.count < parts_len_max);
                // A head arrives after the part before it ended.
                if (collected.count > 0) try testing.expect(collected.records[collected.count - 1].ended);
                collected.records[collected.count] = .{
                    .name = try collected.keep(part.name),
                    .filename = if (part.filename) |value| try collected.keep(value) else null,
                    .content_type = if (part.content_type) |value| try collected.keep(value) else null,
                    .content = .{ .start = collected.storage_len },
                };
                collected.count += 1;
            },
            .bytes => |bytes| {
                const record = try collected.open();
                _ = try collected.keep(bytes);
                record.content.len += bytes.len;
            },
            .part_end => (try collected.open()).ended = true,
            .end => {
                if (collected.count > 0) try testing.expect(collected.records[collected.count - 1].ended);
                collected.ended = true;
            },
        }
    }

    /// The part whose content is arriving.
    fn open(collected: *Collected) !*Record {
        try testing.expect(collected.count > 0);
        const record = &collected.records[collected.count - 1];
        try testing.expect(!record.ended);
        return record;
    }
};

/// Passes `body` to a new reader of `boundary` in pieces, and returns what the reader reported.
/// The pieces' lengths are `piece_lens`, taken in turn again and again, and one of them is
/// more than 0. A piece of 0 bytes is a call with no byte.
pub fn collect(boundary: []const u8, body: []const u8, piece_lens: []const usize) !Collected {
    var collected: Collected = .{};
    var reader: MultipartReader = undefined;
    try reader.init(boundary);
    var passed: usize = 0;
    for (0..(body.len + 1) * piece_lens.len) |index| {
        const piece = body[passed..@min(passed + piece_lens[index % piece_lens.len], body.len)];
        try drain(&reader, &collected, piece);
        if (collected.failure != null) return collected;
        passed += piece.len;
        if (passed == body.len) break;
    }
    try testing.expectEqual(body.len, passed);
    reader.finish() catch |failure| {
        collected.failure = failure;
        // A body that was cut never gave `end`.
        try testing.expect(!collected.ended);
    };
    return collected;
}

/// The events that one byte of a piece may bring, at most: the bytes that the reader held, and
/// the byte's own.
const events_per_byte = 2;

/// Calls `next` on `piece` until the reader read every byte of it.
fn drain(reader: *MultipartReader, collected: *Collected, piece: []const u8) !void {
    var read: usize = 0;
    for (0..events_per_byte * (piece.len + 1)) |_| {
        const input = piece[read..];
        const before = fields_of(reader);
        const step = reader.next(input) catch |failure| {
            // A refusal changes nothing in the reader, so the same input is refused again.
            try testing.expectEqual(before, fields_of(reader));
            try testing.expectError(failure, reader.next(input));
            collected.failure = failure;
            return;
        };
        try expect_step(reader, input, step);
        try collected.add(step.event);
        read += step.consumed;
        if (step.event == .more or (step.event == .end and read == piece.len)) return;
    }
    return error.TestUnexpectedResult;
}

/// The fields that say where a reader stands. Bytes of `head` past `head_len` say nothing.
const Fields = struct { state: usize, matched: usize, parts: usize, head_len: usize };

fn fields_of(reader: *const MultipartReader) Fields {
    return .{ .state = @intFromEnum(reader.state), .matched = reader.matched, .parts = reader.parts, .head_len = reader.head_len };
}

fn expect_step(reader: *const MultipartReader, input: []const u8, step: MultipartReader.Step) !void {
    try testing.expect(step.consumed <= input.len);
    const read = input[0..step.consumed];
    switch (step.event) {
        // The reader read every byte.
        .more => try testing.expectEqual(input.len, step.consumed),
        .part => |part| {
            try testing.expect(step.consumed > 0);
            const head = reader.head[0..reader.head_len];
            try testing.expect(is_part_of(part.name, head));
            if (part.filename) |value| try testing.expect(is_part_of(value, head));
            if (part.content_type) |value| try testing.expect(is_part_of(value, head));
        },
        .bytes => |bytes| {
            try testing.expect(bytes.len > 0);
            if (step.consumed == 0) {
                // Bytes that began a delimiter, from the reader's own copy of it.
                try testing.expect(is_part_of(bytes, &reader.delimiter_bytes));
            } else {
                try testing.expect(bytes.len <= read.len);
                try testing.expectEqual(read.ptr + read.len, bytes.ptr + bytes.len);
            }
        },
        .part_end => try testing.expect(step.consumed > 0),
        // `end` reads every byte it was given, but for the call that read the close delimiter.
        .end => if (step.consumed != input.len) try testing.expect(std.mem.endsWith(u8, read, "-")),
    }
}

fn is_part_of(slice: []const u8, whole: []const u8) bool {
    const first = @intFromPtr(slice.ptr);
    return first >= @intFromPtr(whole.ptr) and first + slice.len <= @intFromPtr(whole.ptr) + whole.len;
}

/// Requires `actual` to hold what `expected` holds: the same parts, contents, end and refusal.
pub fn expect_same(expected: *const Collected, actual: *const Collected) !void {
    try testing.expectEqual(expected.failure, actual.failure);
    try testing.expectEqual(expected.ended, actual.ended);
    try testing.expectEqual(expected.count, actual.count);
    for (expected.parts(), actual.parts()) |want, got| {
        try testing.expectEqualStrings(expected.name(want), actual.name(got));
        try expect_optional(expected.filename(want), actual.filename(got));
        try expect_optional(expected.content_type(want), actual.content_type(got));
        try testing.expectEqualSlices(u8, expected.content(want), actual.content(got));
        try testing.expectEqual(want.ended, got.ended);
    }
}

/// Requires `collected` to hold the refusal `failure`.
pub fn expect_refused(failure: MultipartReader.ReadError, collected: *const Collected) !void {
    try testing.expectEqual(@as(?MultipartReader.ReadError, failure), collected.failure);
}

pub fn expect_optional(expected: ?[]const u8, actual: ?[]const u8) !void {
    try testing.expectEqual(expected == null, actual == null);
    if (expected) |value| try testing.expectEqualStrings(value, actual.?);
}

/// One part that a test expects, whole.
pub const Expected = struct {
    name: []const u8,
    filename: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    content: []const u8 = "",
};

/// A piece that holds any body of a test whole.
pub const whole_len = std.math.maxInt(u32);
/// The piece lengths that `expect_parts` and `expect_failure` try beside each single cut: the
/// whole body, a byte a call, and pieces with a call of no byte between them.
const patterns = [_][]const usize{
    &.{whole_len},
    &.{1},
    &.{ 0, 1 },
    &.{ pieces_of_3, 0, pieces_of_7 },
    &.{ pieces_of_5, pieces_of_2 },
};
/// The lengths of the last two patterns' pieces: fewer bytes than a delimiter's CRLF and two
/// hyphens, and more.
const pieces_of_2 = 2;
const pieces_of_3 = 3;
const pieces_of_5 = 5;
const pieces_of_7 = 7;
/// The pieces that one cut makes.
const cut_pieces_len = 2;

/// Requires a reader of `boundary` to report `expected` and the body's end for `body`, however
/// the body is cut: whole, at each single place, and in each pattern of `patterns`.
pub fn expect_parts(boundary: []const u8, body: []const u8, expected: []const Expected) !void {
    for (0..body.len + patterns.len) |index| {
        const cut = cut_at(index);
        const collected = try collect(boundary, body, if (index < patterns.len) patterns[index] else &cut);
        try testing.expectEqual(null, collected.failure);
        try testing.expect(collected.ended);
        try testing.expectEqual(expected.len, collected.count);
        for (expected, collected.parts()) |want, got| {
            try testing.expectEqualStrings(want.name, collected.name(got));
            try expect_optional(want.filename, collected.filename(got));
            try expect_optional(want.content_type, collected.content_type(got));
            try testing.expectEqualSlices(u8, want.content, collected.content(got));
            try testing.expect(got.ended);
        }
    }
}

/// Requires a reader of `boundary` to refuse `body` with `failure`, however the body is cut, and
/// returns what the whole body gave before the refusal.
pub fn expect_failure(boundary: []const u8, body: []const u8, failure: MultipartReader.ReadError) !Collected {
    const whole = try collect(boundary, body, patterns[0]);
    try expect_refused(failure, &whole);
    for (1..body.len + patterns.len) |index| {
        const cut = cut_at(index);
        const collected = try collect(boundary, body, if (index < patterns.len) patterns[index] else &cut);
        try expect_same(&whole, &collected);
    }
    return whole;
}

/// The two pieces that a cut makes: the bytes before it, and the rest of the body. An `index`
/// past the patterns names a cut after `index - patterns.len + 1` bytes.
fn cut_at(index: usize) [cut_pieces_len]usize {
    return .{ index -| patterns.len + 1, whole_len };
}
