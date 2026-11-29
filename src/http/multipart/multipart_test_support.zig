//! What the tests of `MultipartReader` share: a driver that passes a body to a reader in pieces,
//! as a route does, and the record of the events it got. Test-only: no file of the library
//! references it outside a `test` block.
//!
//! The driver checks what every step must hold, whatever the body: a step reads no more than it
//! was given, a slice of an event is a part of the input, an event that is not `more` or `end`
//! reads a byte at least, and `more` leaves fewer bytes unread than the longest head.
const std = @import("std");
const testing = std.testing;
const constants = @import("../constants.zig");
const MultipartReader = @import("multipart_reader.zig").MultipartReader;

/// The parts one record holds, and the bytes of their contents together.
pub const parts_len_max = 16;
pub const content_len_max = 1024;

/// One part as the reader reported it.
pub const Record = struct {
    part: MultipartReader.Part,
    /// Where the part's content begins in `Collected.storage`, and its length: the bytes of its
    /// `bytes` events, in their order.
    content_start: usize,
    content_len: usize = 0,
    /// The part's `part_end` arrived.
    ended: bool = false,
};

/// Every event of one body. The slices of each `part` are parts of the body, and `content`
/// reads a part's content from `storage`.
pub const Collected = struct {
    records: [parts_len_max]Record = undefined,
    count: usize = 0,
    storage: [content_len_max]u8 = undefined,
    storage_len: usize = 0,
    /// The `end` event arrived.
    ended: bool = false,
    /// What `next` or `finish` refused the body with.
    failure: ?MultipartReader.ReadError = null,

    pub fn parts(collected: *const Collected) []const Record {
        return collected.records[0..collected.count];
    }

    pub fn content(collected: *const Collected, record: Record) []const u8 {
        return collected.storage[record.content_start..][0..record.content_len];
    }

    fn add(collected: *Collected, event: MultipartReader.Event) !void {
        // No event follows `end` but `end`.
        if (collected.ended) try testing.expect(event == .end or event == .more);
        switch (event) {
            .more => {},
            .part => |part| {
                try testing.expect(collected.count < parts_len_max);
                // A head arrives after the part before it ended.
                if (collected.count > 0) try testing.expect(collected.records[collected.count - 1].ended);
                collected.records[collected.count] = .{ .part = part, .content_start = collected.storage_len };
                collected.count += 1;
            },
            .bytes => |bytes| {
                const record = try collected.open();
                try testing.expect(collected.storage_len + bytes.len <= content_len_max);
                @memcpy(collected.storage[collected.storage_len..][0..bytes.len], bytes);
                collected.storage_len += bytes.len;
                record.content_len += bytes.len;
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
/// more than 0. A piece of 0 bytes is a call with no new byte. The bytes that a call left unread
/// are passed again with the next piece, as a route's `keep` passes them.
pub fn collect(boundary: []const u8, body: []const u8, piece_lens: []const usize) !Collected {
    var collected: Collected = .{};
    var reader = try MultipartReader.init(boundary);
    var read: usize = 0;
    var arrived: usize = 0;
    for (0..(body.len + 1) * piece_lens.len) |index| {
        arrived = @min(arrived + piece_lens[index % piece_lens.len], body.len);
        read += try drain(&reader, &collected, body[read..arrived]);
        if (collected.failure != null) return collected;
        if (arrived == body.len) break;
    }
    try testing.expectEqual(body.len, arrived);
    reader.finish() catch |failure| {
        collected.failure = failure;
        // A body that was cut never gave `end`.
        try testing.expect(!collected.ended);
    };
    return collected;
}

/// Calls `next` on `window` until it asks for more or the body ended, and returns the bytes read.
fn drain(reader: *MultipartReader, collected: *Collected, window: []const u8) !usize {
    var read: usize = 0;
    // Each event but `more` and `end` reads a byte at least, and either of those two ends the loop.
    for (0..window.len + 1) |_| {
        const input = window[read..];
        const before = reader.*;
        const step = reader.next(input) catch |failure| {
            // A refusal changes nothing in the reader, so the same input is refused again.
            try testing.expect(std.meta.eql(before, reader.*));
            try testing.expectError(failure, reader.next(input));
            collected.failure = failure;
            return read;
        };
        try expect_step(input, step);
        try collected.add(step.event);
        read += step.consumed;
        if (step.event == .more or step.event == .end) return read;
    }
    return error.TestUnexpectedResult;
}

fn expect_step(input: []const u8, step: MultipartReader.Step) !void {
    try testing.expect(step.consumed <= input.len);
    const read = input[0..step.consumed];
    switch (step.event) {
        // The reader leaves fewer bytes unread than the longest head.
        .more => try testing.expect(input.len - step.consumed < constants.limits.multipart_part_head_len_max),
        .part => |part| {
            try testing.expect(step.consumed > 0);
            try testing.expect(is_part_of(part.name, read));
            if (part.filename) |filename| try testing.expect(is_part_of(filename, read));
            if (part.content_type) |content_type| try testing.expect(is_part_of(content_type, read));
        },
        .bytes => |bytes| {
            // The content is the last bytes that the step read, and it is never empty.
            try testing.expect(bytes.len > 0 and bytes.len <= read.len);
            try testing.expectEqual(read.ptr + read.len, bytes.ptr + bytes.len);
        },
        .part_end => try testing.expect(step.consumed > 0),
        // `end` reads every byte it was given, but for the call that read the close delimiter.
        .end => if (step.consumed != input.len) try testing.expect(std.mem.endsWith(u8, read, "--")),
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
        try testing.expectEqualStrings(want.part.name, got.part.name);
        try expect_optional(want.part.filename, got.part.filename);
        try expect_optional(want.part.content_type, got.part.content_type);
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
    if (expected) |text| try testing.expectEqualStrings(text, actual.?);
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
/// whole body, a byte a call, and pieces with a call of no new byte between them.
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
            try testing.expectEqualStrings(want.name, got.part.name);
            try expect_optional(want.filename, got.part.filename);
            try expect_optional(want.content_type, got.part.content_type);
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
