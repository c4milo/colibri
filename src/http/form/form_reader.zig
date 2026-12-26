//! The reader of a form's body into a struct by field name (decision 180, design §8 step 85). A
//! program places one `FormReader(Fields)`, starts it with the request's Content-Type and the
//! storage its values go into, and passes `next` the body's bytes as they arrive. Once the body
//! ended, `finish` returns the `Fields`, whose slices are parts of the storage.
//!
//! It reads both bodies of an HTML form:
//! - `application/x-www-form-urlencoded` pairs, through `form_pairs.zig`;
//! - `multipart/form-data` parts, through `http.MultipartReader`. A part with no `filename` is a
//!   field, and a part with one is a file, never a field. The reader reports a file's head, its
//!   bytes and its end as events, and holds none of its bytes.
//!
//! It writes into the storage the value of each field that a pair or a part names first, and,
//! with `http.QueryParameters` as `Fields`, every pair's name and value. It drops the rest.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const multipart = @import("../multipart/multipart.zig");
const MultipartReader = @import("../multipart/multipart_reader.zig").MultipartReader;
const form_fields = @import("form_fields.zig");
const form_pairs = @import("form_pairs.zig");

/// The media type of a form's pairs (URL Standard, `application/x-www-form-urlencoded`).
pub const pairs_media_type = "application/x-www-form-urlencoded";

/// The events `MultipartReader.next` gives for each byte it reads, at most: a byte may end a
/// part and begin the next one's head. It gives `more` once it read them all.
const events_per_byte = 2;

pub fn FormReader(comptime Fields: type) type {
    return struct {
        // Each field is colibri's. A program starts a reader with `init`, and reads none of them.
        writer: core.Writer,
        values: form_fields.Values(Fields),
        body: Body,
        pairs: form_pairs.Pairs(Fields),
        parts: MultipartReader,
        /// What the part whose content arrives fills.
        part: Part,
        /// Where the part's name and value begin in the storage.
        name_start: usize,
        value_start: usize,
        /// Why `next` refused the body, which each later `next` returns again.
        refusal: ?ReadError,

        const Self = @This();

        /// What one `next` found at the front of its input. A field's value gives no event.
        pub const Event = union(enum) {
            /// The reader read every byte of the input, and reports nothing yet.
            more,
            /// The head of a part with a `filename`. Its slices stay valid until the part's
            /// `file_end`, since the reader writes no other head before then.
            file: MultipartReader.Part,
            /// Bytes of the file's content, valid until the next call.
            file_bytes: []const u8,
            /// The file's content ended.
            file_end,
            /// The close delimiter of a multipart body arrived. Each later call reads its whole
            /// input and returns `end` again (RFC 2046 §5.1.1).
            end,
        };
        /// The bytes of the input that `next` read, and what it found in them.
        pub const Step = struct { consumed: usize, event: Event };

        pub const InitError = error{
            /// The Content-Type names neither form body.
            MediaTypeUnsupported,
            /// A `multipart/form-data` Content-Type names no boundary, or one outside RFC 2046
            /// §5.1.1's syntax.
            BoundaryMalformed,
        };
        pub const ReadError = MultipartReader.ReadError || form_pairs.ReadError;
        pub const FinishError = error{
            /// A multipart body ended before its close delimiter.
            BodyCut,
            /// No pair and no part named a field that has no default and is no optional.
            FieldMissing,
            /// The last value of a body of pairs does not fit the storage.
            NoSpaceLeft,
        };

        /// Starts the reader on a body whose Content-Type is `content_type`. Each value it keeps
        /// goes into `storage`. It holds a `MultipartReader`, so it is started in place.
        pub fn init(reader: *Self, content_type: []const u8, storage: []u8) InitError!void {
            return start(Fields, reader, content_type, storage);
        }

        /// Reads the front of `input`, the body's bytes that no call read yet, and returns how
        /// many it read and one event. The program passes the bytes after them in its next call.
        /// A reader that refused a body reads no more of it: each later call returns that error.
        pub fn next(reader: *Self, input: []const u8) ReadError!Step {
            // Decision 180: a refusal leaves a part half read, so no call reads on from it.
            if (reader.refusal) |refusal| return refusal;
            return read(Fields, reader, input) catch |refusal| {
                reader.refusal = refusal;
                return refusal;
            };
        }

        /// The fields, once the body's last byte passed through `next`.
        pub fn finish(reader: *Self) FinishError!Fields {
            switch (reader.body) {
                .pairs => try reader.pairs.end(&reader.writer, &reader.values),
                .parts => try reader.parts.finish(),
            }
            return form_fields.fill(Fields, &reader.values);
        }
    };
}

const Body = enum { pairs, parts };
/// What the part whose content arrives fills: a struct's field, one of `http.QueryParameters`'s
/// pairs, nothing, or a file's events.
const Part = union(enum) { none, field: usize, pair, dropped, file };

fn start(comptime Fields: type, reader: *FormReader(Fields), content_type: []const u8, storage: []u8) FormReader(Fields).InitError!void {
    reader.writer = core.Writer.init(storage);
    reader.values = form_fields.empty(Fields);
    reader.part = .none;
    reader.name_start = 0;
    reader.value_start = 0;
    reader.refusal = null;
    const essence = media_essence(content_type);
    // RFC 9110 §8.3.1: the type and the subtype match in any case.
    if (std.ascii.eqlIgnoreCase(essence, pairs_media_type)) {
        reader.body = .pairs;
        reader.pairs = .{};
        return;
    }
    // RFC 9110 §15.5.16: content in a format the reader does not take is refused.
    if (!std.ascii.eqlIgnoreCase(essence, multipart.media_type)) return error.MediaTypeUnsupported;
    // RFC 7578 §4.1: a `multipart/form-data` body names its boundary.
    const boundary = multipart.boundary(content_type) orelse return error.BoundaryMalformed;
    try reader.parts.init(boundary);
    reader.body = .parts;
}

fn read(comptime Fields: type, reader: *FormReader(Fields), input: []const u8) FormReader(Fields).ReadError!FormReader(Fields).Step {
    if (reader.body == .pairs) {
        try reader.pairs.read(input, &reader.writer, &reader.values);
        return .{ .consumed = input.len, .event = .more };
    }
    var consumed: usize = 0;
    // Bounded: `MultipartReader.next` gives at most `events_per_byte` events for each byte it
    // reads, and `more` once it read them all.
    for (0..events_per_byte * (input.len + 1)) |_| {
        const step = try reader.parts.next(input[consumed..]);
        consumed += step.consumed;
        if (try take_part_event(Fields, reader, step.event)) |event| return .{ .consumed = consumed, .event = event };
    }
    unreachable;
}

/// The event to report for one of `MultipartReader`'s, or null for one the reader took.
fn take_part_event(comptime Fields: type, reader: *FormReader(Fields), event: MultipartReader.Event) FormReader(Fields).ReadError!?FormReader(Fields).Event {
    switch (event) {
        .more => return .more,
        .end => return .end,
        .part => |head| {
            if (head.filename == null) {
                try start_field(Fields, reader, head.name);
                return null;
            }
            reader.part = .file;
            return .{ .file = head };
        },
        .bytes => |bytes| return take_bytes(Fields, reader, bytes),
        .part_end => return end_part(Fields, reader),
    }
}

/// A field's part began: its content fills the field it names, if no part filled it yet.
fn start_field(comptime Fields: type, reader: *FormReader(Fields), name: []const u8) FormReader(Fields).ReadError!void {
    assert(reader.part == .none);
    if (comptime form_fields.keeps_every_pair(Fields)) {
        if (!form_fields.has_space(Fields, &reader.values)) return error.Full;
        reader.name_start = reader.writer.written().len;
        // The head's slices are valid until the next call, so the reader copies the name.
        try reader.writer.write_bytes(name);
        reader.part = .pair;
    } else {
        const index = form_fields.index_of(Fields, name);
        const fills = index != null and reader.values[index.?] == null;
        reader.part = if (fills) .{ .field = index.? } else .dropped;
    }
    reader.value_start = reader.writer.written().len;
}

fn take_bytes(comptime Fields: type, reader: *FormReader(Fields), bytes: []const u8) FormReader(Fields).ReadError!?FormReader(Fields).Event {
    switch (reader.part) {
        .file => return .{ .file_bytes = bytes },
        .field, .pair => try reader.writer.write_bytes(bytes),
        .dropped => {},
        // `MultipartReader` gives a part's bytes after its head alone.
        .none => unreachable,
    }
    return null;
}

fn end_part(comptime Fields: type, reader: *FormReader(Fields)) ?FormReader(Fields).Event {
    const part = reader.part;
    reader.part = .none;
    switch (part) {
        .file => return .file_end,
        .field, .pair => keep_value(Fields, reader, part),
        .dropped => {},
        .none => unreachable,
    }
    return null;
}

/// Keeps the value of a part that ended: `start_field` makes `field` of a struct's part, and
/// `pair` of any other.
fn keep_value(comptime Fields: type, reader: *FormReader(Fields), part: Part) void {
    const written = reader.writer.written();
    const value = written[reader.value_start..];
    if (comptime form_fields.keeps_every_pair(Fields)) {
        assert(part == .pair);
        form_fields.add(&reader.values, written[reader.name_start..reader.value_start], value);
    } else {
        reader.values[part.field] = value;
    }
}

/// The media type of a Content-Type's value: the bytes before its first ";", with no whitespace
/// around them (RFC 9110 §8.3).
fn media_essence(content_type: []const u8) []const u8 {
    const essence_end = std.mem.indexOfScalar(u8, content_type, ';') orelse content_type.len;
    return std.mem.trim(u8, content_type[0..essence_end], multipart.whitespace);
}

test {
    _ = @import("form_reader_test.zig");
}
