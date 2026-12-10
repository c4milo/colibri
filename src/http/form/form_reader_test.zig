//! The tests of `http.FormReader` (decision 180, design §8 step 85), split off
//! `form_reader.zig`. Test-only.
const std = @import("std");
const testing = std.testing;
const core = @import("core");
const constants = @import("../constants.zig");
const QueryParameters = @import("../uri/uri_query.zig").QueryParameters;
const FormReader = @import("form_reader.zig").FormReader;

const Album = struct {
    name: []const u8,
    public: []const u8 = "no",
    note: ?[]const u8,
};

const pairs_type = "application/x-www-form-urlencoded";
const parts_type = "multipart/form-data; boundary=XYZ";

/// The bytes a test gives a reader's values.
const storage_len = 256;
/// The bytes of a file's content that a test keeps.
const file_len_max = 64;
/// The calls of `next` a test makes for each byte of a body at most: a byte gives two events at
/// most, and each piece one `more`.
const calls_per_byte = 4;

/// What a reader reported of the body's one file, and its fields.
fn Read(comptime Fields: type) type {
    return struct {
        fields: Fields,
        file_name: [file_len_max]u8 = undefined,
        file_name_len: usize = 0,
        file: [file_len_max]u8 = undefined,
        file_len: usize = 0,
        file_ends: usize = 0,
    };
}

/// Passes `body` to `reader` in pieces of `piece_len` bytes, and finishes it.
fn read_in_pieces(comptime Fields: type, reader: *FormReader(Fields), body: []const u8, piece_len: usize, read: *Read(Fields)) !void {
    var start: usize = 0;
    var head: ?@import("../multipart/multipart_reader.zig").MultipartReader.Part = null;
    // Bounded: each pass reads a piece, or reports an event of it.
    for (0..calls_per_byte * (body.len + 1)) |_| {
        if (start == body.len) break;
        const piece = body[start..@min(body.len, start + piece_len)];
        const step = try reader.next(piece);
        start += step.consumed;
        switch (step.event) {
            .more, .end => {},
            .file => |file| {
                head = file;
                @memcpy(read.file_name[0..file.name.len], file.name);
                read.file_name_len = file.name.len;
            },
            .file_bytes => |bytes| {
                // The head stays valid until the file's end.
                try testing.expectEqualStrings(read.file_name[0..read.file_name_len], head.?.name);
                @memcpy(read.file[read.file_len..][0..bytes.len], bytes);
                read.file_len += bytes.len;
            },
            .file_end => read.file_ends += 1,
        }
    } else return error.TestUnexpectedResult;
    read.fields = try reader.finish();
}

var test_storage: [storage_len]u8 = undefined;
var test_reader: FormReader(Album) align(@alignOf(FormReader(Album))) = undefined;
var test_pairs_reader: FormReader(QueryParameters) align(@alignOf(FormReader(QueryParameters))) = undefined;

test "decision 180: pairs fill a struct by name, decoded, the first of a name winning" {
    // `publicity` begins with the longest field's name, and names no field.
    const body = "note=see+you%21&name=Beach%20trip&skipped=x&name=second&publicity=wrong&public";
    for (1..body.len + 1) |piece_len| {
        try test_reader.init(pairs_type, &test_storage);
        var read: Read(Album) = .{ .fields = undefined };
        try read_in_pieces(Album, &test_reader, body, piece_len, &read);
        try testing.expectEqualStrings("Beach trip", read.fields.name);
        try testing.expectEqualStrings("see you!", read.fields.note.?);
        // URL Standard step 3.3: a name with no "=" has the empty value.
        try testing.expectEqualStrings("", read.fields.public);
    }
}

test "decision 180: the first \"=\" of a pair splits it, and a later one is a byte of the value" {
    const body = "note=1+1=2&name=a=b=";
    for (1..body.len + 1) |piece_len| {
        try test_reader.init(pairs_type, &test_storage);
        var read: Read(Album) = .{ .fields = undefined };
        try read_in_pieces(Album, &test_reader, body, piece_len, &read);
        // URL Standard `urlencoded-parsing` step 3.2.
        try testing.expectEqualStrings("1 1=2", read.fields.note.?);
        try testing.expectEqualStrings("a=b=", read.fields.name);
    }
}

test "decision 180: a missing field takes its default, or null, or is FieldMissing" {
    try test_reader.init("Application/X-WWW-Form-Urlencoded; charset=UTF-8", &test_storage);
    _ = try test_reader.next("name=a");
    const fields = try test_reader.finish();
    try testing.expectEqualStrings("no", fields.public);
    try testing.expectEqual(null, fields.note);
    try test_reader.init(pairs_type, &test_storage);
    _ = try test_reader.next("&&note=x&");
    try testing.expectError(error.FieldMissing, test_reader.finish());
}

test "decision 180: a percent sign two hex digits do not follow stays as it was written" {
    const body = "name=%%41%4%41%+%4g%";
    for (1..body.len + 1) |piece_len| {
        try test_reader.init(pairs_type, &test_storage);
        var read: Read(Album) = .{ .fields = undefined };
        try read_in_pieces(Album, &test_reader, body, piece_len, &read);
        try testing.expectEqualStrings("%A%4A% %4g%", read.fields.name);
    }
}

test "decision 180: values past the storage are NoSpaceLeft, and pairs past the table Full" {
    var small: [4]u8 = undefined;
    try test_reader.init(pairs_type, &small);
    try testing.expectError(error.NoSpaceLeft, test_reader.next("name=Beach"));
    // A value that ends with a held "%" goes past the storage at the end alone.
    try test_reader.init(pairs_type, small[0..3]);
    _ = try test_reader.next("name=abc%");
    try testing.expectError(error.NoSpaceLeft, test_reader.finish());
    try test_pairs_reader.init(pairs_type, &test_storage);
    for (0..constants.limits.query_parameters_max) |_| _ = try test_pairs_reader.next("a&");
    try testing.expectError(error.Full, test_pairs_reader.next("b"));
}

test "decision 180: a media type that is no form, or a multipart one with no boundary, is refused" {
    try testing.expectError(error.MediaTypeUnsupported, test_reader.init("text/plain", &test_storage));
    try testing.expectError(error.MediaTypeUnsupported, test_reader.init("application/x-www-form-urlencodedx", &test_storage));
    try testing.expectError(error.BoundaryMalformed, test_reader.init("multipart/form-data", &test_storage));
    try testing.expectError(error.BoundaryMalformed, test_reader.init("multipart/form-data; boundary=\"a \"", &test_storage));
}

test "decision 180: a media type's case and the whitespace before its parameters change nothing" {
    // RFC 9110 §8.3.1: the type and the subtype are case-insensitive, and OWS may come before ";".
    try test_reader.init("Multipart/Form-Data ; boundary=XYZ", &test_storage);
    var read: Read(Album) = .{ .fields = undefined };
    try read_in_pieces(Album, &test_reader, parts_body, parts_body.len, &read);
    try testing.expectEqualStrings("Beach", read.fields.name);
    try test_reader.init("application/x-www-form-urlencoded\t; charset=UTF-8", &test_storage);
    _ = try test_reader.next("name=a");
    try testing.expectEqualStrings("a", (try test_reader.finish()).name);
}

const parts_body = "--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"name\"\r\n\r\n" ++
    "Beach\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"note\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" ++
    "file\r\nbytes\r--XY\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"note\"\r\n\r\n" ++
    "two\r\nlines\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"name\"\r\n\r\n" ++
    "second\r\n--XYZ--\r\nepilogue";

test "decision 180: parts fill fields, and a file's head, bytes and end are events" {
    for (1..parts_body.len + 1) |piece_len| {
        try test_reader.init(parts_type, &test_storage);
        var read: Read(Album) = .{ .fields = undefined };
        try read_in_pieces(Album, &test_reader, parts_body, piece_len, &read);
        try testing.expectEqualStrings("Beach", read.fields.name);
        // A part with a filename is a file, never the field of its name.
        try testing.expectEqualStrings("two\r\nlines", read.fields.note.?);
        try testing.expectEqualStrings("note", read.file_name[0..read.file_name_len]);
        try testing.expectEqualStrings("file\r\nbytes\r--XY", read.file[0..read.file_len]);
        try testing.expectEqual(1, read.file_ends);
    }
}

test "decision 180: a pair or a part that names no field, or a field already filled, takes no storage" {
    // The storage holds the first `name` alone: the reader writes no byte of the others.
    var small: [5]u8 = undefined;
    const Case = struct { content_type: []const u8, body: []const u8 };
    for ([_]Case{
        .{ .content_type = parts_type, .body = parts_body_long_parts },
        .{ .content_type = pairs_type, .body = "name=Beach&other=a+value+that+no+field+takes&name=a+later+name" },
    }) |case| {
        try test_reader.init(case.content_type, &small);
        var read: Read(Album) = .{ .fields = undefined };
        try read_in_pieces(Album, &test_reader, case.body, 9, &read);
        try testing.expectEqualStrings("Beach", read.fields.name);
    }
}

const parts_body_long_parts = "--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"name\"\r\n\r\nBeach\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"other\"\r\n\r\na value that no field takes\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"name\"\r\n\r\na later name\r\n--XYZ--\r\n";

test "decision 180: a multipart body cut before its close delimiter is BodyCut" {
    try test_reader.init(parts_type, &test_storage);
    _ = try test_reader.next(parts_body[0..60]);
    try testing.expectError(error.BodyCut, test_reader.finish());
}

test "decision 180: http.QueryParameters keeps every pair and every part by name" {
    try test_pairs_reader.init(parts_type, &test_storage);
    var read: Read(QueryParameters) = .{ .fields = undefined };
    try read_in_pieces(QueryParameters, &test_pairs_reader, parts_body, 7, &read);
    try testing.expectEqual(3, read.fields.count);
    try testing.expectEqualStrings("Beach", read.fields.get("name").?);
    try testing.expectEqualStrings("second", read.fields.values[2]);
}

test "decision 180: http.QueryParameters refuses a part past query_parameters_max with Full" {
    const part = "--XYZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n";
    const body = part ** (constants.limits.query_parameters_max + 1) ++ "--XYZ--\r\n";
    try test_pairs_reader.init(parts_type, &test_storage);
    var read: Read(QueryParameters) = .{ .fields = undefined };
    try testing.expectError(error.Full, read_in_pieces(QueryParameters, &test_pairs_reader, body, part.len, &read));
}

test "decision 180: a reader that refused a body refuses each later call the same way" {
    const part = "--XYZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n";
    const body = part ** (constants.limits.query_parameters_max + 1) ++ "--XYZ--\r\n";
    try test_pairs_reader.init(parts_type, &test_storage);
    var offset: usize = 0;
    // Bounded: each call reads a byte or reports an event.
    const refusal = for (0..body.len * calls_per_byte) |_| {
        const step = test_pairs_reader.next(body[offset..]) catch |failure| break failure;
        offset += step.consumed;
    } else return error.TestUnexpectedResult;
    // The storage or the table is full, whichever the values reach first.
    try testing.expect(refusal == error.Full or refusal == error.NoSpaceLeft);
    // The program calls on, with the bytes that follow and with others.
    try testing.expectError(refusal, test_pairs_reader.next(body[offset..]));
    try testing.expectError(refusal, test_pairs_reader.next("value\r\n--XYZ--\r\n"));
    // RFC 7578 §4.1: the body's last delimiter did not pass, so `finish` gives no fields.
    try testing.expectError(error.BodyCut, test_pairs_reader.finish());
}

/// Most bytes of a body of pairs that the fuzzer writes.
const fuzz_body_len_max = 128;

/// The pairs that `QueryParameters.read` reads of a body match the pairs that the reader reads
/// of it in pieces, and the two refuse the same bodies.
fn fuzz_pairs(_: void, smith: *testing.Smith) anyerror!void {
    var input: [fuzz_body_len_max]u8 = @splat(0);
    const body = input[0..smith.slice(&input)];
    const piece_len: usize = smith.valueRangeAtMost(u8, 1, fuzz_body_len_max);
    var expected_storage: [fuzz_body_len_max]u8 = undefined;
    var expected: QueryParameters = .{};
    const expected_failure: ?QueryParameters.ReadError = if (expected.read(body, &expected_storage)) null else |failure| failure;
    var reader_storage: [fuzz_body_len_max]u8 = undefined;
    try test_pairs_reader.init(pairs_type, &reader_storage);
    var read: Read(QueryParameters) = .{ .fields = undefined };
    read_in_pieces(QueryParameters, &test_pairs_reader, body, piece_len, &read) catch |failure| {
        const refused = expected_failure orelse return failure;
        try testing.expectEqual(@as(anyerror, refused), failure);
        return;
    };
    try testing.expectEqual(null, expected_failure);
    try testing.expectEqual(expected.count, read.fields.count);
    for (0..expected.count) |index| {
        try testing.expectEqualStrings(expected.names[index], read.fields.names[index]);
        try testing.expectEqualStrings(expected.values[index], read.fields.values[index]);
    }
}

test "fuzz: the reader reads the pairs QueryParameters.read reads, however the body is cut" {
    try testing.fuzz({}, fuzz_pairs, .{ .corpus = &.{
        core.fuzz.input_with_value(1, "a=1&b=%41%4&&c+d=e=f&%=%%41"),
        core.fuzz.input_with_value(3, "&=&name=x+y%20z"),
    } });
}
