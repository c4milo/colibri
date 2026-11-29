//! The writer of a `multipart/form-data` body (RFC 7578, with the syntax of RFC 2046 §5.1.1;
//! decision 177, design §8 step 82). A client that posts a form places one `MultipartWriter`.
//!
//! The writer copies no content. `part` writes a part's delimiter and head into the program's
//! buffer, and the program sends those bytes, and then the part's content from where it holds
//! it. `finish` writes the close delimiter. `body_len` adds up the whole body before a byte of
//! it is written, so the request carries a Content-Length.
//!
//! A name and a file name are written as the WHATWG HTML Standard's `multipart/form-data`
//! encoding algorithm writes them (`docs/rfcs/whatwg/html-multipart-form-data.html`): LF as
//! `%0A`, CR as `%0D` and `"` as `%22`, and every other byte as it is.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("../constants.zig");
const field = @import("../field.zig");
const multipart = @import("multipart.zig");

const boundary_len_max = constants.protocol.multipart_boundary_len_max;

const line_end = "\r\n";
const dashes = "--";
const disposition_open = "Content-Disposition: form-data; name=\"";
const filename_open = "\"; filename=\"";
const disposition_close = "\"" ++ line_end;
const content_type_open = "Content-Type: ";
/// The type of a file whose type the program does not name (RFC 7578 §4.4).
const content_type_file = "application/octet-stream";
const content_type_value_open = multipart.media_type ++ "; " ++ multipart.boundary_name ++ "=";

pub const MultipartWriter = struct {
    // Each field is colibri's. A program makes a writer with `init`, and reads none of them.
    boundary_bytes: [boundary_len_max]u8,
    boundary_len: std.math.IntFittingRange(0, boundary_len_max),
    /// `part` wrote a part, so the next delimiter has the CRLF that ends that part's content
    /// before it.
    started: bool = false,

    /// What `part` writes of one part, and what `body_len` counts of it.
    pub const Part = struct {
        /// The form field's name, not escaped.
        name: []const u8,
        /// The file's name, not escaped, or null for a field that is no file.
        filename: ?[]const u8 = null,
        /// The value of the part's Content-Type. With null, a part with a file name gets
        /// `application/octet-stream` (RFC 7578 §4.4), and a part with none gets no
        /// Content-Type, which RFC 7578 §4.4 reads as `text/plain`.
        content_type: ?[]const u8 = null,
        /// The bytes of the part's content, which the program sends after the head. `part`
        /// does not read it, and `body_len` adds it.
        content_len: u64 = 0,
    };

    pub const InitError = error{
        /// The boundary is not 1 to 70 of RFC 2046 §5.1.1's characters, or it ends with a space.
        BoundaryMalformed,
    };

    pub const WriteError = error{
        /// The buffer has fewer bytes than the write needs. Nothing was written.
        NoSpaceLeft,
        /// The part's content type is no field value: it holds a CR, an LF or another control
        /// byte, or whitespace at an end.
        ContentTypeMalformed,
    };

    /// A writer of a body whose parts `boundary` separates. `multipart.boundary_from` makes one
    /// of the program's random bytes. The writer copies the boundary, and reads no content: the
    /// program chooses a boundary that no content holds after two hyphens, at its start or
    /// after a CRLF.
    pub fn init(boundary: []const u8) InitError!MultipartWriter {
        // RFC 2046 §5.1.1: boundary := 0*69<bchars> bcharsnospace.
        if (!multipart.is_boundary(boundary)) return error.BoundaryMalformed;
        var writer: MultipartWriter = .{ .boundary_bytes = @splat(0), .boundary_len = @intCast(boundary.len) };
        @memcpy(writer.boundary_bytes[0..boundary.len], boundary);
        assert(writer.held_boundary().len == boundary.len);
        return writer;
    }

    /// Writes the delimiter and the head of one part into `buffer`, and returns those bytes. The
    /// program sends them, and then the `content_len` bytes of the part's content. A call that
    /// is refused wrote no part.
    pub fn part(writer: *MultipartWriter, buffer: []u8, description: Part) WriteError![]const u8 {
        if (description.content_type) |value| {
            // RFC 2046 §5.1.1: a head's line ends at its CRLF, so a value that holds one would
            // begin a line of its own. RFC 9110 §5.5 states what a field value holds.
            field.validate_value(value) catch return error.ContentTypeMalformed;
        }
        var bytes = core.Writer.init(buffer);
        if (writer.started) try bytes.write_bytes(line_end);
        try bytes.write_bytes(dashes);
        try bytes.write_bytes(writer.held_boundary());
        try bytes.write_bytes(line_end ++ disposition_open);
        try multipart.write_escaped(&bytes, description.name);
        if (description.filename) |filename| {
            try bytes.write_bytes(filename_open);
            try multipart.write_escaped(&bytes, filename);
        }
        try bytes.write_bytes(disposition_close);
        if (content_type_of(description)) |value| {
            try bytes.write_bytes(content_type_open);
            try bytes.write_bytes(value);
            try bytes.write_bytes(line_end);
        }
        try bytes.write_bytes(line_end);
        assert(bytes.written().len == part_head_len(writer.boundary_len, writer.started, description));
        writer.started = true;
        return bytes.written();
    }

    /// Writes the close delimiter into `buffer`, and returns its bytes: the last bytes of the
    /// body, after the last part's content.
    pub fn finish(writer: *const MultipartWriter, buffer: []u8) error{NoSpaceLeft}![]const u8 {
        var bytes = core.Writer.init(buffer);
        if (writer.started) try bytes.write_bytes(line_end);
        try bytes.write_bytes(dashes);
        try bytes.write_bytes(writer.held_boundary());
        try bytes.write_bytes(dashes ++ line_end);
        assert(bytes.written().len == close_len(writer.boundary_len, writer.started));
        return bytes.written();
    }

    /// Writes the value of the request's Content-Type into `buffer`, and returns its bytes:
    /// `multipart/form-data` with the boundary, in quotes where it is no token (RFC 9110
    /// §8.3.1).
    pub fn content_type(writer: *const MultipartWriter, buffer: []u8) error{NoSpaceLeft}![]const u8 {
        var bytes = core.Writer.init(buffer);
        try bytes.write_bytes(content_type_value_open);
        const quoted = !is_token(writer.held_boundary());
        if (quoted) try bytes.write_byte('"');
        try bytes.write_bytes(writer.held_boundary());
        if (quoted) try bytes.write_byte('"');
        return bytes.written();
    }

    /// The bytes of the whole body that `part` once for each of `parts`, in their order, and
    /// then `finish` write, with each part's `content_len`: the request's Content-Length. It
    /// reads no state, so a program calls it before its first `part`.
    pub fn body_len(writer: *const MultipartWriter, parts: []const Part) u64 {
        var len: u64 = close_len(writer.boundary_len, parts.len > 0);
        for (parts, 0..) |description, index| {
            len += part_head_len(writer.boundary_len, index > 0, description);
            len += description.content_len;
        }
        return len;
    }

    fn held_boundary(writer: *const MultipartWriter) []const u8 {
        assert(writer.boundary_len > 0);
        return writer.boundary_bytes[0..writer.boundary_len];
    }
};

/// The value of the part's Content-Type line, or null when `part` writes none.
fn content_type_of(description: MultipartWriter.Part) ?[]const u8 {
    if (description.content_type) |value| return value;
    // RFC 7578 §4.4: a file whose media type is not known is "application/octet-stream".
    return if (description.filename != null) content_type_file else null;
}

/// The bytes that `part` writes for `description`: `after_part` says that a part came before it.
fn part_head_len(boundary_len: usize, after_part: bool, description: MultipartWriter.Part) u64 {
    var len: u64 = if (after_part) line_end.len else 0;
    len += dashes.len + boundary_len + line_end.len;
    len += disposition_open.len + multipart.escaped_len(description.name);
    if (description.filename) |filename| len += filename_open.len + multipart.escaped_len(filename);
    len += disposition_close.len;
    if (content_type_of(description)) |value| len += content_type_open.len + value.len + line_end.len;
    return len + line_end.len;
}

/// The bytes that `finish` writes.
fn close_len(boundary_len: usize, after_part: bool) u64 {
    const before: u64 = if (after_part) line_end.len else 0;
    return before + dashes.len + boundary_len + dashes.len + line_end.len;
}

/// RFC 9110 §5.6.2: a token is one or more tchar.
fn is_token(text: []const u8) bool {
    for (text) |byte| {
        if (!field.is_tchar(byte)) return false;
    }
    return text.len > 0;
}

const testing = std.testing;

test "decision 177: MultipartWriter exports its types and its five calls alone" {
    try core.public_names.expect(MultipartWriter, &.{
        "Part", "InitError", "WriteError", "init", "part", "finish", "content_type", "body_len",
    });
}

test "RFC 7578 §4.2: part writes the delimiter and the head, and finish the close delimiter" {
    var writer = try MultipartWriter.init("AaB03x");
    var buffer: [256]u8 = undefined;
    try testing.expectEqualStrings(
        "--AaB03x\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\n",
        try writer.part(&buffer, .{ .name = "user" }),
    );
    try testing.expectEqualStrings(
        "\r\n--AaB03x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n" ++
            "Content-Type: text/plain\r\n\r\n",
        try writer.part(&buffer, .{ .name = "file", .filename = "a.txt", .content_type = "text/plain" }),
    );
    try testing.expectEqualStrings(
        "\r\n--AaB03x\r\nContent-Disposition: form-data; name=\"json\"\r\nContent-Type: application/json\r\n\r\n",
        try writer.part(&buffer, .{ .name = "json", .content_type = "application/json" }),
    );
    try testing.expectEqualStrings("\r\n--AaB03x--\r\n", try writer.finish(&buffer));
}

test "RFC 7578 §4.4: a file with no content type is application/octet-stream, and a field has none" {
    var writer = try MultipartWriter.init("b");
    var buffer: [256]u8 = undefined;
    try testing.expectEqualStrings(
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n",
        try writer.part(&buffer, .{ .name = "f", .filename = "" }),
    );
}

test "HTML Standard: part escapes LF, CR and the quote of a name and a file name, and nothing else" {
    var writer = try MultipartWriter.init("b");
    var buffer: [256]u8 = undefined;
    try testing.expectEqualStrings(
        "--b\r\nContent-Disposition: form-data; name=\"a%22b%0D%0Ac\\; é\"; filename=\"%22%0A%0D%25.txt\"\r\n" ++
            "Content-Type: application/octet-stream\r\n\r\n",
        try writer.part(&buffer, .{ .name = "a\"b\r\nc\\; é", .filename = "\"\n\r%25.txt" }),
    );
}

test "RFC 2046 §5.1.1: a body with no part is the close delimiter, with no CRLF before it" {
    const writer = try MultipartWriter.init("b");
    var buffer: [16]u8 = undefined;
    try testing.expectEqualStrings("--b--\r\n", try writer.finish(&buffer));
    try testing.expectEqual(7, writer.body_len(&.{}));
}

test "RFC 2046 §5.1.1: init refuses a boundary outside the syntax" {
    try testing.expectError(error.BoundaryMalformed, MultipartWriter.init(""));
    try testing.expectError(error.BoundaryMalformed, MultipartWriter.init("a\r\nb"));
    try testing.expectError(error.BoundaryMalformed, MultipartWriter.init("space at end "));
    try testing.expectError(error.BoundaryMalformed, MultipartWriter.init(&@as([boundary_len_max + 1]u8, @splat('b'))));
    _ = try MultipartWriter.init(&@as([boundary_len_max]u8, @splat('b')));
}

test "RFC 9110 §5.5: part refuses a content type that is no field value, and writes no part" {
    var writer = try MultipartWriter.init("b");
    var buffer: [256]u8 = undefined;
    for ([_][]const u8{ "text/plain\r\nX-Injected: 1", "a\nb", "a\rb", "a\x00b", " text/plain", "text/plain\t", "a\x7fb" }) |value| {
        try testing.expectError(error.ContentTypeMalformed, writer.part(&buffer, .{ .name = "a", .content_type = value }));
    }
    // No part was written: the next one has no CRLF before its delimiter.
    try testing.expect(std.mem.startsWith(u8, try writer.part(&buffer, .{ .name = "a" }), "--b\r\n"));
}

test "RFC 9110 §8.3.1: content_type quotes a boundary that is no token" {
    var buffer: [128]u8 = undefined;
    const token = try MultipartWriter.init("gc0pJq0M08jU534c0p'+_-.");
    try testing.expectEqualStrings("multipart/form-data; boundary=gc0pJq0M08jU534c0p'+_-.", try token.content_type(&buffer));
    for ([_][]const u8{ "gc0pJq0M:08jU534c0p", "simple boundary", "a(b", "a)b", "a,b", "a/b", "a=b", "a?b" }) |text| {
        const quoted = try MultipartWriter.init(text);
        const value = try quoted.content_type(&buffer);
        try testing.expect(std.mem.startsWith(u8, value, "multipart/form-data; boundary=\""));
        try testing.expect(std.mem.endsWith(u8, value, "\""));
        // The value reads back as the boundary.
        try testing.expectEqualStrings(text, multipart.boundary(value).?);
    }
    try testing.expectEqualStrings("b", multipart.boundary(try (try MultipartWriter.init("b")).content_type(&buffer)).?);
}

test "decision 177: body_len is the bytes that part and finish write, and each part's content" {
    const parts = [_]MultipartWriter.Part{
        .{ .name = "user", .content_len = 5 },
        .{ .name = "a\"b", .filename = "x\r\n.bin", .content_len = 1 << 33 },
        .{ .name = "", .filename = "", .content_type = "text/plain; charset=utf-8" },
        .{ .name = "json", .content_type = "application/json", .content_len = 2 },
    };
    for (0..parts.len + 1) |count| {
        var writer = try MultipartWriter.init("simple boundary");
        var buffer: [256]u8 = undefined;
        var written: u64 = 0;
        for (parts[0..count]) |description| {
            written += (try writer.part(&buffer, description)).len + description.content_len;
        }
        written += (try writer.finish(&buffer)).len;
        try testing.expectEqual(written, writer.body_len(parts[0..count]));
    }
}

test "decision 177: part, finish and content_type refuse a buffer that is a byte short, and write on" {
    const description: MultipartWriter.Part = .{ .name = "a\"", .filename = "b\n", .content_type = "c/d" };
    var buffer: [256]u8 = undefined;
    var whole = try MultipartWriter.init("a b");
    const first_len = (try whole.part(&buffer, description)).len;
    const later_len = (try whole.part(&buffer, description)).len;
    try testing.expectEqual(first_len + line_end.len, later_len);
    for (0..later_len) |len| {
        var writer = try MultipartWriter.init("a b");
        _ = try writer.part(&buffer, .{ .name = "" });
        try testing.expectError(error.NoSpaceLeft, writer.part(buffer[0..len], description));
    }
    const close_bytes = (try whole.finish(&buffer)).len;
    for (0..close_bytes) |len| try testing.expectError(error.NoSpaceLeft, whole.finish(buffer[0..len]));
    const type_len = (try whole.content_type(&buffer)).len;
    for (0..type_len) |len| try testing.expectError(error.NoSpaceLeft, whole.content_type(buffer[0..len]));
    // A refused part was not written: a writer whose first part did not fit writes it as its first.
    var writer = try MultipartWriter.init("a b");
    try testing.expectError(error.NoSpaceLeft, writer.part(buffer[0 .. first_len - 1], description));
    try testing.expectEqual(first_len, (try writer.part(&buffer, description)).len);
}
