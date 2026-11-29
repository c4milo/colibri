//! The head of one part of a `multipart/form-data` body: its Content-Disposition, Content-Type
//! and Content-Transfer-Encoding lines (RFC 7578 §4.2, §4.4 and §4.7). `MultipartReader` passes
//! `read` a head once every byte of it arrived, and reports the `Part` that `read` returns.
//!
//! Each slice of a `Part` is a part of the head, as it was sent. `read` copies no byte, so it
//! decodes none: a name keeps the escapes of the HTML Standard, which `multipart.unescape` reads.
//!
//! A quoted value of a Content-Disposition ends at its first quote. The HTML Standard's
//! `multipart/form-data` encoding algorithm (`docs/rfcs/whatwg/html-multipart-form-data.html`)
//! writes each `"` of a name and a file name as `%22`, and "must not perform any other escapes".
//! So a backslash is a byte of the name, and no quoted-pair. A sender that writes a quote as
//! `\"`, as RFC 2183's quoted-string allows, is refused: bytes follow the quote that ended the
//! value.
const std = @import("std");
const assert = std.debug.assert;
const field = @import("../field.zig");
const multipart = @import("multipart.zig");

/// What one part's head says.
pub const Part = struct {
    /// The `name` parameter of the part's Content-Disposition: the form field's name.
    name: []const u8,
    /// The `filename` parameter, or null when the part names no file. It is the sender's choice
    /// of bytes: a program checks one before it uses it as a path (RFC 7578 §4.2).
    filename: ?[]const u8 = null,
    /// The value of the part's Content-Type, with its parameters, or null when the part has
    /// none. RFC 7578 §4.4 gives such a part the type `text/plain`.
    content_type: ?[]const u8 = null,
};

pub const Error = error{
    /// A line of the head is no `name: value`, holds a bare CR or LF, repeats a line or a
    /// parameter that the reader reports, or holds parameters that do not parse.
    HeadMalformed,
    /// The head has no Content-Disposition whose type is `form-data` (RFC 7578 §4.2).
    DispositionMissing,
    /// The Content-Disposition has no `name` parameter (RFC 7578 §4.2).
    NameMissing,
    /// The part's Content-Transfer-Encoding is not `7bit`, `8bit` or `binary`, so its content
    /// is coded (RFC 7578 §4.7).
    TransferEncodingUnsupported,
};

/// The end of each line of a head, and of a delimiter's line (RFC 2046 §5.1.1).
pub const line_end = "\r\n";

/// The disposition type of a form's part (RFC 7578 §4.2).
const disposition_type_form = "form-data";
/// The three codings that leave a part's content as its bytes (RFC 7578 §4.7).
const identity_codings = [_][]const u8{ "7bit", "8bit", "binary" };

/// Reads `lines`, the lines of one head, each with its CRLF and without the blank line.
pub fn read(lines: []const u8) Error!Part {
    assert(std.mem.endsWith(u8, lines, line_end));
    var part: Part = .{ .name = "" };
    var seen: Seen = .{};
    var rest = lines;
    // Bounded: each pass takes one line of `lines`, which is 2 bytes at least.
    for (0..lines.len) |_| {
        if (rest.len == 0) break;
        const end = std.mem.indexOf(u8, rest, line_end).?;
        try read_line(&part, &seen, rest[0..end]);
        rest = rest[end + line_end.len ..];
    }
    assert(rest.len == 0);
    // RFC 7578 §4.2: each part must hold a Content-Disposition whose type is "form-data".
    if (!seen.disposition) return error.DispositionMissing;
    // RFC 7578 §4.2: that Content-Disposition must also hold a "name" parameter.
    if (!seen.name) return error.NameMissing;
    return part;
}

/// The lines and the parameters that `read` found so far. A second one of each is refused.
const Seen = struct { disposition: bool = false, name: bool = false };

fn read_line(part: *Part, seen: *Seen, line: []const u8) Error!void {
    // RFC 2046 §5.1.1: a head's line ends with a CRLF. A CR or an LF alone ends no line, and
    // a reader that took one for a line end would read other fields than this reader.
    if (std.mem.indexOfAny(u8, line, line_end) != null) return error.HeadMalformed;
    // RFC 2046 §5.1.1: the head of a body part is header fields, each a name and a ":".
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.HeadMalformed;
    const name = line[0..colon];
    // RFC 9110 §5.1: colibri requires the name to be a token, as a field name of the message
    // is. So a line that starts with whitespace, which RFC 9110 §5.2 calls obs-fold, is
    // refused, and so is `Content-Disposition :` with whitespace before the ":".
    if (!is_token(name)) return error.HeadMalformed;
    const value = std.mem.trim(u8, line[colon + 1 ..], multipart.whitespace);
    if (std.ascii.eqlIgnoreCase(name, "content-disposition")) return read_disposition(part, seen, value);
    if (std.ascii.eqlIgnoreCase(name, "content-type")) return read_content_type(part, value);
    if (std.ascii.eqlIgnoreCase(name, "content-transfer-encoding")) return check_transfer_encoding(value);
    // RFC 7578 §4.8: every other header field of a part is ignored.
}

fn is_token(name: []const u8) bool {
    for (name) |byte| {
        if (!field.is_tchar(byte)) return false;
    }
    return name.len > 0;
}

/// Reads `disposition-type *(";" disposition-parm)` (RFC 2183 §2).
fn read_disposition(part: *Part, seen: *Seen, value: []const u8) Error!void {
    // RFC 7578 §4.2: a part holds one Content-Disposition. A second one gives the part a
    // second name, and two readers may each report another.
    if (seen.disposition) return error.HeadMalformed;
    const type_end = std.mem.indexOfScalar(u8, value, ';') orelse value.len;
    const disposition_type = std.mem.trim(u8, value[0..type_end], multipart.whitespace);
    // RFC 7578 §4.2: the disposition type is "form-data". RFC 2183 §2: its case does not count.
    if (!std.ascii.eqlIgnoreCase(disposition_type, disposition_type_form)) return error.DispositionMissing;
    seen.disposition = true;
    var rest = value[type_end..];
    // Bounded: each pass reads a parameter of one byte of `value` at least.
    for (0..value.len) |_| {
        // RFC 2183 §2: each parameter is ";" and `attribute "=" value`, a token or a quoted
        // value, which ends at its first quote (decision 177).
        const parameter = (multipart.parameter(rest, .first_quote) catch return error.HeadMalformed) orelse break;
        rest = rest[parameter.len..];
        try keep_parameter(part, seen, parameter);
    }
}

fn keep_parameter(part: *Part, seen: *Seen, parameter: multipart.Parameter) Error!void {
    if (std.ascii.eqlIgnoreCase(parameter.name, "name")) {
        // RFC 7578 §4.2: the "name" parameter is the field's one name. Two of them leave the
        // choice to each reader.
        if (seen.name) return error.HeadMalformed;
        seen.name = true;
        part.name = parameter.value;
    } else if (std.ascii.eqlIgnoreCase(parameter.name, "filename")) {
        // RFC 7578 §4.2: the "filename" parameter is the file's one name, as "name" is.
        if (part.filename != null) return error.HeadMalformed;
        part.filename = parameter.value;
    }
    // RFC 2183 §2.8: every other parameter is ignored. `filename*` is one of them: RFC 7578
    // §4.2 says a sender must not use it.
}

fn read_content_type(part: *Part, value: []const u8) Error!void {
    // RFC 7578 §4.4: a part may hold a Content-Type, one. A second one leaves the part's type
    // to each reader's choice.
    if (part.content_type != null) return error.HeadMalformed;
    part.content_type = value;
}

fn check_transfer_encoding(value: []const u8) Error!void {
    for (identity_codings) |coding| {
        if (std.ascii.eqlIgnoreCase(value, coding)) return;
    }
    // RFC 7578 §4.7: the field is deprecated over HTTP. A part in base64 or quoted-printable
    // would be handed on as if its coded bytes were the field's value.
    return error.TransferEncodingUnsupported;
}

const testing = std.testing;

test "RFC 7578 §4.2: read gives the name, the file name and the content type as they were sent" {
    const field_part = try read("Content-Disposition: form-data; name=\"user\"\r\n");
    try testing.expectEqualStrings("user", field_part.name);
    try testing.expectEqual(null, field_part.filename);
    try testing.expectEqual(null, field_part.content_type);

    const file_part = try read("content-disposition:FORM-DATA ; Name=\"file\" ;FileName=\"a b%22.txt\"; x=y\r\n" ++
        "X-Other: ignored\r\nContent-Type:  text/plain; charset=utf-8 \r\ncontent-transfer-encoding: BINARY\r\n");
    try testing.expectEqualStrings("file", file_part.name);
    try testing.expectEqualStrings("a b%22.txt", file_part.filename.?);
    try testing.expectEqualStrings("text/plain; charset=utf-8", file_part.content_type.?);

    const token_part = try read("Content-Disposition: form-data; name=n; filename=\"\"; filename*=UTF-8''%e2%82%ac\r\n");
    try testing.expectEqualStrings("n", token_part.name);
    try testing.expectEqualStrings("", token_part.filename.?);
    // A backslash is a byte of a name, and the first quote ends the value.
    const backslash_part = try read("Content-Disposition: form-data; name=\"a\\\"; filename=\"C:\\dir\\b\\\"\r\n");
    try testing.expectEqualStrings("a\\", backslash_part.name);
    try testing.expectEqualStrings("C:\\dir\\b\\", backslash_part.filename.?);
    // An empty name is a name.
    try testing.expectEqualStrings("", (try read("Content-Disposition: form-data; name=\"\"\r\n")).name);
}

test "RFC 7578 §4.2: read refuses a head with no form-data disposition, and one with no name" {
    try testing.expectError(error.DispositionMissing, read("Content-Type: text/plain\r\n"));
    try testing.expectError(error.DispositionMissing, read("Content-Disposition: attachment; name=\"a\"\r\n"));
    try testing.expectError(error.DispositionMissing, read("Content-Disposition: form-datas; name=\"a\"\r\n"));
    try testing.expectError(error.DispositionMissing, read("Content-Disposition:\r\n"));
    try testing.expectError(error.NameMissing, read("Content-Disposition: form-data\r\n"));
    try testing.expectError(error.NameMissing, read("Content-Disposition: form-data; filename=\"a\"\r\n"));
    try testing.expectError(error.NameMissing, read("Content-Disposition: form-data; names=\"a\"\r\n"));
}

test "RFC 7578 §4.7: read refuses a coded part, and takes the three codings that change no byte" {
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\n";
    for (identity_codings) |coding| {
        var line: [128]u8 = undefined;
        const text = try std.fmt.bufPrint(&line, "{s}Content-Transfer-Encoding: {s}\r\n", .{ disposition, coding });
        _ = try read(text);
    }
    try testing.expectError(error.TransferEncodingUnsupported, read(disposition ++ "Content-Transfer-Encoding: base64\r\n"));
    try testing.expectError(error.TransferEncodingUnsupported, read(disposition ++ "Content-Transfer-Encoding: quoted-printable\r\n"));
    try testing.expectError(error.TransferEncodingUnsupported, read(disposition ++ "Content-Transfer-Encoding:\r\n"));
    try testing.expectError(error.TransferEncodingUnsupported, read("content-transfer-encoding: 7bits\r\n" ++ disposition));
}

test "RFC 2046 §5.1.1: read refuses a line that is no field, a bare CR or LF, and a folded line" {
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\n";
    try testing.expectError(error.HeadMalformed, read(disposition ++ "no colon\r\n"));
    try testing.expectError(error.HeadMalformed, read(disposition ++ ": no name\r\n"));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition : form-data; name=\"a\"\r\n"));
    try testing.expectError(error.HeadMalformed, read(disposition ++ " folded: line\r\n"));
    try testing.expectError(error.HeadMalformed, read(disposition ++ "\tfolded: line\r\n"));
    try testing.expectError(error.HeadMalformed, read("X: a\nContent-Disposition: form-data; name=\"a\"\r\n"));
    try testing.expectError(error.HeadMalformed, read("X: a\rContent-Disposition: form-data; name=\"a\"\r\n"));
    try testing.expectError(error.HeadMalformed, read(disposition ++ "X: a\n\r\n"));
}

test "RFC 7578 §4.2: read refuses a second disposition, name, file name or content type" {
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\n";
    try testing.expectError(error.HeadMalformed, read(disposition ++ disposition));
    // A second disposition that names nothing is refused too, before and after the first.
    try testing.expectError(error.HeadMalformed, read(disposition ++ "content-disposition: form-data\r\n"));
    try testing.expectError(error.HeadMalformed, read("content-disposition: form-data\r\n" ++ disposition));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=\"a\"; name=\"b\"\r\n"));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=\"a\"; filename=\"b\"; FILENAME=\"c\"\r\n"));
    try testing.expectError(error.HeadMalformed, read(disposition ++ "Content-Type: a/b\r\ncontent-type: c/d\r\n"));
}

test "RFC 2183 §2: read refuses parameters that do not parse" {
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name\r\n"));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=\"open\r\n"));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=a b\r\n"));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=\"a\"x\r\n"));
    // A quote written as a quoted-pair ends the value, and the bytes after it are no parameter.
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=\"a\\\"b\"\r\n"));
    try testing.expectError(error.HeadMalformed, read("Content-Disposition: form-data; name=\"a\"; filename=\"b\\\"\"\r\n"));
}
