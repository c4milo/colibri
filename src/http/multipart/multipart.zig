//! The calls of `multipart/form-data` that belong to no reader and no writer (decision 177, design
//! §8 step 82): the boundary of a request's Content-Type, a boundary made of the program's random
//! bytes, the check of a boundary's syntax, the parameters of a head's line, and the escapes of a
//! part's name and file name. `multipart_reader.zig` and `multipart_writer.zig` hold the two types.
//!
//! The escapes are the WHATWG HTML Standard's, from its `multipart/form-data` encoding algorithm
//! (`docs/rfcs/whatwg/html-multipart-form-data.html`): a browser writes LF as `%0A`, CR as `%0D`
//! and `"` as `%22` in a name and a file name, and escapes nothing else. It sends a "%" as it is,
//! so `unescape` cannot tell an escape from the same three bytes that a user typed.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("../constants.zig");
const field = @import("../field.zig");

/// The media type whose `boundary` parameter `boundary` reads (RFC 7578 §4.1).
pub const media_type = "multipart/form-data";
/// The name of that parameter (RFC 2046 §5.1.1).
pub const boundary_name = "boundary";

/// The hex digits that name one byte.
const hex_digits_per_byte = 2;
/// The random bytes `boundary_from` takes, and the characters of the boundary it returns.
pub const boundary_random_len = 16;
pub const boundary_from_len = boundary_random_len * hex_digits_per_byte;

/// The optional whitespace around a ";" and at the ends of a value (RFC 9110 §5.6.3).
pub const whitespace = " \t";

/// The bytes of one escape of the HTML Standard's algorithm: "%" and two hex digits.
const escape_len = 3;
/// A byte that the algorithm escapes in a name and a file name, and the text it writes for it.
const Escape = struct { byte: u8, text: *const [escape_len]u8 };
const escapes = [_]Escape{
    .{ .byte = '\n', .text = "%0A" },
    .{ .byte = '\r', .text = "%0D" },
    .{ .byte = '"', .text = "%22" },
};

/// The `boundary` parameter of `content_type`, the value of a request's Content-Type, or null
/// when its media type is not `multipart/form-data` or it names no boundary. The type and the
/// subtype match in any case, as a parameter's name does (RFC 9110 §8.3.1). A value that names
/// the parameter twice, or whose parameters do not parse, gives null. The slice is a part of
/// `content_type`, and `MultipartReader.init` checks its syntax.
pub fn boundary(content_type: []const u8) ?[]const u8 {
    const essence_end = std.mem.indexOfScalar(u8, content_type, ';') orelse content_type.len;
    const essence = std.mem.trim(u8, content_type[0..essence_end], whitespace);
    if (!std.ascii.eqlIgnoreCase(essence, media_type)) return null;
    var rest = content_type[essence_end..];
    var found: ?[]const u8 = null;
    // Bounded: each pass reads a parameter of at least one byte of `content_type`.
    for (0..content_type.len) |_| {
        const read = (parameter(rest, .quoted_pair) catch return null) orelse break;
        rest = rest[read.len..];
        if (!std.ascii.eqlIgnoreCase(read.name, boundary_name)) continue;
        if (found != null or read.has_pair) return null;
        found = read.value;
    }
    return found;
}

/// Whether `candidate` is a boundary: 1 to 70 of RFC 2046 §5.1.1's `bchars`, the last of which is
/// no space.
pub fn is_boundary(candidate: []const u8) bool {
    if (candidate.len == 0 or candidate.len > constants.protocol.multipart_boundary_len_max) return false;
    if (candidate[candidate.len - 1] == ' ') return false;
    for (candidate) |byte| {
        if (!is_boundary_char(byte)) return false;
    }
    return true;
}

/// RFC 2046 §5.1.1: `bchars := bcharsnospace / " "`, and `bcharsnospace` is a digit, a letter or
/// one of `'()+_,-./:=?`.
fn is_boundary_char(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "'()+_,-./:=? ", byte) != null;
}

/// A boundary of `boundary_from_len` characters: `random` in lowercase hex. The program draws
/// `random` from its own source, since colibri reads none. RFC 2046 §5.1.1 allows a boundary that
/// is unlikely to occur in the data, with no scan of the data: 16 random bytes occur in a body by
/// chance with a probability of 2^-128 at each offset.
pub fn boundary_from(random: *const [boundary_random_len]u8) [boundary_from_len]u8 {
    return std.fmt.bytesToHex(random.*, .lower);
}

/// One `name=value` of a parameter list, and what its text took.
pub const Parameter = struct {
    name: []const u8,
    /// The value as it was sent: a token, or the bytes between the quotes of a quoted value.
    value: []const u8,
    /// The value was read under `Quoting.quoted_pair` and holds a backslash, so `value` holds a
    /// quoted-pair as it was written.
    has_pair: bool,
    /// The bytes of the text that the parameter took, with the ";" and the whitespace before it.
    len: usize,
};

/// Which quote ends a quoted value.
pub const Quoting = enum {
    /// A field of the message, such as Content-Type: a backslash and the byte after it are a
    /// quoted-pair (RFC 9110 §5.6.4), so the quote after a backslash ends no value.
    quoted_pair,
    /// A part's Content-Disposition, which a browser writes by the HTML Standard's algorithm.
    /// It writes each `"` of a name as `%22` and "must not perform any other escapes". So a
    /// backslash is a byte of the name, and the first quote ends the value.
    first_quote,
};

pub const ParameterError = error{
    /// The text is not `OWS ";" OWS [ name "=" ( token / quoted-string ) ]` (RFC 9110 §5.6.6).
    ParameterMalformed,
};

/// Reads the parameter at the front of `text`, or returns null where only whitespace is left. A
/// ";" that no parameter follows gives a parameter with an empty name, which RFC 9110 §5.6.6
/// allows. `quoting` says which quote ends a quoted value.
pub fn parameter(text: []const u8, quoting: Quoting) ParameterError!?Parameter {
    const start = skip_whitespace(text, 0);
    if (start == text.len) return null;
    // RFC 9110 §5.6.6: a ";" stands before each parameter.
    if (text[start] != ';') return error.ParameterMalformed;
    const name_start = skip_whitespace(text, start + 1);
    const name_end = token_end(text, name_start);
    if (name_end == name_start) {
        // RFC 9110 §5.6.6: after the ";" comes a parameter, another ";" or the end.
        if (name_end < text.len and text[name_end] != ';') return error.ParameterMalformed;
        return .{ .name = "", .value = "", .has_pair = false, .len = name_end };
    }
    // RFC 9110 §5.6.6: parameter = parameter-name "=" parameter-value.
    if (name_end == text.len or text[name_end] != '=') return error.ParameterMalformed;
    const name = text[name_start..name_end];
    const value_start = name_end + 1;
    if (value_start < text.len and text[value_start] == '"') return try quoted(text, name, value_start, quoting);
    const value_end = token_end(text, value_start);
    // RFC 9110 §5.6.2: a token is one or more tchar.
    if (value_end == value_start) return error.ParameterMalformed;
    return .{ .name = name, .value = text[value_start..value_end], .has_pair = false, .len = value_end };
}

/// Reads the quoted value whose opening quote is at `open`. Under `Quoting.quoted_pair` it ends
/// at the first quote that no backslash stands before (RFC 9110 §5.6.4), and under
/// `Quoting.first_quote` at the first quote.
fn quoted(text: []const u8, name: []const u8, open: usize, quoting: Quoting) ParameterError!Parameter {
    assert(text[open] == '"');
    var has_pair = false;
    var escaped = false;
    for (text[open + 1 ..], open + 1..) |byte, index| {
        if (escaped) {
            escaped = false;
        } else if (byte == '\\' and quoting == .quoted_pair) {
            escaped = true;
            has_pair = true;
        } else if (byte == '"') {
            return .{ .name = name, .value = text[open + 1 .. index], .has_pair = has_pair, .len = index + 1 };
        }
    }
    // RFC 9110 §5.6.4: quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE. A value of
    // either quoting ends with a quote.
    return error.ParameterMalformed;
}

/// The index of the first byte at or after `start` that is no space and no tab.
fn skip_whitespace(text: []const u8, start: usize) usize {
    assert(start <= text.len);
    for (text[start..], start..) |byte, index| {
        if (byte != ' ' and byte != '\t') return index;
    }
    return text.len;
}

/// The index of the first byte at or after `start` that is no tchar (RFC 9110 §5.6.2).
fn token_end(text: []const u8, start: usize) usize {
    assert(start <= text.len);
    for (text[start..], start..) |byte, index| {
        if (!field.is_tchar(byte)) return index;
    }
    return text.len;
}

/// The bytes that `write_escaped` writes for `value`.
pub fn escaped_len(value: []const u8) usize {
    var len: usize = value.len;
    for (value) |byte| {
        if (escape_of(byte) != null) len += escape_len - 1;
    }
    return len;
}

/// Writes `value` as the HTML Standard's algorithm writes a name and a file name: LF as `%0A`, CR
/// as `%0D`, `"` as `%22`, and every other byte as it is.
pub fn write_escaped(writer: *core.Writer, value: []const u8) core.Writer.Error!void {
    for (value) |byte| {
        if (escape_of(byte)) |text| {
            try writer.write_bytes(text);
        } else try writer.write_byte(byte);
    }
}

fn escape_of(byte: u8) ?*const [escape_len]u8 {
    for (escapes) |escape| {
        if (escape.byte == byte) return escape.text;
    }
    return null;
}

/// Writes `value` into `buffer` with the three escapes of the HTML Standard's algorithm read back,
/// and returns the bytes written: `%0A` as LF, `%0D` as CR and `%22` as `"`, each as the algorithm
/// writes it, in capitals. Every other byte stays, a "%" among them. A browser escapes no "%", so
/// a `%22` that its user typed reads as a `"` too: the call gives the likely bytes, not the
/// certain ones. `buffer` needs `value.len` bytes at most.
pub fn unescape(value: []const u8, buffer: []u8) core.Writer.Error![]const u8 {
    var writer = core.Writer.init(buffer);
    var rest = value;
    // Bounded: each pass takes one byte of `value`, or the three of an escape.
    for (0..value.len) |_| {
        if (rest.len == 0) break;
        const taken = escaped_at(rest);
        try writer.write_byte(if (taken) |escape| escape.byte else rest[0]);
        rest = rest[if (taken != null) escape_len else 1..];
    }
    assert(rest.len == 0);
    return writer.written();
}

/// The escape whose text stands at the front of `text`, or null.
fn escaped_at(text: []const u8) ?Escape {
    for (escapes) |escape| {
        if (std.mem.startsWith(u8, text, escape.text)) return escape;
    }
    return null;
}

const testing = std.testing;

test "RFC 9110 §8.3.1: boundary reads the parameter of multipart/form-data, in any case, token or quoted" {
    try testing.expectEqualStrings("AaB03x", boundary("multipart/form-data; boundary=AaB03x").?);
    try testing.expectEqualStrings("AaB03x", boundary("Multipart/Form-Data;BOUNDARY=AaB03x").?);
    try testing.expectEqualStrings("gc0pJq0M:08jU534c0p", boundary("multipart/form-data; boundary=\"gc0pJq0M:08jU534c0p\"").?);
    try testing.expectEqualStrings("b", boundary(" multipart/form-data ; charset=utf-8 ;; boundary=b ; x=\"y;boundary=z\"").?);
}

test "RFC 9110 §8.3.1: boundary gives null for another type, no boundary, two boundaries and bad parameters" {
    try testing.expectEqual(null, boundary("multipart/mixed; boundary=b"));
    try testing.expectEqual(null, boundary("application/x-www-form-urlencoded"));
    try testing.expectEqual(null, boundary("multipart/form-data"));
    try testing.expectEqual(null, boundary("multipart/form-data; charset=utf-8"));
    try testing.expectEqual(null, boundary("multipart/form-data; boundary=a; boundary=b"));
    try testing.expectEqual(null, boundary("multipart/form-data; boundary=\"a\\\"b\""));
    try testing.expectEqual(null, boundary("multipart/form-data; boundary=\"open"));
    try testing.expectEqual(null, boundary("multipart/form-data; boundary="));
    try testing.expectEqual(null, boundary("multipart/form-data boundary=b"));
    // A boundary inside another parameter's quoted-string is no parameter.
    try testing.expectEqual(null, boundary("multipart/form-data; x=\"a;boundary=evil\""));
}

test "RFC 2046 §5.1.1: a boundary is 1 to 70 bchars, and its last is no space" {
    try testing.expect(is_boundary("a"));
    try testing.expect(is_boundary("gc0pJq0M:08jU534c0p"));
    try testing.expect(is_boundary("simple boundary"));
    try testing.expect(is_boundary("'()+_,-./:=?"));
    try testing.expect(is_boundary(&@as([constants.protocol.multipart_boundary_len_max]u8, @splat('b'))));
    try testing.expect(!is_boundary(""));
    try testing.expect(!is_boundary(&@as([constants.protocol.multipart_boundary_len_max + 1]u8, @splat('b'))));
    try testing.expect(!is_boundary("ends with space "));
    try testing.expect(!is_boundary("a\"b"));
    try testing.expect(!is_boundary("a;b"));
    try testing.expect(!is_boundary("a\r\nb"));
}

test "decision 177: boundary_from writes 16 bytes as 32 hex characters, which are a boundary" {
    const random = [boundary_random_len]u8{ 0x00, 0x01, 0x7f, 0x80, 0xff, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x9a };
    const made = boundary_from(&random);
    try testing.expectEqualStrings("00017f80ffabcdef102030405060709a", &made);
    try testing.expect(is_boundary(&made));
}

test "RFC 9110 §5.6.6: parameter reads a token and a quoted-string, and says what it took" {
    const first = (try parameter(" ; name=\"a b\"; filename=x", .quoted_pair)).?;
    try testing.expectEqualStrings("name", first.name);
    try testing.expectEqualStrings("a b", first.value);
    try testing.expect(!first.has_pair);
    const second = (try parameter(" ; name=\"a b\"; filename=x"[first.len..], .first_quote)).?;
    try testing.expectEqualStrings("filename", second.name);
    try testing.expectEqualStrings("x", second.value);
    const pair = (try parameter(";n=\"a\\\"b\"", .quoted_pair)).?;
    try testing.expectEqualStrings("a\\\"b", pair.value);
    try testing.expect(pair.has_pair);
    try testing.expectEqual(null, try parameter("  \t", .quoted_pair));
    try testing.expectEqualStrings("", (try parameter(" ; ", .first_quote)).?.name);
}

test "HTML Standard: under first_quote a backslash is a byte, and the first quote ends the value" {
    const text = ";n=\"a\\\"b\"";
    const read = (try parameter(text, .first_quote)).?;
    try testing.expectEqualStrings("a\\", read.value);
    try testing.expect(!read.has_pair);
    // The bytes `b"` are left, and they are no parameter.
    try testing.expectEqualStrings("b\"", text[read.len..]);
    try testing.expectError(error.ParameterMalformed, parameter(text[read.len..], .first_quote));
    try testing.expectEqualStrings("C:\\dir\\", (try parameter("; filename=\"C:\\dir\\\"", .first_quote)).?.value);
    try testing.expectError(error.ParameterMalformed, parameter("; filename=\"C:\\dir\\\"", .quoted_pair));
}

test "RFC 9110 §5.6.6: parameter refuses a missing ;, =, value or closing quote" {
    try testing.expectError(error.ParameterMalformed, parameter("name=a", .quoted_pair));
    try testing.expectError(error.ParameterMalformed, parameter("; name", .quoted_pair));
    try testing.expectError(error.ParameterMalformed, parameter("; name=", .quoted_pair));
    try testing.expectError(error.ParameterMalformed, parameter("; name=\"open", .quoted_pair));
    try testing.expectError(error.ParameterMalformed, parameter("; name=\"open", .first_quote));
    try testing.expectError(error.ParameterMalformed, parameter("; =a", .quoted_pair));
    try testing.expectError(error.ParameterMalformed, parameter("; na me=a", .quoted_pair));
}

test "HTML Standard: a name is written with LF, CR and the quote escaped, and nothing else" {
    var buffer: [64]u8 = undefined;
    var writer = core.Writer.init(&buffer);
    const name = "a\"b\r\nc%22 d;é";
    try write_escaped(&writer, name);
    try testing.expectEqualStrings("a%22b%0D%0Ac%22 d;é", writer.written());
    try testing.expectEqual(writer.written().len, escaped_len(name));
    try testing.expectEqual(0, escaped_len(""));
}

test "HTML Standard: unescape reads the three escapes back, in capitals alone, and keeps a lone %" {
    var buffer: [64]u8 = undefined;
    try testing.expectEqualStrings("a\"b\r\nc", try unescape("a%22b%0D%0Ac", &buffer));
    try testing.expectEqualStrings("%0a%0d%2", try unescape("%0a%0d%2", &buffer));
    try testing.expectEqualStrings("100%", try unescape("100%", &buffer));
    try testing.expectEqualStrings("%41%", try unescape("%41%", &buffer));
    try testing.expectEqualStrings("", try unescape("", &buffer));
    var short: [1]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, unescape("ab", &short));
    try testing.expectEqualStrings("\"", try unescape("%22", &short));
}
