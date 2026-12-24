//! The values the RFCs fix for http, which no one may change.
//! Decision 137 groups them, and `constants.zig` exports this file as `protocol`.
const std = @import("std");
const assert = std.debug.assert;

/// The lowest and highest valid status codes. RFC 9110 §15 states that all valid status codes are
/// within 100 to 599 inclusive, and that values outside that range are invalid.
pub const status_code_min: u16 = 100;
pub const status_code_max: u16 = 599;

/// Bytes in a status code written as text: RFC 9110 §15 makes it a three-digit integer.
pub const status_digits_len: u8 = 3;

/// The base the status digits are written in: DIGIT is a decimal digit (RFC 5234 Appendix B.1).
pub const status_digit_radix: u16 = 10;

/// The base a Content-Length value is written in: `Content-Length = 1*DIGIT` (RFC 9110 §8.6), and
/// DIGIT is a decimal digit (RFC 5234 Appendix B.1). It is the base of the status digits too.
pub const content_length_radix: u64 = status_digit_radix;

/// The step between status classes: the first digit is the class (RFC 9110 §15).
pub const status_class_size: u16 = 100;

/// The most characters of a multipart boundary. RFC 2046 §5.1.1: boundary delimiters "must be no
/// longer than 70 characters, not counting the two leading hyphens".
pub const multipart_boundary_len_max: usize = 70;

/// What stands before the boundary in a delimiter: the CRLF that RFC 2046 §5.1.1 attaches to the
/// delimiter's line, and the two hyphens of `dash-boundary`.
pub const multipart_delimiter_prefix = "\r\n--";

/// The bytes of the longest delimiter: its prefix and a boundary of the most characters.
pub const multipart_delimiter_len_max: usize = multipart_delimiter_prefix.len + multipart_boundary_len_max;

/// The scheme of an https URI, and the port of one that names none (RFC 9110 §4.2.2).
pub const https_scheme = "https";
pub const https_port: u16 = 443;

/// The base of a port's digits: `port = *DIGIT` (RFC 3986 §3.2.3).
pub const port_radix: u8 = 10;

/// The most characters of a host's name in text. RFC 1035 §2.3.4 gives a name 255 bytes on the wire,
/// where each label has a length byte and the root's is one more, so its text has 253.
pub const host_name_len_max: usize = 253;

comptime {
    assert(status_code_min / status_class_size == 1);
    assert(status_code_max / status_class_size == 5);
    assert(std.math.pow(u16, status_digit_radix, status_digits_len - 1) == status_code_min);
}

test "the status range spans exactly five classes" {
    try std.testing.expectEqual(5, (status_code_max + 1 - status_code_min) / status_class_size);
}
