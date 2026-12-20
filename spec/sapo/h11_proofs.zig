//! sapo's proofs of `h11.message.Scanner`, which finds where one head ends (RFC 9112 §2.1), on
//! each input of up to `input_len_max` bytes (decision 197). CBMC checks each proof for every
//! value of its inputs. Each safety check that a proof reaches is a property too: an overflow, an
//! index out of bounds and each assertion of `h11`.
const sapo = @import("sapo");
const h11 = @import("h11");
const Scanner = h11.message.Scanner;

/// The longest input: 16 bytes hold a start line, a field line and the empty line. Each byte more
/// makes the formula larger.
const input_len_max = 16;

/// The scanner's loop takes at least one byte a pass. CBMC unwinds one pass more, to check that
/// none is left.
const unwind = input_len_max + 1;

/// The memory of one run of CBMC, in MiB. The proof peaked at 381 MiB on 2026-12-20.
const memory_mib = 1024;

/// The bytes that end the last field line and the head: two CRLF (RFC 9112 §2.1).
const head_end = "\r\n\r\n";

/// A stand-in for the private `line_content_len` of `message/message_scan.zig`: any count of
/// bytes at most the input's length and at most `cap`. The real function gives one of these
/// counts, so a property that holds for each of them holds for the scanner. Its loops then take
/// no part in the proof, and the scanner's loop alone sets the size of the formula.
fn line_content_len_any(octets: []const u8, cap: usize) u32 {
    const len = sapo.any(u32);
    sapo.assume(len <= octets.len and len <= cap);
    return len;
}

/// Any input of up to `input_len_max` bytes.
fn any_input(storage: *[input_len_max]u8) []const u8 {
    return sapo.any_slice(u8, storage);
}

pub const proof_a_request_head_ends_at_an_empty_line_options: sapo.Options = .{
    .unwind = unwind,
    .memory_mib = memory_mib,
    .stubs = &.{sapo.stub_private("message.message_scan.line_content_len", line_content_len_any)},
};
/// The scanner reads only its input, and a head that it finds ends with two CRLF in that input.
pub fn proof_a_request_head_ends_at_an_empty_line() void {
    var storage: [input_len_max]u8 = undefined;
    const input = any_input(&storage);
    var scanner: Scanner = .{};
    const found = scanner.scan(.request, input) catch return;
    sapo.assert(scanner.scanned <= input.len, "the scanner reads only its input");
    const span = found orelse return;
    sapo.assert(span.start < span.end and span.end <= input.len, "the head lies in the input");
    sapo.assert(span.end >= head_end.len, "the head holds its end");
    for (input[span.end - head_end.len .. span.end], head_end) |octet, expected| {
        sapo.assert(octet == expected, "the head ends with two CRLF");
    }
}
