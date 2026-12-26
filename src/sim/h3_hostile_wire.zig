//! The bytes the peer of the h3 hostile check writes (`h3_hostile_peer.zig`): h3 frames (RFC 9114
//! §7), field sections in QPACK (RFC 9204 §4.5), and QPACK's encoder and decoder instructions
//! (§4.3, §4.4). colibri's own writers serve colibri's own frames, so the driver writes these
//! itself, with colibri's frame header writer and its variable-length integer.
//!
//! Each field section is written out as RFC 9204 codes it, with no Huffman coding. Most are
//! messages RFC 9114 §4.3 allows. A few are not, and each of those says which rule it breaks.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h3 = @import("h3");

const Writer = h3.core.Writer;
const limits = sim.constants.h3_hostile;
const protocol = h3.constants.protocol;
const qpack_protocol = h3.qpack.constants.protocol;

/// The bytes one frame or one instruction of the peer takes at most: a DATA frame of the
/// longest content the driver draws, and its header.
pub const space: usize = limits.data_len_long + protocol.frame_header_len_max;

/// What every DATA frame carries.
pub const content: [limits.data_len_long]u8 = @splat('x');

/// The prefix of a field section that references no dynamic entry: a Required Insert Count of 0
/// and a Base of 0 (RFC 9204 §4.5.1).
const static_prefix = "\x00\x00";

/// The lines of a GET, a POST that declares five bytes, and a HEAD, from RFC 9204 Appendix A's
/// static table: `:method`, `:scheme: https`, `:path: /`, and `:authority` with a literal value.
const get_lines = "\xd1\xd7\xc1\x50\x0bexample.com";
const post_lines = "\xd4\xd7\xc1\x50\x0bexample.com" ++ declared_line;

/// The line that declares content of `limits.data_len_declared` bytes: `content-length: 5`,
/// with its name from the static table (RFC 9110 §8.6).
pub const declared_line = "\x54\x015";
const head_lines = "\xd2\xd7\xc1\x50\x0bexample.com";

/// The requests an honest client sends.
pub const requests = [_][]const u8{
    static_prefix ++ get_lines,
    static_prefix ++ post_lines,
    static_prefix ++ post_lines,
    static_prefix ++ head_lines,
};

/// The lines a request and a response with a dynamic reference carry before it.
pub const dynamic_request_lines = get_lines;
pub const dynamic_response_lines = "\xd9";

/// Requests an honest client does not send: one with no `:path`, which RFC 9114 §4.3.1 calls
/// malformed; one whose field name has an uppercase letter (§4.2); one that declares a
/// content-length that is no number (RFC 9110 §8.6); and a static index past Appendix A's last
/// entry, which RFC 9204 §3.1 makes a QPACK_DECOMPRESSION_FAILED.
pub const requests_hostile = [_][]const u8{
    static_prefix ++ "\xd1\xd7",
    static_prefix ++ get_lines ++ "\x23X-T\x011",
    static_prefix ++ post_lines[0 .. post_lines.len - 1] ++ "x",
    static_prefix ++ "\xff\x40",
};

/// The final responses an honest server sends: 200, 200 with five bytes declared, 204, 304 and
/// 404.
pub const responses = [_][]const u8{
    static_prefix ++ "\xd9",
    static_prefix ++ "\xd9" ++ declared_line,
    static_prefix ++ "\xff\x01",
    static_prefix ++ "\xda",
    static_prefix ++ "\xdb",
};

/// The interim responses: 100 and 103 (RFC 9110 §15.2).
pub const responses_interim = [_][]const u8{
    static_prefix ++ "\xff\x00",
    static_prefix ++ "\xd8",
};

/// Responses an honest server does not send: one with no `:status` (RFC 9114 §4.3.2), one with
/// a request's pseudo-header field (§4.3), and a static index past the table's end.
pub const responses_hostile = [_][]const u8{
    static_prefix ++ "\x23x-t\x011",
    static_prefix ++ "\xd9\xd1",
    static_prefix ++ "\xff\x40",
};

/// A trailer section: one regular line with a literal name (RFC 9114 §4.1).
pub const trailers = static_prefix ++ "\x23x-t\x011";

/// A trailer section an honest peer does not send: it carries a pseudo-header field (§4.3).
pub const trailers_hostile = static_prefix ++ "\xd9";

/// The name and the value of each entry the peer's QPACK encoder inserts (RFC 9204 §4.3.3).
const insert_name = "x-p";
const insert_value = "peer";

/// The entries a dynamic table of `limits.table_capacity` bytes holds at most (RFC 9204
/// §4.5.1.1's MaxEntries).
const max_entries: u64 = limits.table_capacity / qpack_protocol.entry_overhead_len;

/// The bit that says another byte of a prefixed integer follows, and what each such byte
/// carries (RFC 7541 §5.1).
const continuation_flag: u8 = 0x80;
const continuation_base: u64 = 0x80;

/// The bytes a 64-bit prefixed integer takes after its prefix, at most.
const continuation_bytes_max: usize = 10;

/// Writes a frame of `frame_type` with `payload` (RFC 9114 §7.1).
pub fn frame(writer: *Writer, frame_type: u64, payload: []const u8) void {
    header(writer, frame_type, payload.len);
    writer.write_bytes(payload) catch unreachable;
}

/// Writes a frame's header, which states `length` whatever follows it.
pub fn header(writer: *Writer, frame_type: u64, length: u64) void {
    // `space` holds the longest frame the driver draws.
    h3.frame.write_header(writer, frame_type, length) catch unreachable;
}

/// Writes a variable-length integer (RFC 9000 §16).
pub fn varint(writer: *Writer, value: u64) void {
    h3.wire.varint.encode(writer, value) catch unreachable;
}

/// Writes a frame whose payload is one variable-length integer: GOAWAY, MAX_PUSH_ID or
/// CANCEL_PUSH (RFC 9114 §7.2.3, §7.2.6, §7.2.7).
pub fn single(writer: *Writer, frame_type: u64, value: u64) void {
    header(writer, frame_type, h3.wire.varint.encoded_len_minimal(value));
    varint(writer, value);
}

/// Writes a prefixed integer after the bits of `pattern` (RFC 7541 §5.1, which RFC 9204 §4.1.1
/// takes).
pub fn prefixed(writer: *Writer, pattern: u8, prefix_bits: u4, value: u64) void {
    const prefix_max: u64 = (@as(u64, 1) << prefix_bits) - 1;
    if (value < prefix_max) return writer.write_byte(pattern | @as(u8, @intCast(value))) catch unreachable;
    writer.write_byte(pattern | @as(u8, @intCast(prefix_max))) catch unreachable;
    var rest = value - prefix_max;
    for (0..continuation_bytes_max) |_| {
        if (rest < continuation_base) break;
        writer.write_byte(@as(u8, @intCast(rest % continuation_base)) | continuation_flag) catch unreachable;
        rest /= continuation_base;
    }
    writer.write_byte(@intCast(rest)) catch unreachable;
}

/// Writes a string literal with no Huffman coding (RFC 9204 §4.1.2) after the bits of `pattern`.
fn string(writer: *Writer, pattern: u8, prefix_bits: u4, text: []const u8) void {
    prefixed(writer, pattern, prefix_bits, text.len);
    writer.write_bytes(text) catch unreachable;
}

/// Writes a field section of `lines` whose last line is the dynamic entry inserted before the
/// `required`th insert: the prefix states a Required Insert Count of `required` and a Base
/// equal to it (RFC 9204 §4.5.1), and the line is the entry at relative index 0 (§4.5.2).
pub fn dynamic_section(writer: *Writer, lines: []const u8, required: u64) void {
    assert(required > 0);
    // §4.5.1.1: the count goes out modulo twice MaxEntries, plus one.
    const encoded = required % (max_entries + max_entries) + 1;
    prefixed(writer, 0, qpack_protocol.required_insert_count_prefix_bits, encoded);
    prefixed(writer, 0, qpack_protocol.delta_base_prefix_bits, 0);
    writer.write_bytes(lines) catch unreachable;
    prefixed(writer, qpack_protocol.indexed_pattern, qpack_protocol.indexed_prefix_bits, 0);
}

/// Writes a Set Dynamic Table Capacity instruction (RFC 9204 §4.3.1).
pub fn set_capacity(writer: *Writer, capacity: u64) void {
    prefixed(writer, qpack_protocol.set_capacity_pattern, qpack_protocol.set_capacity_prefix_bits, capacity);
}

/// Writes an Insert with Literal Name instruction (RFC 9204 §4.3.3).
pub fn insert(writer: *Writer) void {
    string(writer, qpack_protocol.insert_literal_pattern, qpack_protocol.insert_literal_name_prefix_bits - 1, insert_name);
    string(writer, 0, qpack_protocol.value_prefix_bits - 1, insert_value);
}

/// Writes an Insert with Name Reference instruction that names dynamic entry `index`, counted
/// back from the latest (RFC 9204 §4.3.2).
pub fn insert_named(writer: *Writer, index: u64) void {
    prefixed(writer, qpack_protocol.insert_name_reference_pattern, qpack_protocol.insert_name_reference_prefix_bits, index);
    string(writer, 0, qpack_protocol.value_prefix_bits - 1, insert_value);
}

/// Writes a Duplicate instruction for dynamic entry `index`, counted back from the latest (RFC
/// 9204 §4.3.4).
pub fn duplicate(writer: *Writer, index: u64) void {
    prefixed(writer, qpack_protocol.duplicate_pattern, qpack_protocol.duplicate_prefix_bits, index);
}

/// Writes a Section Acknowledgment for stream `id` (RFC 9204 §4.4.1).
pub fn section_acknowledgment(writer: *Writer, id: u64) void {
    prefixed(writer, qpack_protocol.section_acknowledgment_pattern, qpack_protocol.section_acknowledgment_prefix_bits, id);
}

/// Writes a Stream Cancellation for stream `id` (RFC 9204 §4.4.2).
pub fn stream_cancellation(writer: *Writer, id: u64) void {
    prefixed(writer, qpack_protocol.stream_cancellation_pattern, qpack_protocol.stream_cancellation_prefix_bits, id);
}

/// Writes an Insert Count Increment of `increment` (RFC 9204 §4.4.3).
pub fn insert_count_increment(writer: *Writer, increment: u64) void {
    prefixed(writer, qpack_protocol.insert_count_increment_pattern, qpack_protocol.insert_count_increment_prefix_bits, increment);
}

/// The bytes one inserted entry takes of the table's capacity (RFC 9204 §3.2.1).
pub const insert_size: u64 = insert_name.len + insert_value.len + qpack_protocol.entry_overhead_len;

const testing = std.testing;

test "RFC 7541 §5.1: a prefixed integer takes one byte under its prefix's limit, and more at it" {
    var bytes: [space]u8 = undefined;
    var writer = Writer.init(&bytes);
    // Appendix C.1's three examples: 10 and 1337 in a 5-bit prefix, and 42 in 8 bits.
    prefixed(&writer, 0, 5, 10);
    prefixed(&writer, 0, 5, 1337);
    prefixed(&writer, 0, 8, 42);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x1f, 0x9a, 0x0a, 0x2a }, writer.written());
}

test "RFC 9204 §4.5: each field section the peer sends decodes to the message its name says" {
    for (requests ++ responses ++ responses_interim) |section| {
        var decoder: h3.qpack.Decoder = undefined;
        decoder.init(.{});
        var lines: h3.http.FieldSection = undefined;
        lines.init();
        var strings_storage: [space]u8 = undefined;
        var strings = Writer.init(&strings_storage);
        var reader = h3.core.Reader.init(section);
        try testing.expectEqual(.decoded, try decoder.read_section(0, &reader, &strings, &lines));
        try testing.expect(lines.len() > 0);
    }
}
