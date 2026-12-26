//! The reader of a form's `application/x-www-form-urlencoded` pairs as their bytes arrive
//! (decision 180, design §8 step 85). Split off `form_reader.zig`. The root exports none of it.
//!
//! It follows the URL Standard's `urlencoded-parsing`, as `QueryParameters.read` does: "&" splits
//! the sequences, the first "=" of a sequence splits its name from its value, "+" is a space, and
//! "%" with two hex digits is the byte they name. A "%" that two hex digits do not follow stays as
//! written. The reader holds the "%" and its first digit until the next byte, so a body split at
//! any byte gives the same pairs.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const form_fields = @import("form_fields.zig");

/// URL Standard `urlencoded-parsing`: the byte between two sequences (step 1), the byte between a
/// name and its value (step 3.2), the byte that stands for a space (step 3.4), and the byte that
/// starts an encoded byte (RFC 3986 §2.1).
const sequence_mark = '&';
const value_mark = '=';
const space_mark = '+';
const percent_mark = '%';
/// The base of a hex digit, and the bytes the reader holds of an encoded byte: "%" and one digit.
const hex_radix = 16;
const held_len_max = 2;

pub const ReadError = error{
    /// A value does not fit the reader's storage.
    NoSpaceLeft,
    /// `http.QueryParameters` holds `query_parameters_max` pairs, and another arrived.
    Full,
};
pub const EndError = error{NoSpaceLeft};

pub fn Pairs(comptime Fields: type) type {
    const name_len_max = form_fields.name_len_max(Fields);
    return struct {
        side: Side = .name,
        /// Whether the sequence holds a byte: an empty one adds no pair (step 3.1).
        started: bool = false,
        /// A "%" and the hex digit after it, which the next byte decides.
        held: [held_len_max]u8 = undefined,
        held_len: std.math.IntFittingRange(0, held_len_max) = 0,
        /// The decoded name of a struct's pair, while it is no longer than the longest field name.
        name: [name_len_max]u8 = undefined,
        name_len: std.math.IntFittingRange(0, name_len_max) = 0,
        name_too_long: bool = false,
        /// Where the pair's name and value begin in the storage, when the reader keeps every pair.
        name_start: usize = 0,
        value_start: usize = 0,
        /// Whether the reader writes the value into the storage, and the field it fills.
        keeps_value: bool = false,
        field_index: usize = 0,

        const Self = @This();

        /// Reads every byte of `input`, writing each value the reader keeps into `writer`.
        pub fn read(pairs: *Self, input: []const u8, writer: *core.Writer, values: *form_fields.Values(Fields)) ReadError!void {
            for (input) |byte| try take(Fields, pairs, byte, writer, values);
        }

        /// Ends the last sequence, once the body ended.
        pub fn end(pairs: *Self, writer: *core.Writer, values: *form_fields.Values(Fields)) EndError!void {
            try end_sequence(Fields, pairs, writer, values);
        }
    };
}

const Side = enum { name, value };

fn take(comptime Fields: type, pairs: *Pairs(Fields), byte: u8, writer: *core.Writer, values: *form_fields.Values(Fields)) ReadError!void {
    if (pairs.held_len > 0 and try take_held(Fields, pairs, byte, writer)) return;
    if (byte == sequence_mark) return end_sequence(Fields, pairs, writer, values);
    if (!pairs.started) try start_sequence(Fields, pairs, writer, values);
    // Step 3.2: the first "=" splits, and a later one is a byte of the value.
    if (byte == value_mark and pairs.side == .name) return start_value(Fields, pairs, writer, values);
    if (byte == percent_mark) {
        pairs.held[0] = byte;
        pairs.held_len = 1;
        return;
    }
    // Step 3.4: "+" is a space.
    try emit(Fields, pairs, if (byte == space_mark) ' ' else byte, writer);
}

/// With a "%" held, whether `byte` was a hex digit, which the reader took. Else the held bytes go
/// out as they were written, and the caller takes `byte` as any other.
fn take_held(comptime Fields: type, pairs: *Pairs(Fields), byte: u8, writer: *core.Writer) EndError!bool {
    assert(pairs.held_len > 0 and pairs.held[0] == percent_mark);
    const digit = std.fmt.charToDigit(byte, hex_radix) catch {
        try flush_held(Fields, pairs, writer);
        return false;
    };
    if (pairs.held_len == 1) {
        pairs.held[1] = byte;
        pairs.held_len = held_len_max;
        return true;
    }
    // RFC 3986 §2.1: "%" and two hex digits name one byte.
    const high = std.fmt.charToDigit(pairs.held[1], hex_radix) catch unreachable;
    pairs.held_len = 0;
    try emit(Fields, pairs, high * hex_radix + digit, writer);
    return true;
}

fn flush_held(comptime Fields: type, pairs: *Pairs(Fields), writer: *core.Writer) EndError!void {
    const held = pairs.held[0..pairs.held_len];
    pairs.held_len = 0;
    for (held) |byte| try emit(Fields, pairs, byte, writer);
}

fn start_sequence(comptime Fields: type, pairs: *Pairs(Fields), writer: *const core.Writer, values: *const form_fields.Values(Fields)) ReadError!void {
    assert(!pairs.started and pairs.side == .name);
    if (!form_fields.has_space(Fields, values)) return error.Full;
    pairs.started = true;
    pairs.name_len = 0;
    pairs.name_too_long = false;
    pairs.name_start = writer.written().len;
}

/// The name ended: the value fills the field it names, if no pair filled it yet.
fn start_value(comptime Fields: type, pairs: *Pairs(Fields), writer: *const core.Writer, values: *const form_fields.Values(Fields)) void {
    assert(pairs.started and pairs.side == .name and pairs.held_len == 0);
    pairs.side = .value;
    pairs.value_start = writer.written().len;
    if (comptime form_fields.keeps_every_pair(Fields)) {
        pairs.keeps_value = true;
        return;
    }
    const index = if (pairs.name_too_long) null else form_fields.index_of(Fields, pairs.name[0..pairs.name_len]);
    pairs.keeps_value = index != null and values[index.?] == null;
    pairs.field_index = index orelse 0;
}

fn end_sequence(comptime Fields: type, pairs: *Pairs(Fields), writer: *core.Writer, values: *form_fields.Values(Fields)) EndError!void {
    if (pairs.held_len > 0) try flush_held(Fields, pairs, writer);
    if (!pairs.started) return;
    // Step 3.3: a sequence with no "=" is a name, and its value is empty.
    if (pairs.side == .name) start_value(Fields, pairs, writer, values);
    if (pairs.keeps_value) keep_value(Fields, pairs, writer, values);
    pairs.* = .{};
}

fn keep_value(comptime Fields: type, pairs: *const Pairs(Fields), writer: *const core.Writer, values: *form_fields.Values(Fields)) void {
    const written = writer.written();
    const value = written[pairs.value_start..];
    if (comptime form_fields.keeps_every_pair(Fields)) {
        form_fields.add(values, written[pairs.name_start..pairs.value_start], value);
    } else {
        values[pairs.field_index] = value;
    }
}

fn emit(comptime Fields: type, pairs: *Pairs(Fields), byte: u8, writer: *core.Writer) EndError!void {
    switch (pairs.side) {
        .name => if (comptime form_fields.keeps_every_pair(Fields)) try writer.write_byte(byte) else add_name_byte(Fields, pairs, byte),
        .value => if (pairs.keeps_value) try writer.write_byte(byte),
    }
}

/// A byte of a struct's name, which the reader compares with the field names. A name longer than
/// the longest of them names no field.
fn add_name_byte(comptime Fields: type, pairs: *Pairs(Fields), byte: u8) void {
    if (pairs.name_len == form_fields.name_len_max(Fields)) {
        pairs.name_too_long = true;
        return;
    }
    pairs.name[pairs.name_len] = byte;
    pairs.name_len += 1;
}
