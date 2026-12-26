//! The fields that `http.FormReader` fills (decision 180, design §8 step 85): a program's struct,
//! filled by field name, or `http.QueryParameters`, which keeps each pair to read by name. Split
//! off `form_reader.zig`. The root exports none of it.
//!
//! A struct's field is `[]const u8` or `?[]const u8`, as a route's `.query` struct's is. The first
//! pair or part with the field's name fills it, as `QueryParameters.get` returns the first value.
//! The reader drops a later one, and each one that names no field.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");
const QueryParameters = @import("../uri/uri_query.zig").QueryParameters;

const pairs_max = constants.limits.query_parameters_max;

/// Whether `Fields` keeps every pair by name, as `http.QueryParameters`, and not one value for
/// each field of a struct.
pub fn keeps_every_pair(comptime Fields: type) bool {
    return Fields == QueryParameters;
}

/// What the reader holds while it reads: for a struct, one value for each field, null until a
/// pair or a part names it; for `http.QueryParameters`, the pairs themselves.
pub fn Values(comptime Fields: type) type {
    if (keeps_every_pair(Fields)) return QueryParameters;
    check(Fields);
    return [@typeInfo(Fields).@"struct".fields.len]?[]const u8;
}

/// The values of a form of which no pair or part has arrived.
pub fn empty(comptime Fields: type) Values(Fields) {
    if (comptime keeps_every_pair(Fields)) return .{};
    return @splat(null);
}

/// Refuses at compile time a `Fields` whose field is no string (decision 180 ruling 3).
fn check(comptime Fields: type) void {
    const info = @typeInfo(Fields);
    if (info != .@"struct") @compileError("http.FormReader: Fields is a struct or http.QueryParameters (decision 180)");
    for (info.@"struct".fields) |field| {
        if (field.type != []const u8 and field.type != ?[]const u8)
            @compileError("http.FormReader: field '" ++ field.name ++ "' is no []const u8 or ?[]const u8 (decision 180)");
    }
}

/// The bytes of the longest field name of a struct: a name the reader decodes that is longer
/// names no field.
pub fn name_len_max(comptime Fields: type) usize {
    if (comptime keeps_every_pair(Fields)) return 0;
    comptime var longest: usize = 0;
    inline for (@typeInfo(Fields).@"struct".fields) |field| longest = @max(longest, field.name.len);
    return longest;
}

/// The index of the field named `name`, or null when no field has that name.
pub fn index_of(comptime Fields: type, name: []const u8) ?usize {
    comptime assert(!keeps_every_pair(Fields));
    inline for (@typeInfo(Fields).@"struct".fields, 0..) |field, index| {
        if (std.mem.eql(u8, field.name, name)) return index;
    }
    return null;
}

/// Whether the reader takes another pair: a struct keeps any count, and `http.QueryParameters`
/// keeps `query_parameters_max` pairs at most.
pub fn has_space(comptime Fields: type, values: *const Values(Fields)) bool {
    if (comptime !keeps_every_pair(Fields)) return true;
    assert(values.count <= pairs_max);
    return values.count < pairs_max;
}

/// Adds a pair to `http.QueryParameters`, which `has_space` said holds one more.
pub fn add(values: *QueryParameters, name: []const u8, value: []const u8) void {
    assert(values.count < pairs_max);
    values.names[values.count] = name;
    values.values[values.count] = value;
    values.count += 1;
}

/// The struct the values fill: each field's value, or its default, or null for an optional
/// field that no pair or part named. A field with no default that none named is `FieldMissing`.
pub fn fill(comptime Fields: type, values: *const Values(Fields)) error{FieldMissing}!Fields {
    if (comptime keeps_every_pair(Fields)) return values.*;
    var fields: Fields = undefined;
    inline for (@typeInfo(Fields).@"struct".fields, 0..) |field, index| {
        @field(fields, field.name) = try field_of(field, values[index]);
    }
    return fields;
}

fn field_of(comptime field: std.builtin.Type.StructField, found: ?[]const u8) error{FieldMissing}!field.type {
    if (field.type == ?[]const u8) return found;
    if (found) |bytes| return bytes;
    if (field.defaultValue()) |default| return default;
    // RFC 9110 §15.5.1: a form that lacks a field the program requires is the client's error.
    return error.FieldMissing;
}

const testing = std.testing;

const Album = struct {
    name: []const u8,
    public: []const u8 = "no",
    note: ?[]const u8,
};

test "decision 180: a struct's fields fill from their values, a default, or null" {
    try testing.expectEqual(0, index_of(Album, "name").?);
    try testing.expectEqual(2, index_of(Album, "note").?);
    try testing.expectEqual(null, index_of(Album, "nam"));
    try testing.expectEqual(6, name_len_max(Album));
    var values = empty(Album);
    values[0] = "Beach";
    const filled = try fill(Album, &values);
    try testing.expectEqualStrings("Beach", filled.name);
    try testing.expectEqualStrings("no", filled.public);
    try testing.expectEqual(null, filled.note);
    values[0] = null;
    try testing.expectError(error.FieldMissing, fill(Album, &values));
}

test "decision 180: http.QueryParameters keeps every pair, up to query_parameters_max" {
    var values = empty(QueryParameters);
    for (0..pairs_max) |_| {
        try testing.expect(has_space(QueryParameters, &values));
        add(&values, "a", "1");
    }
    try testing.expect(!has_space(QueryParameters, &values));
    const filled = try fill(QueryParameters, &values);
    try testing.expectEqualStrings("1", filled.get("a").?);
    try testing.expect(has_space(Album, &empty(Album)));
}
