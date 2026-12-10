//! The check that a hostile check's driver makes each public call of the type it drives
//! (decision 187, design §8 step 114). A hostile check finds a halt only behind a call that its
//! driver makes. So a public function that is added to the type fails this check until the
//! driver calls it, or the check's list of calls left out names it with the reason.
//!
//! The check reads the driver's source files as text, and takes `.name(` as a call of `name`.
//! So it shows that a call is written, and not that a seed reaches it: each check's census
//! shows that. A short name, such as `init`, matches a call of another type too.
const std = @import("std");

/// The names of the public declarations of `T`, a struct.
fn names(comptime T: type) [@typeInfo(T).@"struct".decls.len][]const u8 {
    const declared = @typeInfo(T).@"struct".decls;
    var held: [declared.len][]const u8 = undefined;
    inline for (declared, &held) |declaration, *name| name.* = declaration.name;
    return held;
}

/// A public function of the type that the driver does not call, and why.
pub const LeftOut = struct {
    name: []const u8,
    why: []const u8,
};

/// Fails unless each public function of `T` is called in one of `sources`, or named in
/// `left_out`. It also fails for an entry of `left_out` that is no public function of `T`, or
/// that a source calls. It prints each name that fails.
pub fn expect(comptime T: type, sources: []const []const u8, left_out: []const LeftOut) !void {
    if (wrong(T, sources, left_out, true) > 0) return error.TestExpectedEqual;
}

/// How many names fail. With `report`, it prints each one.
fn wrong(comptime T: type, sources: []const []const u8, left_out: []const LeftOut, report: bool) usize {
    var count: usize = 0;
    inline for (comptime names(T)) |name| {
        if (comptime is_function(T, name)) {
            const left = find(left_out, name) != null;
            const made = called(sources, name);
            if (!made and !left) count += note(report, "public function the driver does not call", name);
            if (made and left) count += note(report, "left out, and the driver calls it", name);
        }
    }
    for (left_out) |entry| {
        std.debug.assert(entry.why.len > 0);
        if (!has_function(T, entry.name)) count += note(report, "left out, and no public function", entry.name);
    }
    return count;
}

fn note(report: bool, what: []const u8, name: []const u8) usize {
    if (report) std.debug.print("{s}: {s}\n", .{ what, name });
    return 1;
}

/// Whether `T.name` is a function that a program calls with values: a function that returns a
/// type, such as `SendScratch`, names a type.
fn is_function(comptime T: type, comptime name: []const u8) bool {
    return switch (@typeInfo(@TypeOf(@field(T, name)))) {
        .@"fn" => |function| function.return_type != type,
        else => false,
    };
}

fn has_function(comptime T: type, name: []const u8) bool {
    inline for (comptime names(T)) |declared| {
        if (comptime is_function(T, declared)) {
            if (std.mem.eql(u8, declared, name)) return true;
        }
    }
    return false;
}

fn find(left_out: []const LeftOut, name: []const u8) ?*const LeftOut {
    for (left_out) |*entry| {
        if (std.mem.eql(u8, entry.name, name)) return entry;
    }
    return null;
}

/// Whether one of `sources` holds `.name(`.
fn called(sources: []const []const u8, name: []const u8) bool {
    for (sources) |source| {
        var from: usize = 0;
        // Bounded: each pass moves `from` past one place that holds the name.
        for (0..source.len) |_| {
            const at = std.mem.indexOfPos(u8, source, from, name) orelse break;
            const end = at + name.len;
            if (at > 0 and source[at - 1] == '.' and end < source.len and source[end] == '(') return true;
            from = end;
        }
    }
    return false;
}

const Sample = struct {
    pub const limit: u32 = 1;
    pub fn made(_: *Sample) void {}
    pub fn unmade(_: *Sample) void {}
};

test "decision 187: a public function that no source calls and no entry names fails" {
    const sources = [_][]const u8{"sample.made();"};
    try std.testing.expectEqual(1, wrong(Sample, &sources, &.{}, false));
    try expect(Sample, &sources, &.{.{ .name = "unmade", .why = "a test" }});
}

test "decision 187: an entry that names a call the driver makes, or no function, fails" {
    // `remade()` and `unmade ()` are no call of `made` or `unmade`.
    const sources = [_][]const u8{"sample.made(); remade(); sample.unmade ();"};
    const both = [_]LeftOut{ .{ .name = "unmade", .why = "a test" }, .{ .name = "made", .why = "a test" } };
    try std.testing.expectEqual(1, wrong(Sample, &sources, &both, false));
    const constant = [_]LeftOut{ .{ .name = "unmade", .why = "a test" }, .{ .name = "limit", .why = "a test" } };
    try std.testing.expectEqual(1, wrong(Sample, &sources, &constant, false));
}
