//! halt-site: each library file holds as many halt sites as `halt_site_baseline.zig` records for
//! it (invariant 24, decision 187).
//!
//! A halt site is a place where the program stops when a value is not what the code expects, and
//! that the word `assert` does not mark. Assertions stay on in production, so each one a peer or a
//! program's order of calls can make false is a way to stop the process. Six such halts were
//! fixed on 2026-12-09, and three of them were halt sites.
//!
//! Over every `.zig` file under `src/`, but for the simulator, `src/testing/`, the corpus and the
//! test files, the rule counts, outside `test` blocks:
//!
//! 1. `unreachable`, which `catch unreachable`, `orelse unreachable` and `else => unreachable` hold;
//! 2. `.?`, which halts when the optional is null.
//!
//! A file whose count differs from its entry in the baseline is a finding, and a file with no
//! entry has a baseline of 0. So a new halt site changes the baseline in the commit that adds it,
//! and that commit says why the site cannot fail: which check above it, or which value colibri
//! computed, makes it hold. A site that a peer's bytes or a program's calls can reach is an error
//! path instead. A count that falls is a finding too, so the baseline stays exact.
//!
//! What the rule cannot see. It counts a file and not a function, so one site removed and another
//! added in one file leave the count as it was. It does not count `assert`, which every function
//! holds by rule, and it cannot see an access of a union's field, which halts on another tag: the
//! hostile check of the simulator (design §8 step 105) covers both. A function that only tests
//! call is counted when it stands outside a `test` block. An entry of a file that left the tree
//! stays until a person removes it.
//!
//! To write the baseline again, empty its table and run `zig build lint`: each finding names a
//! file and its count.
//!
//! This rule is colibri's own, written against pepegrillo's readers (decision 36).

const std = @import("std");
const Ast = std.zig.Ast;
const Node = Ast.Node;
const pepegrillo = @import("pepegrillo");
const lint = pepegrillo.lint;
const ast = lint.ast;
const report = lint.report;
const Scope = lint.Scope;
const baseline = @import("halt_site_baseline.zig");

pub const name = "halt-site";

/// The files the rule reads: the library's, and no check's or test's.
pub const scope: Scope = .{
    .extensions = &.{lint.paths.zig_extension},
    .include_directories = &.{"src"},
    .exclude_directories = &.{ "src/sim", "src/testing", "src/golden" },
    .exclude_stem_segment = "_test",
};

pub fn check(context: *report.Context, file: *const report.File) !void {
    return check_against(context, file, &baseline.counts);
}

/// Holds `file` to its entry in `entries`. The tests pass a table of their own.
fn check_against(context: *report.Context, file: *const report.File, entries: []const baseline.Entry) !void {
    if (!scope.applies(file.path)) return;
    const tree = file.tree orelse return;
    var counter: Counter = .{ .tree = tree };
    for (tree.rootDecls()) |declaration| counter.child(declaration);
    const expected = recorded(entries, file.path);
    if (counter.count == expected) return;
    // A file that lost every site has none to point at, so the finding names its first line.
    const location: ast.Location = if (counter.first) |node| ast.node_location(tree, node) else .{ .line = 1, .column = 1 };
    try context.findings.add(
        file.path,
        location.line,
        location.column,
        name,
        "{d} halt sites (`unreachable` and `.?`), and tools/lint/halt_site_baseline.zig records {d};" ++
            " make a new one an error path, or record the count in the commit that says why the" ++
            " site cannot fail (invariant 24)",
        .{ counter.count, expected },
    );
}

/// The count the table records for `path`, or 0 for a file it does not name.
fn recorded(entries: []const baseline.Entry, path: []const u8) u32 {
    for (entries) |entry| {
        if (std.mem.eql(u8, entry[0], path)) return entry[1];
    }
    return 0;
}

/// Counts the halt sites of one file, and keeps the first.
const Counter = struct {
    tree: *const Ast,
    count: u32 = 0,
    first: ?Node.Index = null,
    depth: u32 = 0,

    pub fn child(self: *Counter, node: Node.Index) void {
        self.depth += 1;
        defer self.depth -= 1;
        std.debug.assert(self.depth <= ast.tree_depth_max);
        switch (self.tree.nodeTag(node)) {
            .test_decl => return,
            .unreachable_literal, .unwrap_optional => {
                self.count += 1;
                if (self.first == null) self.first = node;
            },
            else => {},
        }
        ast.for_each_child(self.tree, node, self);
    }
};

// Tests. Each fixture pins one shape from the header, against a table of its own.

const testing = std.testing;
const harness = lint.harness;

const fixture_path = "src/h2/connection/connection_headers.zig";
const fixture_message = "{d} halt sites (`unreachable` and `.?`), and tools/lint/halt_site_baseline.zig records {d};" ++
    " make a new one an error path, or record the count in the commit that says why the" ++
    " site cannot fail (invariant 24)";

/// The rule over a table that records `count` sites for the fixture's path.
fn RuleWith(comptime count: u32) type {
    return struct {
        const entries = [_]baseline.Entry{ .{ "src/h2/frame/frame.zig", 9 }, .{ fixture_path, count } };
        pub fn check(context: *report.Context, file: *const report.File) !void {
            return check_against(context, file, &entries);
        }
    };
}

/// What the one finding of a fixture says: the sites counted, the count recorded, and its line.
const Found = struct { count: u32, recorded: u32, line: usize };

fn expect_finding(comptime table_count: u32, path: []const u8, source: [:0]const u8, found: ?Found) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const findings = try harness.run(arena_state.allocator(), RuleWith(table_count), path, source);
    const one = found orelse return testing.expectEqual(0, findings.len);
    try testing.expectEqual(1, findings.len);
    const expected = try std.fmt.allocPrint(arena_state.allocator(), fixture_message, .{ one.count, one.recorded });
    try testing.expectEqualStrings(expected, findings[0].message);
    try testing.expectEqualStrings(path, findings[0].path);
    try testing.expectEqualStrings(name, findings[0].rule);
    try testing.expectEqual(one.line, findings[0].line);
}

const four_sites: [:0]const u8 =
    \\const assert = @import("std").debug.assert;
    \\pub fn finish(table: *Table, id: u32) u32 {
    \\    assert(id != 0);
    \\    const record = table.find(id).?;
    \\    const slot = table.take() catch unreachable;
    \\    const next = table.next orelse unreachable;
    \\    return switch (record.state) {
    \\        .open => slot + next,
    \\        else => unreachable,
    \\    };
    \\}
    \\test "a test unwraps as it likes" {
    \\    _ = table.find(1).?;
    \\    unreachable;
    \\}
;

test "halt-site counts `.?` and each `unreachable` outside tests, and passes the recorded count" {
    try expect_finding(4, fixture_path, four_sites, null);
}

test "halt-site refuses a count above the record, at the file's first site" {
    try expect_finding(3, fixture_path, four_sites, .{ .count = 4, .recorded = 3, .line = 4 });
}

test "halt-site refuses a count below the record, so the baseline stays exact" {
    try expect_finding(5, fixture_path, four_sites, .{ .count = 4, .recorded = 5, .line = 4 });
    try expect_finding(1, fixture_path, "pub const len: u32 = 4;\n", .{ .count = 0, .recorded = 1, .line = 1 });
}

test "halt-site holds a file the table does not name to no site" {
    try expect_finding(4, "src/h3/connection/connection.zig", four_sites, .{ .count = 4, .recorded = 0, .line = 4 });
    try expect_finding(4, "src/h3/connection/connection.zig", "pub const len: u32 = 4;\n", null);
}

test "halt-site reads no check, no test-only endpoint, no corpus and no test file" {
    inline for (.{
        "src/sim/h2_input_check.zig",
        "src/testing/quic/server.zig",
        "src/golden/mutations.zig",
        "src/h2/connection/connection_request_test.zig",
        "src/h2/connection/connection_test_support.zig",
        "tools/lint/main.zig",
    }) |path| try expect_finding(0, path, four_sites, null);
}

test "the baseline names each file once, in order, with a count above 0" {
    for (baseline.counts, 0..) |entry, index| {
        try testing.expect(entry[1] > 0);
        try testing.expect(scope.applies(entry[0]));
        if (index > 0) try testing.expect(std.mem.order(u8, baseline.counts[index - 1][0], entry[0]) == .lt);
    }
}
