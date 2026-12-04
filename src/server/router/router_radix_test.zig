//! The tests of `router_radix.zig`: the walk of the radix tree stops where the walk of the
//! segment trie stops (`router_match.stop_for`), with the same parameters, on paths made from
//! each route of a table and changed at each byte. The tables are small ones written for one
//! shape each, and the GitHub API's 203 routes and 463 of the Kubernetes API's, from
//! `bench/router/competitors/`. Test-only.
const std = @import("std");
const router_trie = @import("router_trie.zig");
const router_trie_layout = @import("router_trie_layout.zig");
const router_match = @import("router_match.zig");
const router_path = @import("router_path.zig");
const router_pattern = @import("router_pattern.zig");
const router_radix = @import("router_radix.zig");
const PathParameters = @import("../path_parameters.zig").PathParameters;
const http = @import("http");

const testing = std.testing;

/// A node with more static children than one compare of the walk reads: 40 literals, each with a
/// first byte of its own, and a parameter and a wildcard beside them.
const wide_table = wide: {
    const firsts = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123";
    const branches = [_][]const u8{ "/:p/y", "/w/*" };
    var routes: [firsts.len + branches.len]struct { @TypeOf(.get), []const u8, u8 } = undefined;
    for (firsts, 0..) |first, index| routes[index] = .{ .get, "/" ++ [_]u8{first} ++ "x/y", 0 };
    for (branches, firsts.len..) |pattern, index| routes[index] = .{ .get, pattern, 0 };
    break :wide routes;
};

/// A root of 17 static children, so a second compare reads one child and 15 lanes past it. The
/// tree writes the children of "/0/" next, "x" and "y", whose first bytes no child of the root
/// holds: the walk of "/x" must not take them for the root's.
const past_lanes_table = past: {
    const firsts = "123456789abcdefg";
    const below = [_][]const u8{ "/0/x", "/0/y" };
    var routes: [firsts.len + below.len]struct { @TypeOf(.get), []const u8, u8 } = undefined;
    for (firsts, 0..) |first, index| routes[index] = .{ .get, "/" ++ [_]u8{first}, 0 };
    for (below, firsts.len..) |pattern, index| routes[index] = .{ .get, pattern, 0 };
    break :past routes;
};

/// A few literals of 1 to 40 bytes that share their first bytes, so the tree splits them at each
/// length and holds prefixes past 8 and 16 bytes. Each byte of each path is changed in the test.
const long_literals_table = .{
    .{ .get, "/a", 0 },
    .{ .get, "/ab", 0 },
    .{ .get, "/abcdefg", 0 },
    .{ .get, "/abcdefgh", 0 },
    .{ .get, "/abcdefghi/x", 0 },
    .{ .get, "/abcdefghijklmnopq", 0 },
    .{ .get, "/admissionregistration.k8s.io/v1", 0 },
    .{ .get, "/admissionregistration.k8s.io/v1beta1", 0 },
    .{ .get, "/apiextensions.k8s.io/v1/customresourcedefinitions", 0 },
    .{ .get, "/apiextensions.k8s.io/v1/customresourcedefinitions/:name", 0 },
    .{ .get, "/apiextensions.k8s.io/v1/customresourcedefinitions/:name/status", 0 },
    .{ .get, "/x/:a/abcdefghijklmnopqrstuvwxyz", 0 },
};

/// Parameters, wildcards and literals at one level, and methods that differ, so a walk backs up
/// past a leaf that does not serve its method (decision 122 and decision 128).
const branch_table = .{
    .{ .get, "/", 0 },
    .{ .get, "/a/", 0 },
    .{ .post, "/a/b", 0 },
    .{ .get, "/a/:x", 0 },
    .{ .get, "/a/:x/c", 0 },
    .{ .post, "/a/b/c", 0 },
    .{ .get, "/a/b/:y", 0 },
    .{ .get, "/a/*", 0 },
    .{ .put, "/a/:x/*", 0 },
    .{ .get, "/repos/:owner/:repo/issues/:number", 0 },
    .{ .get, "/repos/:owner/:repo/issues/comments", 0 },
    .{ .get, "/repos/:owner/:repo/:rest", 0 },
    .{ .post, "/repos/*", 0 },
    .{ .get, "/:p", 0 },
    .{ .get, "/:p/q", 0 },
};

/// The comptime branches of the parse of each byte of a file of routes. Test-only.
const lines_quota_per_octet = 64;

/// The token of a line's method as a table takes it: one of RFC 9110's eight as
/// `http.method.Standard`, and any other, such as PATCH, as its token (decision 122 ruling 4).
fn MethodOf(comptime token: []const u8) type {
    var lower: [token.len]u8 = undefined;
    _ = std.ascii.lowerString(&lower, token);
    return if (@hasField(http.method.Standard, &lower)) http.method.Standard else []const u8;
}

fn method_of(comptime token: []const u8) MethodOf(token) {
    var lower: [token.len]u8 = undefined;
    _ = std.ascii.lowerString(&lower, token);
    if (comptime MethodOf(token) == http.method.Standard) return @field(http.method.Standard, &lower);
    return token;
}

/// The table of `lines`, one "METHOD /path" on each line.
fn lines_table(comptime lines: []const u8) LinesTable(lines) {
    @setEvalBranchQuota(lines_quota_per_octet * lines.len);
    var table: LinesTable(lines) = undefined;
    var iterator = std.mem.tokenizeScalar(u8, lines, '\n');
    for (0..table.len) |index| {
        const line = iterator.next().?;
        const token = line[0..std.mem.indexOfScalar(u8, line, ' ').?];
        table[index] = .{ method_of(token), line[token.len + 1 ..], 0 };
    }
    return table;
}

fn LinesTable(comptime lines: []const u8) type {
    @setEvalBranchQuota(lines_quota_per_octet * lines.len);
    var types: [std.mem.count(u8, lines, "\n")]type = undefined;
    var iterator = std.mem.tokenizeScalar(u8, lines, '\n');
    for (&types) |*entry| {
        const line = iterator.next().?;
        entry.* = struct { MethodOf(line[0..std.mem.indexOfScalar(u8, line, ' ').?]), []const u8, u8 };
    }
    return std.meta.Tuple(&types);
}

const github_table = lines_table(@embedFile("github_routes"));
const kubernetes_table = lines_table(@embedFile("kubernetes_sample_routes"));

const tables = .{ wide_table, past_lanes_table, long_literals_table, branch_table, github_table, kubernetes_table };
const methods = [_][]const u8{ "GET", "POST", "PUT", "PATCH", "DELETE" };

/// The bytes that the test writes in place of each byte of a path. Each is a pchar or "/".
const replacements = "a/.";

/// The longest path that the test makes.
const path_len_max = 128;

/// Writes the path of `pattern` into `buffer`: "v" for each parameter, and "w/z" for a wildcard.
fn path_of(pattern: []const u8, buffer: *[path_len_max]u8) []const u8 {
    var len: usize = 0;
    var first: usize = 1;
    // Bounded: each pass writes one segment of the pattern.
    for (0..pattern.len) |_| {
        if (first > pattern.len or pattern.len == 1) break;
        const end = std.mem.indexOfScalarPos(u8, pattern, first, router_pattern.separator) orelse pattern.len;
        const segment = pattern[first..end];
        const written = if (router_pattern.is_parameter(segment)) "v" else if (router_pattern.is_wildcard(segment)) "w/z" else segment;
        buffer[len] = router_pattern.separator;
        @memcpy(buffer[len + 1 ..][0..written.len], written);
        len += 1 + written.len;
        first = end + 1;
    }
    // The pattern "/" writes no segment.
    if (len == 0) buffer[0] = router_pattern.separator;
    return buffer[0..@max(len, 1)];
}

/// Fails when the two walks of `path` differ for `method`.
fn expect_same_walk(comptime layout: anytype, path: []const u8, method: []const u8) !void {
    var segments: router_path.Segments(@TypeOf(layout).depth_max + 1) = undefined;
    if (!router_path.read(@TypeOf(layout).depth_max + 1, path, &segments)) return;
    var trie_parameters: PathParameters = .{};
    var trie_server: router_match.MethodServer = .{ .method = method };
    const expected = router_match.stop_for(layout, path, &trie_parameters, &trie_server);
    var radix_parameters: PathParameters = .{};
    var radix_server: router_match.MethodServer = .{ .method = method };
    const found = router_radix.walk(layout, segments.path, &segments.ends, &radix_parameters, &radix_server);
    try testing.expectEqual(expected == null, found == null);
    const walked = found orelse return;
    try testing.expectEqual(expected.?.node, walked.node);
    try testing.expectEqual(expected.?.count, walked.count);
    for (0..walked.count) |index| {
        try testing.expectEqualStrings(trie_parameters.values[index], radix_parameters.values[index]);
    }
}

/// Fails when the walks differ on `path`, on each of its prefixes, and on the path with each of
/// its bytes replaced.
fn expect_same_walks(comptime layout: anytype, path: []const u8) !void {
    var changed: [path_len_max]u8 = undefined;
    for (methods) |method| {
        for (0..path.len + 1) |len| try expect_same_walk(layout, path[0..len], method);
        for (0..path.len) |index| {
            for (replacements) |replacement| {
                @memcpy(changed[0..path.len], path);
                changed[index] = replacement;
                try expect_same_walk(layout, changed[0..path.len], method);
            }
        }
        @memcpy(changed[0..path.len], path);
        changed[path.len] = router_pattern.separator;
        try expect_same_walk(layout, changed[0 .. path.len + 1], method);
    }
}

fn expect_table(comptime table: anytype) !void {
    const trie = comptime router_trie.trie_of(table);
    const layout = comptime router_trie_layout.build(u8, table, &trie);
    var buffer: [path_len_max]u8 = undefined;
    inline for (table) |route| try expect_same_walks(layout, path_of(route[1], &buffer));
}

fn tables_quota() u32 {
    var quota: u32 = 0;
    inline for (tables) |table| quota += router_trie.quota_of(table);
    return quota;
}

test "decision 122: the radix walk stops where the segment walk stops" {
    @setEvalBranchQuota(comptime tables_quota());
    inline for (tables) |table| try expect_table(table);
}

/// Fails unless the static children of each node of `table`'s tree take strictly increasing
/// first bytes, as `router_radix_build.Node` states.
fn expect_ordered_children(comptime table: anytype) !void {
    const trie = comptime router_trie.trie_of(table);
    const layout = comptime router_trie_layout.build(u8, table, &trie);
    const tree = router_radix.Radix(layout);
    for (tree.nodes) |node| {
        var previous: ?u8 = null;
        for (tree.firsts[node.children_first..][0..node.children_count]) |first| {
            if (previous) |before| try testing.expect(before < first);
            previous = first;
        }
    }
}

test "decision 122: the static children of each node take the order of their first bytes" {
    @setEvalBranchQuota(comptime tables_quota());
    inline for (tables) |table| try expect_ordered_children(table);
}

test "decision 122: a node of the radix tree holds more static children than one compare reads" {
    @setEvalBranchQuota(comptime router_trie.quota_of(wide_table));
    const trie = comptime router_trie.trie_of(wide_table);
    const layout = comptime router_trie_layout.build(u8, wide_table, &trie);
    const tree = router_radix.Radix(layout);
    var widest: u32 = 0;
    for (tree.nodes) |node| widest = @max(widest, node.children_count);
    try testing.expect(widest > router_radix.lanes);
}

test "decision 122: a node of more than 16 children takes no lane past its last child" {
    @setEvalBranchQuota(comptime router_trie.quota_of(past_lanes_table));
    const trie = comptime router_trie.trie_of(past_lanes_table);
    const layout = comptime router_trie_layout.build(u8, past_lanes_table, &trie);
    const tree = router_radix.Radix(layout);
    const root = tree.nodes[0];
    try testing.expect(root.children_count > router_radix.lanes);
    const children = tree.firsts[root.children_first..][0..root.children_count];
    const read_end = root.children_first + std.mem.alignForward(usize, root.children_count, router_radix.lanes);
    var foreign: usize = 0;
    for (tree.firsts[root.children_first + root.children_count .. read_end]) |first| {
        if (std.mem.indexOfScalar(u8, children, first) != null) continue;
        foreign += 1;
        const path = [_]u8{ router_pattern.separator, first };
        for (methods) |method| try expect_same_walk(layout, &path, method);
    }
    try testing.expect(foreign > 0);
}
