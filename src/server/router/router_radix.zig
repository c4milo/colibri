//! A byte-level radix tree of a route table, and its walk (design §8 step 98). The compiler builds
//! the tree from the segment trie's layout (`router_radix_build.zig`). A node holds a run of
//! bytes, its prefix. Its static children follow it, one for each next byte. A node whose bytes
//! end in "/" may hold a parameter child and a wildcard child.
//!
//! The walk follows static children byte run by byte run, with no frame, and keeps a frame only
//! for a node that holds a parameter or a wildcard child. When no static child matches, it backs
//! up to the last frame and tries its parameter, then its wildcard, as decision 122 orders them.
//! It reads a path that holds no "%": `router_match.zig` walks the segment trie for a path that
//! holds one, so each literal compares against the decoded segment (decision 127).
const std = @import("std");
const assert = std.debug.assert;
const PathParameters = @import("../path_parameters.zig").PathParameters;
const router_pattern = @import("router_pattern.zig");
const router_radix_build = @import("router_radix_build.zig");

const Node = router_radix_build.Node;
const none = router_radix_build.none;
const word_len = router_radix_build.word_len;

/// The comptime branches of the build, at most: a fixed part, and a part for each byte of the
/// layout's text and each draft node, times the edges of one draft node, which bound the search
/// of an edge and the sort of a node's children.
const quota_branches_base = 100_000;
const quota_branches_per_octet_edge = 32;

fn quota_of(comptime layout: anytype) u32 {
    const draft_nodes = router_radix_build.drafts_bound(layout.nodes.len);
    const quota: u64 = quota_branches_base + @as(u64, quota_branches_per_octet_edge) *
        (layout.text.len + draft_nodes) * router_radix_build.draft_edges_max;
    return @intCast(@min(quota, std.math.maxInt(u32)));
}

/// The radix tree of `layout`, built once for each layout.
pub fn Radix(comptime layout: anytype) type {
    @setEvalBranchQuota(quota_of(layout));
    const built = router_radix_build.build(layout);
    return struct {
        pub const nodes = built.nodes[0..built.nodes_count].*;
        /// Each node's first byte, and `lanes` bytes of 0 past the last, so a load of `lanes`
        /// bytes at any node's children stays inside. No path that the walk reads holds a 0.
        pub const firsts = built.firsts[0..built.nodes_count].* ++ [_]u8{0} ** lanes;
        pub const text = built.text[0..built.text_len].*;
        pub const depth_max = built.depth_max;
    };
}

/// The first bytes that one compare of `static_child` reads.
pub const lanes = router_radix_build.lanes;
const LaneBits = router_radix_build.LaneBits;
const Lanes = @Vector(lanes, u8);

/// The node of a walk, and the count of parameters that it wrote.
pub const Walked = struct { node: usize, count: usize };

/// Where a walk stands: its node, where the node's bytes end in the path, and the parameters
/// bound above it.
const Position = struct { node: u32, end: u32, count: u32 };

/// The child kind that a frame tried last, in the order of decision 122.
const Tried = enum(u8) { static, parameter };

/// A node with a parameter or a wildcard child, which the walk may back up to.
const Frame = struct { at: Position, tried: Tried };

/// What a back-up gives: a position after a parameter, the wildcard's walk, or the end.
const Resumed = union(enum) { position: Position, walked: Walked, stopped };

/// The frames of one walk: a frame for each level of the tree at most.
fn Frames(comptime tree: type) type {
    return struct {
        items: [tree.depth_max + 1]Frame = undefined,
        count: usize = 0,

        const Self = @This();

        inline fn push(self: *Self, at: Position) void {
            assert(self.count < self.items.len);
            self.items[self.count] = .{ .at = at, .tried = .static };
            self.count += 1;
        }
    };
}

/// The leaf node where the walk of `path` stops, or null. `path` holds no "%", and `ends` holds
/// the end of each of its first segments.
pub fn walk(comptime layout: anytype, path: []const u8, ends: []const u16, parameters: *PathParameters, server: anytype) ?Walked {
    const tree = Radix(layout);
    assert(path.len > 0 and path[0] == router_pattern.separator);
    if (!prefix_matches(tree, 0, path, 0)) return null;
    var frames: Frames(tree) = .{};
    var position: Position = .{ .node = 0, .end = tree.nodes[0].prefix_len, .count = 0 };
    // Bounded: each pass but the last takes the parameter of a frame. A frame tries its
    // parameter once, and the walk pushes a frame for each node once at most.
    for (0..tree.nodes.len + 1) |_| {
        if (descend(layout, tree, &position, path, &frames, server)) |walked| return walked;
        switch (back_up(layout, tree, &frames, path, ends, parameters, server)) {
            .position => |resumed| position = resumed,
            .walked => |walked| return walked,
            .stopped => return null,
        }
    }
    unreachable;
}

/// Follows static children from `position` while one matches the path, and keeps a frame for
/// each node that holds a parameter or a wildcard child. Gives the walk when the path ends at a
/// leaf that serves, and null when it stops elsewhere.
inline fn descend(comptime layout: anytype, comptime tree: type, position: *Position, path: []const u8, frames: anytype, server: anytype) ?Walked {
    // Bounded: each pass goes one level down the tree.
    for (0..tree.depth_max + 1) |_| {
        if (position.end == path.len) return at_end(layout, tree, position.*, server);
        const at = &tree.nodes[position.node];
        if (at.branches) frames.push(position.*);
        const child = static_child(tree, at, path[position.end]) orelse return null;
        if (!prefix_matches(tree, child, path, position.end)) return null;
        position.node = child;
        position.end += tree.nodes[child].prefix_len;
    }
    unreachable;
}

/// The passes of a back-up for each frame at most: one tries its parameter, and one pops it.
const passes_per_frame = 2;

/// Backs up to the last frame with a kind left to try, and tries it.
inline fn back_up(comptime layout: anytype, comptime tree: type, frames: anytype, path: []const u8, ends: []const u16, parameters: *PathParameters, server: anytype) Resumed {
    // Bounded: each pass pops a frame, or tries a frame's parameter once.
    for (0..passes_per_frame * frames.items.len + 1) |_| {
        if (frames.count == 0) return .stopped;
        const frame = &frames.items[frames.count - 1];
        if (frame.tried == .static) {
            frame.tried = .parameter;
            if (try_parameter(tree, frame.at, path, ends, parameters)) |resumed| return .{ .position = resumed };
            continue;
        }
        frames.count -= 1;
        if (try_wildcard(layout, tree, frame.at, path, parameters, server)) |walked| return .{ .walked = walked };
    }
    unreachable;
}

/// The position after the parameter child of `at`'s node, which binds the segment that starts
/// at `at.end`, or null when the node holds none or the bytes after the segment do not match.
inline fn try_parameter(comptime tree: type, at: Position, path: []const u8, ends: []const u16, parameters: *PathParameters) ?Position {
    const node = &tree.nodes[at.node];
    if (node.parameter == none) return null;
    const segment_end: u32 = ends[node.parameter_segment];
    assert(segment_end > at.end and segment_end <= path.len);
    if (!prefix_matches(tree, node.parameter, path, segment_end)) return null;
    parameters.values[at.count] = path[at.end..segment_end];
    return .{ .node = node.parameter, .end = segment_end + tree.nodes[node.parameter].prefix_len, .count = at.count + 1 };
}

/// The walk of the wildcard child of `at`'s node, which binds the rest of the path, or null.
fn try_wildcard(comptime layout: anytype, comptime tree: type, at: Position, path: []const u8, parameters: *PathParameters, server: anytype) ?Walked {
    const wildcard = tree.nodes[at.node].wildcard;
    if (wildcard == none) return null;
    // Decision 122 as amended on 2026-10-29: the wildcard does not match a path that ends in "/".
    if (path[path.len - 1] == router_pattern.separator) return null;
    const target = tree.nodes[wildcard].target;
    assert(target != none);
    if (!server.serves(layout, layout.nodes[target].leaf.?)) return null;
    parameters.values[at.count] = path[at.end..];
    return .{ .node = target, .count = at.count + 1 };
}

/// The walk when the path ends at `at`'s node: its leaf, when it holds one that serves.
fn at_end(comptime layout: anytype, comptime tree: type, at: Position, server: anytype) ?Walked {
    const target = tree.nodes[at.node].target;
    if (target == none) return null;
    if (!server.serves(layout, layout.nodes[target].leaf.?)) return null;
    return .{ .node = target, .count = at.count };
}

/// The static child of `at` whose prefix starts with `octet`, or null. One vector compare reads
/// the first bytes of the node's first `lanes` children, under the node's `lanes_mask`.
inline fn static_child(comptime tree: type, at: *const Node, octet: u8) ?u32 {
    const wanted: Lanes = @splat(octet);
    const loaded: Lanes = tree.firsts[at.children_first..][0..lanes].*;
    const hits: LaneBits = @bitCast(loaded == wanted);
    const kept = hits & at.lanes_mask;
    if (kept != 0) return at.children_first + @ctz(kept);
    if (at.children_count <= lanes) return null;
    return static_child_past_lanes(tree, at, wanted);
}

/// `static_child` past a node's first `lanes` children, which few nodes hold.
fn static_child_past_lanes(comptime tree: type, at: *const Node, wanted: Lanes) ?u32 {
    assert(at.children_count > lanes);
    var first = at.children_first + lanes;
    var left = at.children_count - lanes;
    // Bounded: each pass but the last reads `lanes` children, and a node holds fewer children
    // than the tree holds nodes.
    for (0..(tree.nodes.len + lanes - 1) / lanes + 1) |_| {
        if (left == 0) return null;
        const loaded: Lanes = tree.firsts[first..][0..lanes].*;
        const hits: LaneBits = @bitCast(loaded == wanted);
        const read = @min(left, lanes);
        const kept = hits & router_radix_build.low_bits(read);
        if (kept != 0) return first + @ctz(kept);
        first += read;
        left -= read;
    }
    unreachable;
}

/// Whether the bytes of `path` at `start` begin with the prefix of node `index`. It compares
/// eight bytes at a time.
inline fn prefix_matches(comptime tree: type, index: u32, path: []const u8, start: usize) bool {
    const node = &tree.nodes[index];
    const len = node.prefix_len;
    const rest = path.len - start;
    if (rest < len) return false;
    if (len == 0) return true;
    if (rest < word_len) return short_matches(tree, node, path, start);
    const word = std.mem.readInt(u64, path[start..][0..word_len], .big);
    if (len <= word_len) return word & node.mask == node.head;
    if (word != node.head) return false;
    return long_matches(tree, node, path, start);
}

/// `prefix_matches` when fewer than eight bytes of the path follow `start`: it reads the eight
/// bytes that end the path, with the bytes before `start` shifted out.
inline fn short_matches(comptime tree: type, node: *const Node, path: []const u8, start: usize) bool {
    const rest = path.len - start;
    assert(rest < word_len and rest >= node.prefix_len);
    if (path.len < word_len) return std.mem.eql(u8, path[start..][0..node.prefix_len], tree.text[node.prefix_offset..][0..node.prefix_len]);
    const last = std.mem.readInt(u64, path[path.len - word_len ..][0..word_len], .big);
    const shift: u6 = @intCast((word_len - rest) * @bitSizeOf(u8));
    return (last << shift) & node.mask == node.head;
}

/// `prefix_matches` past the first eight bytes of a prefix longer than eight: the words between
/// the first and the last eight bytes, then the last eight.
inline fn long_matches(comptime tree: type, node: *const Node, path: []const u8, start: usize) bool {
    const len = node.prefix_len;
    assert(len > word_len and path.len - start >= len);
    var offset: usize = word_len;
    // Bounded: each pass reads one word of the prefix.
    for (0..len / word_len) |_| {
        if (offset + word_len >= len) break;
        const text_word = std.mem.readInt(u64, tree.text[node.prefix_offset + offset ..][0..word_len], .big);
        if (std.mem.readInt(u64, path[start + offset ..][0..word_len], .big) != text_word) return false;
        offset += word_len;
    }
    return std.mem.readInt(u64, path[start + len - word_len ..][0..word_len], .big) == node.tail;
}
