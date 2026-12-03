//! The build of the byte-level radix tree of a route table (`router_radix.zig`), at compile time,
//! from the segment trie's layout (`router_trie_layout.zig`). It makes two passes.
//!
//! 1. Drafts. Each literal edge of a trie node becomes a run of bytes under a draft node that
//!    follows the "/" after the trie node's bytes. Runs that start with the same bytes share
//!    draft nodes, and an edge splits where two runs differ. The trie node's parameter and
//!    wildcard hang on the draft node after the "/". A trie node's leaf sits on the draft node
//!    where its bytes end. The root's leaf names the path "/", so it sits after the root's "/".
//! 2. Nodes. A draft node with no leaf, no parameter, no wildcard and one edge joins the edge
//!    before it, so a node's prefix holds the bytes of a chain of drafts. The nodes take their
//!    indices in breadth-first order, so a node's static children take consecutive indices, in
//!    the order of their first bytes.
const std = @import("std");
const assert = std.debug.assert;
const router_pattern = @import("router_pattern.zig");
const router_trie = @import("router_trie.zig");
const router_trie_layout = @import("router_trie_layout.zig");

/// A value that names no node.
pub const none = std.math.maxInt(u32);

/// The first bytes of static children that one compare of the walk reads.
pub const lanes = 16;
/// One bit for each lane of a compare.
pub const LaneBits = std.meta.Int(.unsigned, lanes);

/// The low `count` bits of a lane mask: `count` is 0 to `lanes`.
pub fn low_bits(count: usize) LaneBits {
    assert(count <= lanes);
    if (count == lanes) return std.math.maxInt(LaneBits);
    return (@as(LaneBits, 1) << @intCast(count)) - 1;
}

/// A node of the tree. Its static children are the nodes `children_first` to `children_first +
/// children_count`, in the order of their first bytes.
pub const Node = struct {
    prefix_offset: u32,
    prefix_len: u32,
    children_first: u32,
    children_count: u32,
    /// The node of the parameter child, or `none`.
    parameter: u32,
    /// The index in the path of the segment that the parameter child binds.
    parameter_segment: u32,
    /// The node of the wildcard child, or `none`.
    wildcard: u32,
    /// The trie node whose leaf the node holds, or `none`.
    target: u32,
    /// The prefix's first 8 bytes, and its last 8 when it is longer, as `head_of` gives them.
    head: u64,
    tail: u64,
    /// The bits of `head` that the prefix fills.
    mask: u64,
    /// The lanes of one compare that hold the node's first static children: the low bits, one
    /// for each child up to `lanes`.
    lanes_mask: LaneBits,
    /// Whether the node holds a parameter or a wildcard child, which a walk may back up to.
    branches: bool,
};

/// The bytes of a word that `head_of` reads.
pub const word_len = router_trie_layout.head_len;

/// The bits of a word's first `len` bytes, the first byte highest. `len` is 0 to `word_len`.
pub fn head_mask(len: usize) u64 {
    assert(len <= word_len);
    if (len == 0) return 0;
    const shift: u6 = @intCast((word_len - len) * @bitSizeOf(u8));
    return @as(u64, std.math.maxInt(u64)) << shift;
}

/// The draft nodes of a table of `trie_nodes` trie nodes, at most: the root, the node after the
/// root's "/", and for each trie node the node after its "/", and two nodes for its edge, which
/// may split an edge in two, or one for its parameter or its wildcard.
pub fn drafts_bound(trie_nodes: usize) usize {
    return drafts_past_trie_nodes + drafts_per_trie_node * trie_nodes;
}

const drafts_past_trie_nodes = 2;
const drafts_per_trie_node = 3;

/// A labeled edge between two draft nodes, and the next edge of the same draft node.
const Edge = struct { label: []const u8, target: u32, next: u32 };

/// A node of the first pass.
const Draft = struct {
    first_edge: u32 = none,
    edges_count: u32 = 0,
    parameter: u32 = none,
    parameter_segment: u32 = 0,
    wildcard: u32 = none,
    target: u32 = none,
};

/// The edges of one draft node at most: one for each byte that can start what follows the
/// node, a byte of `router_pattern.path_octets` or the "/".
pub const draft_edges_max = count: {
    var count: usize = 1;
    for (router_pattern.path_octets) |allowed| count += @intFromBool(allowed);
    break :count count;
};

/// The draft nodes and their edges, `capacity` of each at most. Each draft node but the root has
/// one edge into it, so the edges fit the same capacity.
fn Drafts(comptime capacity: usize) type {
    return struct {
        drafts: [capacity]Draft = undefined,
        edges: [capacity]Edge = undefined,
        drafts_count: u32 = 0,
        edges_count: u32 = 0,
    };
}

fn add_draft(drafts: anytype) u32 {
    assert(drafts.drafts_count < drafts.drafts.len);
    drafts.drafts[drafts.drafts_count] = .{};
    drafts.drafts_count += 1;
    return drafts.drafts_count - 1;
}

fn add_edge(drafts: anytype, from: u32, label: []const u8, target: u32) void {
    assert(label.len > 0 and drafts.edges_count < drafts.edges.len);
    drafts.edges[drafts.edges_count] = .{ .label = label, .target = target, .next = drafts.drafts[from].first_edge };
    drafts.drafts[from].first_edge = drafts.edges_count;
    drafts.drafts[from].edges_count += 1;
    drafts.edges_count += 1;
}

/// The edge of `from` whose label starts with `octet`, or null.
fn edge_starting(drafts: anytype, from: u32, octet: u8) ?u32 {
    var edge = drafts.drafts[from].first_edge;
    // Bounded: each pass reads one edge of the draft node.
    for (0..draft_edges_max + 1) |_| {
        if (edge == none) return null;
        if (drafts.edges[edge].label[0] == octet) return edge;
        edge = drafts.edges[edge].next;
    }
    unreachable;
}

/// Splits `edge` after its first `len` bytes, with a new draft node between the two parts.
fn split(drafts: anytype, edge: u32, len: usize) void {
    const label = drafts.edges[edge].label;
    assert(len > 0 and len < label.len);
    const middle = add_draft(drafts);
    add_edge(drafts, middle, label[len..], drafts.edges[edge].target);
    drafts.edges[edge].label = label[0..len];
    drafts.edges[edge].target = middle;
}

/// Adds the bytes of `segment` under `from`, and returns the draft node where they end. The empty
/// last segment of a pattern that ends in "/" ends at `from` (decision 122 as amended on
/// 2026-10-29).
fn insert(drafts: anytype, from: u32, segment: []const u8) u32 {
    assert(from < drafts.drafts_count);
    var current = from;
    var rest = segment;
    // Bounded: each pass takes one byte of the segment at least.
    for (0..segment.len + 1) |_| {
        if (rest.len == 0) return current;
        const edge = edge_starting(drafts, current, rest[0]) orelse {
            const child = add_draft(drafts);
            add_edge(drafts, current, rest, child);
            return child;
        };
        const common = common_len(drafts.edges[edge].label, rest);
        if (common < drafts.edges[edge].label.len) split(drafts, edge, common);
        current = drafts.edges[edge].target;
        rest = rest[common..];
    }
    unreachable;
}

fn common_len(left: []const u8, right: []const u8) usize {
    const len = @min(left.len, right.len);
    for (0..len) |index| {
        if (left[index] != right[index]) return index;
    }
    return len;
}

/// A trie node whose children the first pass has still to add: the node, its count of
/// segments, and the draft node where its bytes end.
const Work = struct { node: usize, depth: u32, draft: u32 };

fn text_of(comptime layout: anytype, range: anytype) []const u8 {
    return layout.text[range.offset..][0..range.len];
}

/// The first pass over the trie of `layout`.
fn drafts_of(comptime layout: anytype) Drafts(drafts_bound(layout.nodes.len)) {
    var drafts: Drafts(drafts_bound(layout.nodes.len)) = .{};
    var work: [layout.nodes.len]Work = undefined;
    var work_count: usize = 0;
    const root = add_draft(&drafts);
    // The path "/" names the root: its leaf sits after the root's "/".
    work[0] = .{ .node = router_trie.root, .depth = 0, .draft = root };
    work_count = 1;
    for (0..layout.nodes.len) |_| {
        if (work_count == 0) return drafts;
        work_count -= 1;
        const item = work[work_count];
        const is_root = item.node == router_trie.root;
        if (!is_root and layout.nodes[item.node].leaf != null) drafts.drafts[item.draft].target = @intCast(item.node);
        if (!is_root and !has_children(layout, item.node)) continue;
        const slash = add_draft(&drafts);
        add_edge(&drafts, item.draft, router_pattern.root, slash);
        if (is_root and layout.nodes[item.node].leaf != null) drafts.drafts[slash].target = router_trie.root;
        add_children(layout, &drafts, item, slash, &work, &work_count);
    }
    assert(work_count == 0);
    return drafts;
}

fn has_children(comptime layout: anytype, node: usize) bool {
    const at = layout.nodes[node];
    return at.edges_count > 0 or at.parameter != null or at.wildcard != null;
}

/// Adds the children of `item`'s trie node under the draft node `slash`, which follows the "/"
/// after the node's bytes, and the work of each child.
fn add_children(comptime layout: anytype, drafts: anytype, item: Work, slash: u32, work: []Work, work_count: *usize) void {
    const at = layout.nodes[item.node];
    for (layout.edges[at.edges_first..][0..at.edges_count]) |edge| {
        const end = insert(drafts, slash, text_of(layout, edge.segment));
        work[work_count.*] = .{ .node = edge.child, .depth = item.depth + 1, .draft = end };
        work_count.* += 1;
    }
    if (at.parameter) |parameter| {
        const child = add_draft(drafts);
        drafts.drafts[slash].parameter = child;
        drafts.drafts[slash].parameter_segment = item.depth;
        work[work_count.*] = .{ .node = parameter.child, .depth = item.depth + 1, .draft = child };
        work_count.* += 1;
    }
    if (at.wildcard) |wildcard| {
        const child = add_draft(drafts);
        drafts.drafts[slash].wildcard = child;
        drafts.drafts[child].target = wildcard;
    }
}

/// The text of a tree's prefixes holds each byte of a literal edge once, and a "/" for each trie
/// node at most.
fn text_max(comptime layout: anytype) usize {
    return layout.text.len + layout.nodes.len + 1;
}

/// The arrays of the tree of `layout`, with room for the most nodes and bytes it can hold.
pub fn Built(comptime layout: anytype) type {
    const capacity = drafts_bound(layout.nodes.len);
    return struct {
        nodes: [capacity]Node = undefined,
        firsts: [capacity]u8 = undefined,
        nodes_count: u32 = 0,
        text: [text_max(layout)]u8 = undefined,
        text_len: u32 = 0,
        /// The levels of the tree: a walk holds a frame for each level at most.
        depth_max: u32 = 0,
    };
}

/// A node that the second pass has still to write: its index, its draft node, the bytes of the
/// edge before it, and its level.
const Pending = struct { draft: u32, prefix: []const u8, level: u32 };

/// The tree of `layout`. Comptime-only.
pub fn build(comptime layout: anytype) Built(layout) {
    const drafts = drafts_of(layout);
    var built: Built(layout) = .{};
    var pending: [drafts.drafts_count]Pending = undefined;
    pending[0] = .{ .draft = 0, .prefix = "", .level = 1 };
    built.nodes_count = 1;
    for (0..drafts.drafts_count) |index| {
        if (index == built.nodes_count) break;
        write_node(&drafts, &built, &pending, index);
    }
    assert(built.nodes_count <= drafts.drafts_count);
    return built;
}

/// Writes node `index`, and adds its children to `pending`.
fn write_node(drafts: anytype, built: anytype, pending: []Pending, index: usize) void {
    var draft = pending[index].draft;
    var prefix = pending[index].prefix;
    // A chain of drafts with one edge and nothing else joins the node's prefix.
    for (0..drafts.drafts_count) |_| {
        const at = drafts.drafts[draft];
        if (at.target != none or at.parameter != none or at.wildcard != none or at.edges_count != 1) break;
        prefix = prefix ++ drafts.edges[at.first_edge].label;
        draft = drafts.edges[at.first_edge].target;
    }
    const at = drafts.drafts[draft];
    const offset = built.text_len;
    @memcpy(built.text[offset..][0..prefix.len], prefix);
    built.text_len += @intCast(prefix.len);
    built.depth_max = @max(built.depth_max, pending[index].level);
    built.firsts[index] = if (prefix.len > 0) prefix[0] else 0;
    var node: Node = .{
        .prefix_offset = offset,
        .prefix_len = @intCast(prefix.len),
        .children_first = built.nodes_count,
        .children_count = at.edges_count,
        .parameter = none,
        .parameter_segment = at.parameter_segment,
        .wildcard = none,
        .target = at.target,
        .head = router_trie_layout.head_of(prefix),
        .tail = router_trie_layout.tail_of(prefix),
        .mask = head_mask(@min(prefix.len, word_len)),
        .lanes_mask = low_bits(@min(at.edges_count, lanes)),
        .branches = at.parameter != none or at.wildcard != none,
    };
    add_static_children(drafts, built, pending, at, pending[index].level + 1);
    if (at.parameter != none) node.parameter = add_pending(built, pending, at.parameter, "", pending[index].level + 1);
    if (at.wildcard != none) node.wildcard = add_pending(built, pending, at.wildcard, "", pending[index].level + 1);
    built.nodes[index] = node;
}

/// Adds the static children of `at` to `pending`, in the order of their first bytes.
fn add_static_children(drafts: anytype, built: anytype, pending: []Pending, at: Draft, level: u32) void {
    var edges: [draft_edges_max]u32 = undefined;
    var edge = at.first_edge;
    for (0..at.edges_count) |position| {
        edges[position] = edge;
        edge = drafts.edges[edge].next;
    }
    assert(edge == none);
    const sorted = edges[0..at.edges_count];
    std.sort.insertion(u32, sorted, EdgeOrder{ .edges = &drafts.edges }, EdgeOrder.less);
    for (sorted) |each| _ = add_pending(built, pending, drafts.edges[each].target, drafts.edges[each].label, level);
}

/// The order of edges by their first bytes. No two edges of one draft node start with the same
/// byte.
const EdgeOrder = struct {
    edges: []const Edge,

    fn less(order: EdgeOrder, left: u32, right: u32) bool {
        assert(left != right);
        return order.edges[left].label[0] < order.edges[right].label[0];
    }
};

fn add_pending(built: anytype, pending: []Pending, draft: u32, prefix: []const u8, level: u32) u32 {
    const index = built.nodes_count;
    pending[index] = .{ .draft = draft, .prefix = prefix, .level = level };
    built.nodes_count += 1;
    return index;
}
