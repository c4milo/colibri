//! memset-export: each program whose build links stdx exports stdx's vector `memset` from its
//! root file (decision 198, stdx's decision 41 as amended).
//!
//! Zig 0.16's `memset` stores one byte at a time on Linux, and it serves every `memset` of a
//! program:
//! - each `@memset` whose length is known only at run time;
//! - each fill of a large `undefined` local in a safe build;
//! - chapulin's C code.
//!
//! A library cannot export the vector one, because a second definition fails the link. So each
//! program root exports it.
//!
//! The rule reads the text. Each file in its scope that declares `pub fn main(` must hold the
//! export, `@export(&platform.memset, .{ .name = "memset" })`. The scope holds the programs of
//! `src/`, `bench/`, `tools/` and `examples/`, except the programs whose build links no stdx. Add a
//! new program that links no stdx to `excluded_programs`.

const std = @import("std");
const pepegrillo = @import("pepegrillo");
const lint = pepegrillo.lint;
const report = lint.report;

pub const name = "memset-export";

/// The programs whose build links no stdx, so they have no stdx `memset` to export. The build of
/// each one is in `build.zig`, in `build/` or in the project of its folder:
/// - The competitors of the benchmarks link http.zig alone.
/// - The module of `src/testing/qif.zig` links `core` and `qpack` alone.
/// - The tools on pepegrillo link pepegrillo alone, and pepegrillo has no dependency.
/// - The generators, the vector tools and the corpus tool link host modules that import no stdx.
const excluded_programs = [_][]const u8{
    "bench/competitors/httpz/main.zig",
    "bench/router/competitors/httpz/main.zig",
    "src/testing/qif.zig",
    "tools/cognitive_complexity.zig",
    "tools/commit_lint.zig",
    "tools/instructions.zig",
    "tools/lean.zig",
    "tools/line_coverage.zig",
    "tools/lint/main.zig",
    "tools/tla.zig",
    "tools/golden.zig",
    "tools/graph_check.zig",
    "tools/h2_frames.zig",
    "tools/hpack_vectors.zig",
    "tools/huffman_table.zig",
    "tools/qpack_vectors.zig",
    "tools/static_table.zig",
};

const scope: lint.Scope = .{
    .extensions = &.{lint.paths.zig_extension},
    .include_directories = &.{ "src", "bench", "tools", "examples" },
    // The packages that a person's build of an example fetched (decision 181).
    .exclude_directories = &.{"zig-pkg"},
    .exclude_paths = &excluded_programs,
};

/// The declaration that makes a file a program root.
const main_start = "pub fn main(";

/// The name that the export gives the symbol. Only the export spells it.
const export_name = ".{ .name = \"memset\" }";

pub fn check(context: *report.Context, file: *const report.File) !void {
    if (!scope.applies(file.path)) return;
    if (std.mem.indexOf(u8, file.source, export_name) != null) return;
    var lines: lint.LineIterator = .{ .source = file.source };
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line.text, main_start)) continue;
        try context.findings.add(file.path, line.number, 1, name, "{s}{s}", .{
            "a program that links stdx exports its vector memset where `memset_applies` holds ",
            "(decision 198, stdx's decision 41 as amended)",
        });
        return;
    }
}

// Tests. Each fixture pins one shape from the header.

const testing = std.testing;
const harness = lint.harness;

fn findings_of(source: [:0]const u8, path: []const u8) !usize {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const found = try harness.run(arena_state.allocator(), @This(), path, source);
    return found.len;
}

const program = "const std = @import(\"std\");\n\npub fn main() void {}\n";

test "memset-export refuses a program root with no export, in the tree and in an example" {
    try testing.expectEqual(1, try findings_of(program, "src/testing/server.zig"));
    try testing.expectEqual(1, try findings_of(program, "bench/memory.zig"));
    try testing.expectEqual(1, try findings_of(program, "examples/client_pool/main.zig"));
}

test "memset-export passes a root with the export, a file with no main, and the excluded programs" {
    const exported =
        \\const platform = @import("stdx").platform;
        \\
        \\comptime {
        \\    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
        \\}
        \\
        \\pub fn main() void {}
        \\
    ;
    try testing.expectEqual(0, try findings_of(exported, "src/testing/server.zig"));
    try testing.expectEqual(0, try findings_of("pub fn run() void {}\n", "src/testing/udp.zig"));
    try testing.expectEqual(0, try findings_of(program, "examples/client_pool/zig-pkg/rotor/main.zig"));
    try testing.expectEqual(0, try findings_of(program, "build/main.zig"));
    for (excluded_programs) |path| {
        try testing.expectEqual(0, try findings_of(program, path));
    }
}
