//! colibri lint: the rules of CLAUDE.md and docs/invariants.md that a parser and a line scanner
//! can check, one file per rule under tools/lint/.
//!
//! Run:  zig build lint, which passes no `--rule`, so every rule registered here runs and checks.
//! `--rule NAME` runs one rule by hand.
//!
//! The driver is pepegrillo's (decision 36): it walks every PATH, hands every regular file to every
//! enabled rule, reports a `.zig` file that does not parse under the `parse` pseudo-rule, and prints
//! one line per finding, sorted by path, line, column and rule, in the shape the Zig compiler prints
//! an error:
//!
//!     path:line:column: error: [rule-name] message
//!
//! A PATH under the working directory is read relative to it, so the build's absolute paths
//! report as `src/...`.
//! Exit status: 0 when nothing was found, 1 when any finding was reported or a file failed to read,
//! 2 on a usage error.
//!
//! Fifteen rules are pepegrillo's, configured in the file named after each. `module-graph`,
//! `rfc-citation`, `peer-index`, `root-exports`, `rotor-import` and `memset-export` are colibri's
//! own, written against pepegrillo's readers.
//!
//! This tool is developer tooling. It is never linked into the library, so it allocates, reads the
//! filesystem, and is exempt from the rules it enforces over `src/` (CLAUDE.md, Layout).

const std = @import("std");
const pepegrillo = @import("pepegrillo");

/// Every rule, in the order `--rule` names are looked up. Each exports a `name` and a
/// `check(context, file)`, and every one checks `zig build lint`.
const rules = .{
    @import("heap.zig"),
    @import("io.zig"),
    @import("determinism.zig"),
    @import("testing_clock.zig"),
    @import("unbounded_loop.zig"),
    @import("relative_import.zig"),
    @import("module_graph.zig"),
    @import("markdown.zig"),
    @import("file_length.zig"),
    @import("magic_numbers.zig"),
    @import("rfc_citation.zig"),
    @import("peer_index.zig"),
    @import("static_alignment.zig"),
    @import("global_state.zig"),
    @import("root_exports.zig"),
    @import("rotor_import.zig"),
    @import("type_function_suffix.zig"),
    @import("kept_options_pointer.zig"),
    @import("slow_std.zig"),
    @import("memset_export.zig"),
    @import("dependency_pins.zig"),
    @import("standard_terms.zig"),
};

const Linter = pepegrillo.lint.Linter(rules);

pub fn main(init: std.process.Init) !void {
    return Linter.main(init);
}

// Tests. The rules carry their own, and pepegrillo tests the driver.

const testing = std.testing;

test "the registered rules are exactly the rules CLAUDE.md names" {
    const expected = [_][]const u8{
        "heap",
        "io",
        "determinism",
        "testing-clock",
        "unbounded-loop",
        "relative-import",
        "module-graph",
        "markdown",
        "file-length",
        "magic-numbers",
        "rfc-citation",
        "peer-index",
        "static-alignment",
        "global-state",
        "root-exports",
        "rotor-import",
        "type-function-suffix",
        "kept-options-pointer",
        "slow-std",
        "memset-export",
        "dependency-pins",
        "standard-terms",
    };
    try testing.expectEqual(expected.len, Linter.count);
    inline for (rules, 0..) |rule, index| {
        try testing.expectEqualStrings(expected[index], rule.name);
        try testing.expectEqual(index, Linter.rule_index_of(rule.name).?);
    }
}

test {
    inline for (rules) |rule| _ = rule;
}
