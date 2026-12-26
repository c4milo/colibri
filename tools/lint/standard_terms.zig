//! standard-terms: a name is the word that a programmer knows from an RFC or the operating
//! system. The rule refuses the everyday words that stand for such a term: `silence_ns` is
//! `idle_timeout_ns`, and the `room` of a buffer is its `space`.
//!
//! The rule is pepegrillo's `standard_terms`, with its own list of words. This file holds colibri's
//! configuration of it, and the fixtures that pin the configuration.
const std = @import("std");
const pepegrillo = @import("pepegrillo");
const lint = pepegrillo.lint;
const standard_terms = lint.rules.standard_terms;

pub const config: standard_terms.Config = .{
    .scope = .{ .extensions = &.{lint.paths.zig_extension} },
};

const Rule = standard_terms.Rule(config);
pub const name = Rule.name;
pub const check = Rule.check;

// Tests. Each fixture pins one shape of the configuration.

const testing = std.testing;
const harness = lint.harness;

test "standard-terms flags an everyday word in a name, and passes the usual term" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const flagged = try harness.run(arena, Rule, "src/core/core.zig", "const silence_ns: u64 = 0;");
    try testing.expectEqual(1, flagged.len);
    try harness.expect_messages(try harness.run(arena, Rule, "src/core/core.zig", "const idle_timeout_ns: u64 = 0;"), &.{});
}
