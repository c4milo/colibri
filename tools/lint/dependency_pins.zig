//! dependency-pins: each project of the tree that names a package colibri names pins colibri's
//! version of it. The projects are the examples, `tools/consumer/` and the benchmarks, each with a
//! `build.zig.zon` of its own (decision 181).
//!
//! An example pins the stdx that colibri pins, so that Zig builds one stdx. A bump of stdx that
//! forgets an example stops only the check that builds that example, at the end of a run of CI.
//!
//! The rule is pepegrillo's `dependency_pins` (decision 36). This file holds colibri's configuration
//! of it, which is the default one, and the fixtures that pin that configuration.

const std = @import("std");
const pepegrillo = @import("pepegrillo");
const lint = pepegrillo.lint;
const dependency_pins = lint.rules.dependency_pins;

pub const config: dependency_pins.Config = .{};

const Rule = dependency_pins.Rule(config);
pub const name = Rule.name;
pub const check = Rule.check;

// Tests. build/lint.zig's canary tree shows the finding against colibri's own manifest.

const testing = std.testing;

test "dependency-pins reads each project's manifest, and none of a fetched package" {
    try testing.expectEqualStrings("build.zig.zon", config.root_manifest);
    try testing.expect(config.scope.applies("examples/client_certificate/build.zig.zon"));
    try testing.expect(config.scope.applies("tools/consumer/build.zig.zon"));
    try testing.expect(config.scope.applies("bench/router/build.zig.zon"));
    try testing.expect(!config.scope.applies("examples/harness/zig-pkg/stdx/build.zig.zon"));
    try testing.expect(!config.scope.applies("bench/instructions.zon"));
}
