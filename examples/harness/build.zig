//! The examples' harness (decision 181): a package, not an example. It exports `harness`, the
//! in-memory links each example runs over. Each example depends on it by path, and `zig build
//! test` builds its module.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Assertions stay on, as in colibri: Debug, or ReleaseSafe with `-Drelease`.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    // colibri asks for Rotor with these two options, so Zig gives both requests one package, and a
    // program links one Rotor.
    const rotor = b.dependency("rotor", .{ .target = target, .release = optimize == .ReleaseSafe });
    const harness = b.addModule("harness", .{
        .root_source_file = b.path("harness.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "rotor", .module = rotor.module("rotor") }},
    });
    const tests = b.addTest(.{ .root_module = harness });
    b.step("test", "Run the harness's tests").dependOn(&b.addRunArtifact(tests).step);
}
