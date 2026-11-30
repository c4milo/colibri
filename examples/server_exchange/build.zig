//! The `server_exchange` example (decision 181), a Zig project of its own. `zig build run` and
//! `zig build test` run it, and it fails on a wrong byte. See README.md.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Assertions stay on, as in colibri: Debug, or ReleaseSafe with `-Drelease`.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    const release = optimize == .ReleaseSafe;
    const colibri = b.dependency("colibri", .{ .target = target, .release = release });
    // The in-memory links the example runs over, in place of sockets.
    const harness = b.dependency("harness", .{ .target = target, .release = release });
    // The stdx colibri pins, with the options colibri gives it, so the program links one stdx
    // and one chapulin, and makes the one `stdx.crypto.Context` its TLS values hold.
    const stdx = b.dependency("stdx", .{ .target = target, .release = release, .crypto = true });
    // This example's own TLS identity, test-only (tls/identity.zig).
    const identity = b.createModule(.{ .root_source_file = b.path("tls/identity.zig") });
    const run_step = b.step("run", "Run the example");
    const test_step = b.step("test", "Run the example, which fails on a wrong byte");
    const program = b.addExecutable(.{ .name = "server_exchange", .root_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "colibri", .module = colibri.module("colibri") },
            .{ .name = "harness", .module = harness.module("harness") },
            .{ .name = "stdx", .module = stdx.module("stdx") },
            .{ .name = "identity", .module = identity },
        },
    }) });
    const run_program = b.addRunArtifact(program);
    run_step.dependOn(&run_program.step);
    test_step.dependOn(&run_program.step);
}
