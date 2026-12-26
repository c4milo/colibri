//! The `colibri_attached_rotor` example (decision 181), a Zig project of its own. `zig build run` and
//! `zig build test` run it, and it fails on a wrong byte. See README.md.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Assertions stay on, as in colibri: Debug, or ReleaseSafe with `-Drelease`.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    const release = optimize == .ReleaseSafe;
    // `.rotor = true` asks colibri for Rotor, which its `.attached` kind joins (decision 205).
    const colibri = b.dependency("colibri", .{ .target = target, .release = release, .rotor = true });
    // The stdx colibri pins, with the options colibri gives it, so the program links one stdx
    // and one chapulin, and makes the one `stdx.crypto.Context` its TLS values hold.
    const stdx = b.dependency("stdx", .{ .target = target, .release = release, .crypto = true });
    // The Rotor colibri pins, with the options colibri asks it with, so the program links one
    // Rotor.
    const rotor = b.dependency("rotor", .{ .target = target, .release = release });
    const run_step = b.step("run", "Run the example");
    const test_step = b.step("test", "Run the example, which fails on a wrong byte");
    const program = b.addExecutable(.{ .name = "colibri_attached_rotor", .root_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "colibri", .module = colibri.module("colibri") },
            .{ .name = "stdx", .module = stdx.module("stdx") },
            .{ .name = "rotor", .module = rotor.module("rotor") },
        },
    }) });
    const run_program = b.addRunArtifact(program);
    run_step.dependOn(&run_program.step);
    test_step.dependOn(&run_program.step);
}
