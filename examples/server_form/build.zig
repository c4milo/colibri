//! The `server_form` example (decision 181), a Zig project of its own. `zig build run` and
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
    // The stdx colibri pins, with the options colibri gives it, so the program links one stdx.
    // The program exports stdx's vector `memset` (stdx's decision 41 as amended).
    const stdx = b.dependency("stdx", .{ .target = target, .release = release, .crypto = true });
    const run_step = b.step("run", "Run the example");
    const test_step = b.step("test", "Run the example, which fails on a wrong byte");
    const server_form = b.addExecutable(.{ .name = "server_form", .root_module = b.createModule(.{
        .root_source_file = b.path("server_form.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "colibri", .module = colibri.module("colibri") },
            .{ .name = "harness", .module = harness.module("harness") },
            .{ .name = "stdx", .module = stdx.module("stdx") },
        },
    }) });
    const run_server_form = b.addRunArtifact(server_form);
    run_step.dependOn(&run_server_form.step);
    test_step.dependOn(&run_server_form.step);
    const server_form_fields = b.addExecutable(.{ .name = "server_form_fields", .root_module = b.createModule(.{
        .root_source_file = b.path("server_form_fields.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "colibri", .module = colibri.module("colibri") },
            .{ .name = "harness", .module = harness.module("harness") },
            .{ .name = "stdx", .module = stdx.module("stdx") },
        },
    }) });
    const run_server_form_fields = b.addRunArtifact(server_form_fields);
    run_step.dependOn(&run_server_form_fields.step);
    test_step.dependOn(&run_server_form_fields.step);
}
