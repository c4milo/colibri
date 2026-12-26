//! `zig build colibri-hosted-check` (design §8 step 44k, decision 159): the `colibri` module as a
//! dependent that passes no `.rotor = true` gets it, with no import of Rotor. Five cases of
//! `zig build colibri-loop-check` compile against it:
//! - `hosted_init` must compile and run to its end: a `.hosted` server and client need no Rotor.
//! - `private_server_turn` and `private_client_turn` name `colibri.Server(_, .private)` and
//!   `colibri.Client(_, .private)`, and `shared_server_turn` and `shared_client_turn` name the same
//!   with `.shared` (decision 204). Each must fail to compile with colibri's message, which names
//!   the option to pass.
//!
//! `zig build test` runs the step, because its name ends in `-check` (build/check_steps.zig).
const std = @import("std");
const modules = @import("modules.zig");
const colibri_loop_check = @import("colibri_loop_check.zig");
const modules_colibri = @import("modules_colibri.zig");

/// The message of `host.require_rotor` (src/colibri/host.zig).
const no_rotor_private = "colibri: .private runs on Rotor; pass .rotor = true to b.dependency(\"colibri\", ...)";
const no_rotor_shared = "colibri: .shared runs on Rotor; pass .rotor = true to b.dependency(\"colibri\", ...)";

const Case = struct {
    name: []const u8,
    /// Null when the case must compile and run to its end.
    message: ?[]const u8,
    file: []const u8 = "src/colibri/loop_check_test.zig",
};

const cases = [_]Case{
    .{ .name = "hosted_init", .message = null },
    .{ .name = "private_server_turn", .message = no_rotor_private },
    .{ .name = "private_client_turn", .message = no_rotor_private },
    .{ .name = "shared_server_turn", .message = no_rotor_shared, .file = colibri_loop_check.shared_file },
    .{ .name = "shared_client_turn", .message = no_rotor_shared, .file = colibri_loop_check.shared_file },
};

/// Adds `zig build colibri-hosted-check` and returns its step, which `zig build test` depends on.
pub fn add(
    b: *std.Build,
    graph: modules.Modules,
    rotor: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step {
    const step = b.step("colibri-hosted-check", "Require .hosted to build with no Rotor, and .private and .shared to fail with colibri's message");
    const colibri = modules_colibri.add_without_rotor(b, modules_colibri.imports_of(graph), target, optimize);
    for (cases) |case| {
        const options = b.addOptions();
        options.addOption([]const u8, "case", case.name);
        const loop_case = b.createModule(.{
            .root_source_file = b.path(case.file),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        loop_case.addImport("colibri", colibri);
        loop_case.addImport("server", graph.server);
        loop_case.addImport("client", graph.client);
        loop_case.addImport("tls", graph.tls);
        // Decision 175: each server's configuration holds a `stdx.crypto.Context`.
        loop_case.addImport("stdx", graph.stdx.module("stdx"));
        // The file names Rotor's reactor, and `colibri` still has none.
        if (std.mem.eql(u8, case.file, colibri_loop_check.shared_file)) loop_case.addImport("rotor", rotor);
        loop_case.addOptions("loop_case", options);
        const program = b.addExecutable(.{ .name = b.fmt("colibri_hosted_{s}", .{case.name}), .root_module = loop_case });
        if (case.message) |message| {
            // Zig fails the step when the compile succeeds, or when no error line holds the
            // message.
            program.expect_errors = .{ .contains = message };
            step.dependOn(&program.step);
        } else {
            step.dependOn(&b.addRunArtifact(program).step);
        }
    }
    return step;
}
