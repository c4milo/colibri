//! `zig build colibri-hosted-check` (design §8 step 44k, decision 159): the `colibri` module as a
//! dependent that passes no `.rotor = true` gets it, with no import of Rotor. Five cases of
//! `zig build colibri-loop-check` compile against it:
//! - `hosted_init` must compile and run to its end: a `.hosted` server and client need no Rotor.
//! - `private_server_turn` and `private_client_turn` name `colibri.Server(.{ .reactor = .private })` and
//!   `colibri.Client(.{ .reactor = .private })`, and `attached_server_turn` and `attached_client_turn` name the same
//!   with `.attached` (decision 205). Each must fail to compile with colibri's message, which names
//!   the option to pass.
//!
//! `zig build test` runs the step, because its name ends in `-check` (build/check_steps.zig).
const std = @import("std");
const modules = @import("modules.zig");
const colibri_loop_check = @import("colibri_loop_check.zig");
const modules_colibri = @import("modules_colibri.zig");

/// The message of `host.require_rotor` (src/colibri/host.zig).
const no_rotor_private = "colibri: .private runs on Rotor; pass .rotor = true to b.dependency(\"colibri\", ...)";
const no_rotor_attached = "colibri: .attached runs on Rotor; pass .rotor = true to b.dependency(\"colibri\", ...)";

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
    .{ .name = "attached_server_turn", .message = no_rotor_attached, .file = colibri_loop_check.attached_file },
    .{ .name = "attached_client_turn", .message = no_rotor_attached, .file = colibri_loop_check.attached_file },
};

/// Adds `zig build colibri-hosted-check` and returns its step, which `zig build test` depends on.
pub fn add(
    b: *std.Build,
    graph: modules.Modules,
    rotor: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step {
    const step = b.step("colibri-hosted-check", "Require .hosted to build with no Rotor, and .private and .attached to fail with colibri's message");
    const colibri = modules_colibri.add_without_rotor(b, modules_colibri.imports_of(graph), target, optimize);
    for (cases) |case| {
        const program = colibri_loop_check.add_program(b, graph, colibri, rotor, b.fmt("colibri_hosted_{s}", .{case.name}), case.name, case.file, target, optimize);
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
