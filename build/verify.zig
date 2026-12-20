//! `zig build verify`: sapo's proofs of `spec/sapo/` under CBMC (decision 197). Each proof file
//! imports the library modules that it proves, as a program does, and CBMC checks each proof for
//! every value of its inputs. It is not part of `zig build test`.

const std = @import("std");
const Modules = @import("modules.zig").Modules;

/// Adds the step. `asking_build_zig` is colibri's build.zig, which names sapo in its manifest.
pub fn add(b: *std.Build, comptime asking_build_zig: type, graph: Modules) void {
    const step = b.step("verify", "Prove the sapo proofs of spec/sapo under CBMC");
    const sapo_build = b.lazyImport(asking_build_zig, "sapo") orelse return;
    const sapo_dependency = b.lazyDependency("sapo", .{}) orelse return;
    const proof_files = [_]struct { file: []const u8, imports: []const std.Build.Module.Import }{
        .{ .file = "spec/sapo/wire_proofs.zig", .imports = &.{.{ .name = "wire", .module = graph.wire }} },
        .{ .file = "spec/sapo/h11_proofs.zig", .imports = &.{.{ .name = "h11", .module = graph.h11 }} },
    };
    for (proof_files) |proof_file| {
        const run = sapo_build.add_proofs(b, sapo_dependency, .{
            .root_source_file = b.path(proof_file.file),
            .imports = proof_file.imports,
        });
        step.dependOn(&run.step);
    }
}
