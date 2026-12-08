//! The probe of an h11 call's cost (design §8 step 104). A project of its own that depends on the
//! colibri tree two levels up as a path package. `bench/call/run_time.sh` runs it from a copy
//! inside that tree's `.zig-cache`, so the packages that Zig fetches stay out of `bench/`.
//!   - `zig build probe -Dtarget=<linux target>` installs `call.zig` in ReleaseSafe, which passes
//!     one h11 request through `server.Engine` and `server.Router` a fixed number of times.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const colibri = b.dependency("colibri", .{ .target = target, .release = true });
    const probe_module = b.createModule(.{
        .root_source_file = b.path("call.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    // Decision 170: `colibri` is the one module of the package, and names `server` and `http`.
    probe_module.addImport("colibri", colibri.module("colibri"));
    const probe = b.addExecutable(.{ .name = "probe", .root_module = probe_module });
    b.step("probe", "Install the probe of an h11 call").dependOn(&b.addInstallArtifact(probe, .{}).step);
}
