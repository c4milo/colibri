//! The example projects of `examples/` (decision 181). Each is a Zig project of its own whose
//! `build.zig.zon` fetches colibri by URL, as a user's project does. So this build runs each
//! project's build as a child process:
//!
//! - with `--fork` naming this tree, so the project builds this tree's colibri in place of the
//!   commit it pins, and a change that breaks an example fails its own commit;
//! - with `--system` naming this tree's `zig-pkg`, and with this tree's caches, so each package is
//!   fetched once and each module compiled once.
//!
//! `zig build examples` runs `zig build test` in each project, and `zig build example-<name>` runs
//! one project's `run`. `tools/examples_fetch_check.sh` builds each project as a user does, with no
//! fork.
const std = @import("std");

/// One project of `examples/`: its folder, and what its `run` shows.
pub const Project = struct { name: []const u8, description: []const u8 };

/// The package the examples run over, which `zig build examples` tests and which has no `run`.
pub const harness = "harness";

/// Each example, in the order examples/README.md lists them. Two bind a loopback port through
/// `colibri`: `colibri_server` and `colibri_attached_rotor` (decisions 159 and 205). One listens on
/// Unix sockets: `colibri_unix_socket` (decision 209). Every other one runs over the harness's
/// in-memory links.
pub const projects = [_]Project{
    .{ .name = "colibri_server", .description = "Run colibri.Server and colibri.Client on colibri's own Rotor loop" },
    .{ .name = "colibri_hosted", .description = "Run a hosted server and client in memory" },
    .{ .name = "colibri_attached_rotor", .description = "Run a server, a client and a long job on the program's own Rotor reactor" },
    .{ .name = "colibri_unix_socket", .description = "Serve HTTP/2 on two Unix sockets of the program's" },
    .{ .name = "server_exchange", .description = "Run server.Engine over TCP and QUIC with a server.Router" },
    .{ .name = "server_stream", .description = "Run a stream route that answers as the body arrives" },
    .{ .name = "server_form", .description = "Read two forms by hand and by field name" },
    .{ .name = "server_signup", .description = "Run a sign-up service on a route's .form" },
    .{ .name = "form_reader", .description = "Read forms with http.FormReader and no router" },
    .{ .name = "client_exchange", .description = "Run a client.ConnectionPool over QUIC and TCP" },
    .{ .name = "client_pool", .description = "Run a pool of four TCP connections over h11" },
    .{ .name = "client_stream", .description = "Stream request and response bodies with trailers" },
    .{ .name = "websocket", .description = "Run a WebSocket echo through a stream route and a pool" },
    .{ .name = "h11_exchange", .description = "Run the h11 module by itself" },
    .{ .name = "h2_exchange", .description = "Run the h2 module by itself" },
    .{ .name = "s3_object", .description = "Write, read, list and delete an object with the s3 module" },
    .{ .name = "sigv4_request", .description = "Sign a request to a service of AWS with the sigv4 module" },
    .{ .name = "client_certificate", .description = "Identify each side of a TLS connection by the pin of its key" },
    .{ .name = "server_trace", .description = "Trace requests, and send the spans to a collector" },
    .{ .name = "dnssec_check", .description = "Check an RRSIG and a DS digest with the dnssec module" },
};

/// The folder where Zig 0.16 keeps the packages a project fetched. A person who builds a project
/// in its folder, as a user does, fetches them there, and `zig build fmt` leaves each one out.
pub const package_directory = "zig-pkg";

pub fn add(b: *std.Build, optimize: std.builtin.OptimizeMode) void {
    const all = b.step("examples", "Run zig build test in each example project (decision 181)");
    // The harness names no colibri, and Zig refuses a `--fork` that replaces no package.
    all.dependOn(&child(b, optimize, harness, "test", .harness).step);
    for (projects) |project| {
        all.dependOn(&child(b, optimize, project.name, "test", .example).step);
        const step = b.step(b.fmt("example-{s}", .{project.name}), project.description);
        step.dependOn(&child(b, optimize, project.name, "run", .example).step);
    }
}

/// The two steps that `add_fmt` adds.
pub const Fmt = struct {
    fmt: *std.Build.Step,
    exclude_check: *std.Build.Step,
};

/// `zig build fmt`: `zig fmt --check` over `paths`, with each project's `zig-pkg/` left out, and
/// `zig build fmt-exclude-check`, which `zig build test` runs. The check runs the same command over
/// a tree whose example has a `zig-pkg/` with a file that does not parse, and it must pass.
pub fn add_fmt(b: *std.Build, paths: []const []const u8) Fmt {
    const fmt = b.step("fmt", "Check formatting of every Zig source, each example's zig-pkg/ left out");
    fmt.dependOn(&fmt_run(b, paths, b.path(".")).step);
    const tree = b.addWriteFiles();
    const clean = "pub fn spin() void {}\n";
    for (paths) |path| {
        _ = tree.add(if (std.mem.endsWith(u8, path, ".zig")) path else b.fmt("{s}/spin.zig", .{path}), clean);
    }
    _ = tree.add(b.fmt("examples/{s}/{s}/package/broken.zig", .{ projects[0].name, package_directory }), "fn broken( {\n");
    const check = b.step("fmt-exclude-check", "Check that zig build fmt leaves out each example's zig-pkg/");
    check.dependOn(&fmt_run(b, paths, tree.getDirectory()).step);
    return .{ .fmt = fmt, .exclude_check = check };
}

/// `zig fmt --check` over `paths`, from `root`, with the `zig-pkg/` of each project left out.
fn fmt_run(b: *std.Build, paths: []const []const u8, root: std.Build.LazyPath) *std.Build.Step.Run {
    const run = b.addSystemCommand(&.{ b.graph.zig_exe, "fmt", "--check" });
    run.addArgs(paths);
    run.addArgs(&.{ "--exclude", b.fmt("examples/{s}/{s}", .{ harness, package_directory }) });
    for (projects) |project| {
        run.addArgs(&.{ "--exclude", b.fmt("examples/{s}/{s}", .{ project.name, package_directory }) });
    }
    run.setCwd(root);
    run.has_side_effects = true;
    return run;
}

/// What a project of `examples/` is: an example, which depends on colibri, or the harness.
const Kind = enum { example, harness };

/// `zig build <step>` in `examples/<name>`, an example against this tree, with this tree's packages
/// and caches, and the release mode of this build.
fn child(b: *std.Build, optimize: std.builtin.OptimizeMode, name: []const u8, step: []const u8, kind: Kind) *std.Build.Step.Run {
    const run = b.addSystemCommand(&.{ b.graph.zig_exe, "build", step });
    if (kind == .example) run.addArg(b.fmt("--fork={s}", .{b.pathFromRoot(".")}));
    run.addArgs(&.{ "--system", b.pathFromRoot(package_directory) });
    run.addArgs(&.{ "--cache-dir", b.pathFromRoot(".zig-cache") });
    if (b.graph.global_cache_root.path) |path| run.addArgs(&.{ "--global-cache-dir", path });
    if (optimize == .ReleaseSafe) run.addArg("-Drelease");
    run.setCwd(b.path(b.fmt("examples/{s}", .{name})));
    run.has_side_effects = true;
    return run;
}
