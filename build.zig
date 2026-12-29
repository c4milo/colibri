//! Build graph for colibri (docs/design.md §8 step 0): `zig build` compiles every module,
//! `zig build lint` scores every function's cognitive complexity and runs the rules of tools/lint
//! over the tree, `zig build test` runs the lint and then every module's unit tests, and
//! `zig build test-<module>` runs one module's tests with nothing else in the graph, which is
//! what a mutation is measured against.
//!
//! `zig build graph-check` is step 0's own check: it compiles a source that imports `http` from
//! inside `src/quic/` and requires the compile to fail. This shows invariant 26 is enforced
//! by the build rather than by review.
//!
//! `zig build huffman-table` and `zig build golden` rewrite the generated sources of step 1, and
//! `zig build test` checks both against their sources; build/generated.zig wires them.
//!
//! `zig build lint-commits` checks the commit messages this branch adds and `zig build hooks`
//! points this clone's core.hooksPath at .githooks; neither is part of `zig build test`, because
//! commit shape is a property of the history, not of the code.
//!
//! `zig build guide` installs pepegrillo's guides: its performance method and its API guide.
//!
//! `zig build line-coverage` counts the lines of each library module that its tests run, under
//! kcov on Linux; build/line_coverage.zig wires it.
//!
//! The library has two dependencies: chapulin, its TLS stack (decision 94), and stdx, its gzip and
//! deflate decoders (decision 90). Adding another needs the owner (CLAUDE.md, Ask before). The
//! tools take lazy packages, pepegrillo first, which only the root build requests, so a project
//! depending on colibri never fetches them (decision 36). Rotor is lazy too: a dependent fetches it
//! only when it passes `.rotor = true`, for the `.private` and `.attached` kinds of the `colibri` module
//! (decisions 159 and 205). The module graph is build/modules.zig.
const std = @import("std");
const assert = std.debug.assert;
const modules = @import("build/modules.zig");
const modules_test_roots = @import("build/modules_test_roots.zig");
const modules_testing_udp = @import("build/modules_testing_udp.zig");
const generated = @import("build/generated.zig");
const lint = @import("build/lint.zig");
const vectors = @import("build/vectors.zig");
const examples = @import("build/examples.zig");
const bench = @import("build/bench.zig");
const instructions = @import("build/instructions.zig");
const router_check = @import("build/router_check.zig");
const colibri_loop_check = @import("build/colibri_loop_check.zig");
const colibri_hosted_check = @import("build/colibri_hosted_check.zig");
const check_steps = @import("build/check_steps.zig");
const fuzz = @import("build/fuzz.zig");
const line_coverage = @import("build/line_coverage.zig");
const verify = @import("build/verify.zig");

/// Every directory `zig build lint` scores and `zig build fmt` checks, beside build.zig itself.
const source_directories = [_][]const u8{ "bench", "build", "examples", "spec/sapo", "src", "tools" };

/// Every directory the tools/lint rules read: the sources above plus the documents, which the
/// markdown rule covers.
const lint_rule_directories = [_][]const u8{ "bench", "build", "examples", "spec/sapo", "src", "tools", "docs" };

/// Every file the tools/lint rules read beside those directories: the Markdown files at the
/// repository root, which the markdown rule covers. No directory above holds them, so a new one
/// joins this list.
const lint_rule_files = [_][]const u8{ "CLAUDE.md", "CONTRIBUTING.md", "README.md", "REVIEW.md", "SECURITY.md" };

/// Every tool built on pepegrillo whose own tests `zig build test` runs; build/generated.zig and build/vectors.zig hook in the tests of the generator and vectors tools. A build that does not run the checkers' own
/// tests lets a rule lose its own test without the build reporting it.
const tool_test_roots = [_][]const u8{
    "tools/lint/main.zig",
    "tools/cognitive_complexity.zig",
    "tools/commit_lint.zig",
    "tools/tla.zig",
};

/// The git revision range `zig build lint-commits` checks.
const commit_lint_range = "origin/main..HEAD";

/// The directory `zig build hooks` points this clone's core.hooksPath at.
const hooks_directory = ".githooks";

/// The pre-push hook: a copy of pepegrillo's, which `zig build test` compares byte for byte.
const pre_push_hook = hooks_directory ++ "/pre-push";

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Assertions stay on in production (CLAUDE.md non-negotiable 4), so the build offers Debug
    // and ReleaseSafe only: `-Drelease` selects ReleaseSafe, and the `-Doptimize` option that
    // would admit ReleaseFast or ReleaseSmall is never declared.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    assert(optimize == .Debug or optimize == .ReleaseSafe);

    const graph = modules.add(b, target, optimize);

    // Everything below is colibri's own build: the tests, the checks and the tools. A project that
    // depends on colibri stops here, before the tools request pepegrillo.
    if (b.pkg_hash.len != 0) return;
    const pepegrillo_dependency = b.lazyDependency("pepegrillo", .{}) orelse return;
    const pepegrillo = pepegrillo_dependency.module("pepegrillo");
    // `zig build guide`: pepegrillo's step installs its guides, at the commit build.zig.zon pins, to
    // zig-out/docs/: the performance method to performance/ and the API guide to api.md.
    const pepegrillo_build = b.lazyImport(@This(), "pepegrillo") orelse return;
    pepegrillo_build.add_guide_step(b, pepegrillo_dependency);
    // Decision 58: Rotor is the loop of `src/testing/`'s endpoints, and the examples, which run
    // with `--system` naming this tree's `zig-pkg`, need it there (decision 181). So colibri's own
    // build asks for the lazy package here whatever the option `rotor` says: the option decides the
    // `colibri` module alone (decision 159).
    const rotor = modules.rotor_module(b, target, optimize) orelse return;
    // Design §8 step 16b: the UDP endpoint's sessions are `tls`'s, over the `KEYLOG=on` objects.
    const testing_udp = modules_testing_udp.add(b, graph, rotor, target, optimize);
    // The QUIC Interop Runner's endpoint is the same program, under the name its image copies. It
    // pins the server's key, because the runner's certificates fail the Web PKI profile (the
    // owner's ruling of 2026-09-26, design §8 step 16b).
    add_interop_endpoint_step(b, testing_udp);
    // https://github.com/c4milo/colibri/issues/61 amends decision 58: the h2 endpoints run on
    // Rotor's loop too.
    graph.testing.addImport("rotor", rotor);
    graph.testing_client.addImport("rotor", rotor);
    // Decision 181: each example is a project of its own, which this build runs against this tree.
    examples.add(b, optimize);
    // The owner's ruling of 2026-09-28: the test identity, which `tls_keylog`, `sim_run` and the
    // roots the tests of `tls`, `server` and `client` compile from import, and no packaged
    // module does. It is made here, in colibri's own build alone.
    const testdata = modules_test_roots.add_testdata(b, graph, target, optimize);

    const install_step = b.getInstallStep();
    const test_step = b.step("test", "Run the lint, then every module's unit tests");
    const lint_step = lint.add(b, .{
        .source_directories = &source_directories,
        .rule_directories = &lint_rule_directories,
        .rule_files = &lint_rule_files,
        .complexity = b.addExecutable(.{
            .name = "cognitive_complexity",
            .root_module = tool_module(b, pepegrillo, "tools/cognitive_complexity.zig"),
        }),
        .rules = b.addExecutable(.{
            .name = "lint",
            .root_module = tool_module(b, pepegrillo, "tools/lint/main.zig"),
        }),
    });
    test_step.dependOn(lint_step);

    // The tests of `tls`, `server` and `client` compile from roots that add the test identity,
    // which no packaged module imports (build/modules_test_roots.zig).
    const unit_test_modules = [_]struct { name: []const u8, module: *std.Build.Module }{
        .{ .name = "core", .module = graph.core },
        .{ .name = "wire", .module = graph.wire },
        .{ .name = "http", .module = graph.http },
        .{ .name = "tls-provider", .module = graph.tls_provider },
        .{ .name = "crypto", .module = graph.crypto },
        .{ .name = "qlog", .module = graph.qlog },
        .{ .name = "hpack", .module = graph.hpack },
        .{ .name = "qpack", .module = graph.qpack },
        .{ .name = "quic", .module = graph.quic },
        .{ .name = "h2", .module = graph.h2 },
        .{ .name = "h3", .module = graph.h3 },
        .{ .name = "h11", .module = graph.h11 },
        .{ .name = "websocket", .module = graph.websocket },
        .{ .name = "sigv4", .module = graph.sigv4 },
        .{ .name = "s3", .module = graph.s3 },
        .{ .name = "tls", .module = modules_test_roots.test_root(b, graph.tls, testdata) },
        .{ .name = "tls-keylog", .module = graph.tls_keylog },
        .{ .name = "dnssec", .module = graph.dnssec },
        .{ .name = "server", .module = modules_test_roots.server_test_root(b, graph.server, testdata) },
        .{ .name = "client", .module = modules_test_roots.client_test_root(b, graph.client, testdata, graph.stdx) },
        .{ .name = "colibri", .module = modules_test_roots.test_root(b, graph.colibri, testdata) },
        .{ .name = "sim", .module = graph.sim },
        .{ .name = "sim-run", .module = graph.sim_run },
        .{ .name = "sim-run-quic", .module = graph.sim_run_quic },
        .{ .name = "golden", .module = graph.golden },
        .{ .name = "testing", .module = graph.testing },
        .{ .name = "testing-client", .module = graph.testing_client },
        .{ .name = "testing-tls", .module = graph.testing_tls },
        .{ .name = "testing-tls-server", .module = graph.testing_tls_server },
        .{ .name = "testing-quic", .module = graph.testing_quic },
        .{ .name = "testing-qif", .module = graph.testing_qif },
        .{ .name = "testing-udp", .module = testing_udp },
    };
    // Decision 144: `-Dfuzz` builds the unit tests with Zig's runner, one line fixed, so that
    // `zig build test-<module> -Dfuzz --fuzz` runs the fuzzer.
    const fuzz_runner = if (b.option(bool, "fuzz", "Build the unit tests with the runner --fuzz needs (decision 144)") orelse false) fuzz.test_runner(b) else null;
    var golden_tests: ?*std.Build.Step = null;
    for (unit_test_modules) |entry| {
        const unit_tests = b.addTest(.{ .name = entry.name, .root_module = entry.module, .test_runner = fuzz_runner });
        install_step.dependOn(&unit_tests.step);
        const run = &b.addRunArtifact(unit_tests).step;
        test_step.dependOn(run);
        add_narrow_test_step(b, entry.name).dependOn(run);
        if (entry.module == graph.golden) golden_tests = run;
    }
    line_coverage.add(b, pepegrillo, optimize, &unit_test_modules);

    // The tools verify the tree, so they run on the host in Debug: a tool never ships.
    const tool_test_step = add_narrow_test_step(b, "tools");
    for (tool_test_roots) |root| {
        const tool_tests = b.addTest(.{
            .name = std.fs.path.stem(root),
            .root_module = tool_module(b, pepegrillo, root),
        });
        const run = &b.addRunArtifact(tool_tests).step;
        test_step.dependOn(run);
        tool_test_step.dependOn(run);
    }

    generated.add(b, .{
        .test_step = test_step,
        .tool_test_step = tool_test_step,
        .golden_tests = golden_tests.?,
    });

    // Decision 75: the QPACK vectors are a lazy package, fetched once and requested here, where
    // a project that depends on colibri never reaches.
    const qifs = b.lazyDependency("qifs", .{}) orelse return;
    vectors.add(b, .{ .test_step = test_step, .tool_test_step = tool_test_step }, qifs.path(""));

    test_step.dependOn(add_graph_check_step(b));
    test_step.dependOn(router_check.add(b, graph, target, optimize));
    test_step.dependOn(router_check.add_hidden(b, graph.server));
    test_step.dependOn(colibri_loop_check.add(b, graph, rotor, target, optimize));
    test_step.dependOn(colibri_hosted_check.add(b, graph, rotor, target, optimize));
    test_step.dependOn(add_hook_check_step(b, pepegrillo_dependency));
    add_sim_step(b, graph.sim_run);
    // Design §8 step 13: the benchmarks, whose memory table `zig build test` checks.
    bench.add(b, graph, test_step, target, optimize);
    // Design §8 step 129: the instructions of a WebSocket echo, which `tools/ci.sh` holds.
    const instructions_tests = instructions.add(b, target, pepegrillo, test_step);
    test_step.dependOn(instructions_tests);
    tool_test_step.dependOn(instructions_tests);
    add_http_server_step(b, graph.testing);
    add_http_client_step(b, graph.testing_client);
    add_tls_handshake_step(b, graph.testing_tls);
    add_tls_accept_step(b, graph.testing_tls_server);
    add_quic_loopback_step(b, graph.testing_quic);
    add_qif_step(b, graph.testing_qif);
    add_quic_udp_step(b, testing_udp);
    add_commit_lint_step(b, pepegrillo, install_step);
    add_tla_step(b, pepegrillo);
    add_lean_step(b, pepegrillo);
    // Decision 197: sapo's proofs of spec/sapo/ under CBMC, outside `zig build test`.
    verify.add(b, @This(), graph);
    add_hooks_step(b);

    // A person who builds an example in its folder fetches its packages there (decision 181).
    const fmt = examples.add_fmt(b, &(.{"build.zig"} ++ source_directories));
    test_step.dependOn(fmt.exclude_check);

    const pre_push = b.step("pre-push", "Run the quick checks that " ++ pre_push_hook ++ " runs");
    pre_push.dependOn(fmt.fmt);
    pre_push.dependOn(lint_step);

    // After every step is made: `zig build test` fails when it does not run a `-check` step.
    check_steps.require(b, test_step);
}

/// `zig build test-<name>`: the tests of one module, or of the tools, with nothing else in the
/// graph. `zig build test` is the check that must pass; these steps are the inner loop of a
/// mutation, which is run against the narrowest target that can catch it.
fn add_narrow_test_step(b: *std.Build, name: []const u8) *std.Build.Step {
    return b.step(
        b.fmt("test-{s}", .{name}),
        b.fmt("Run the {s} tests alone, with nothing else in the graph", .{name}),
    );
}

/// A module compiled for the build host in Debug: every tool, and nothing else.
fn host_module(b: *std.Build, root_source_file: []const u8) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(root_source_file),
        .target = b.graph.host,
        .optimize = .Debug,
    });
}

/// A host module that imports `pepegrillo`: every tool built on pepegrillo's engines.
fn tool_module(
    b: *std.Build,
    pepegrillo: *std.Build.Module,
    root_source_file: []const u8,
) *std.Build.Module {
    const module = host_module(b, root_source_file);
    module.addImport("pepegrillo", pepegrillo);
    return module;
}

/// `zig build graph-check`: design §8 step 0's check. A module can import only what
/// build/modules.zig gives it, and the way to show that is to try the import that must fail.
/// `tools/graph_check.zig` first compiles the control `tools/fixtures/quic_imports_core.zig` as a
/// module of the `quic` shape and requires it to compile, then compiles one fixture per forbidden
/// module, `quic_imports_http.zig`, `quic_imports_h2.zig`, `quic_imports_h3.zig`,
/// `quic_imports_h11.zig`, `quic_imports_hpack.zig`, `quic_imports_qpack.zig` and
/// `quic_imports_websocket.zig`, and requires each
/// compile to fail with an unknown-module error. A check that asserted the rule in a linter would
/// only be checking what the source says; this checks what
/// the build does.
fn add_graph_check_step(b: *std.Build) *std.Build.Step {
    const check = b.addExecutable(.{
        .name = "graph_check",
        .root_module = host_module(b, "tools/graph_check.zig"),
    });
    const check_run = b.addRunArtifact(check);
    check_run.addArg(b.graph.zig_exe);
    check_run.addDirectoryArg(b.path("src"));
    check_run.addDirectoryArg(b.path("tools/fixtures"));
    // Re-run the check when the graph it checks changes, not only when the tool does.
    check_run.addFileInput(b.path("build/modules.zig"));

    const step = b.step("graph-check", "Require that src/quic/ cannot import an HTTP module");
    step.dependOn(&check_run.step);
    return step;
}

/// `zig build hook-check`: .githooks/pre-push must be byte-identical to the hook of the pinned
/// pepegrillo. After a pepegrillo bump, copy the new hook over it.
fn add_hook_check_step(b: *std.Build, pepegrillo: *std.Build.Dependency) *std.Build.Step {
    const compare = b.addSystemCommand(&.{"cmp"});
    compare.addFileArg(pepegrillo.path("hooks/pre-push"));
    compare.addFileArg(b.path(pre_push_hook));
    const step = b.step(
        "hook-check",
        "Require " ++ pre_push_hook ++ " to match pepegrillo's hooks/pre-push; copy it when not",
    );
    step.dependOn(&compare.step);
    return step;
}

/// `zig build lint-commits`: the Conventional Commit rules of CLAUDE.md over the commits this
/// branch adds. Not part of `zig build test`: commit shape is a property of the history.
/// `zig build install-commit-lint` installs the linter alone, which .githooks/pre-push runs when
/// zig-out/bin/commit_lint is missing.
fn add_commit_lint_step(
    b: *std.Build,
    pepegrillo: *std.Build.Module,
    install_step: *std.Build.Step,
) void {
    const tool = b.addExecutable(.{
        .name = "commit_lint",
        .root_module = tool_module(b, pepegrillo, "tools/commit_lint.zig"),
    });
    const install_tool = b.addInstallArtifact(tool, .{});
    install_step.dependOn(&install_tool.step);
    const install_tool_step = b.step("install-commit-lint", "Install the commit-message linter alone");
    install_tool_step.dependOn(&install_tool.step);
    const run = b.addRunArtifact(tool);
    run.addArgs(&.{ "--range", commit_lint_range });
    const step = b.step("lint-commits", "Check the commit messages this branch adds");
    step.dependOn(&run.step);
}

/// `zig build tla [-- <configuration>...]`: pepegrillo's TLC runner over the TLA+ models in
/// spec/tla/ (decision 67). Not part of `zig build test`: TLC needs Java, which tools/ci.sh looks
/// for before it runs this.
fn add_tla_step(b: *std.Build, pepegrillo: *std.Build.Module) void {
    const tool = b.addExecutable(.{
        .name = "tla",
        .root_module = tool_module(b, pepegrillo, "tools/tla.zig"),
    });
    const run = b.addRunArtifact(tool);
    if (b.args) |arguments| run.addArgs(arguments);
    run.setCwd(b.path("."));
    run.has_side_effects = true;
    const step = b.step("tla", "Model-check the TLA+ specifications in spec/tla/ with TLC");
    step.dependOn(&run.step);
}

/// `zig build lean [-- write]`: pepegrillo's lake runner over the Lean proofs in spec/lean/, then
/// the check that the vector files the Zig tests read are what the proved definitions give
/// (decision 77). Not part of `zig build test`: it needs lake, from elan or a Lean release, which
/// tools/ci.sh looks for.
fn add_lean_step(b: *std.Build, pepegrillo: *std.Build.Module) void {
    const tool = b.addExecutable(.{
        .name = "lean",
        .root_module = tool_module(b, pepegrillo, "tools/lean.zig"),
    });
    const run = b.addRunArtifact(tool);
    if (b.args) |arguments| run.addArgs(arguments);
    run.setCwd(b.path("."));
    run.has_side_effects = true;
    const step = b.step("lean", "Build the Lean proofs in spec/lean/ and check the vectors they give");
    step.dependOn(&run.step);
}

/// `zig build sim -- <arguments>`: the simulator's command line (src/sim/run_main.zig), built in
/// the mode `-Drelease` selects, so one seed can be replayed in either.
fn add_sim_step(b: *std.Build, sim_run: *std.Build.Module) void {
    const simulator = b.addExecutable(.{ .name = "sim", .root_module = sim_run });
    const run = b.addRunArtifact(simulator);
    if (b.args) |arguments| run.addArgs(arguments);
    const step = b.step("sim", "Run the simulator: --<check>-seed <hex> or --<check>-check [seeds]");
    step.dependOn(&run.step);
}

/// The server of design §9, which `tools/h2spec.sh` runs the pinned suite against. It is built
/// from the `testing` module and is never part of the library.
fn add_http_server_step(b: *std.Build, testing: *std.Build.Module) void {
    const server = b.addExecutable(.{ .name = "http-server", .root_module = testing });
    const run = b.addRunArtifact(server);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("http-server", "Run the test-only server: -- --port <port> [--tls <identity-prefix>]");
    step.dependOn(&run.step);
    b.installArtifact(server);
}

/// The client of design §9, which `tools/h2_interop.sh` runs against other implementations'
/// servers. It is built from the `testing_client` module and is never part of the library.
fn add_http_client_step(b: *std.Build, testing_client: *std.Build.Module) void {
    const client = b.addExecutable(.{ .name = "http-client", .root_module = testing_client });
    const run = b.addRunArtifact(client);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("http-client", "Run the test-only client: -- --port <port> --get <path>");
    step.dependOn(&run.step);
    b.installArtifact(client);
}

/// `zig build tls-handshake -- <port> <spki-path> <hostname>`: one TLS 1.3 handshake against a
/// server that is not colibri's, which is the first half of design §8 step 5's check. It needs a
/// listening peer, so it is never part of `zig build test`.
fn add_tls_handshake_step(b: *std.Build, testing_tls: *std.Build.Module) void {
    const check = b.addExecutable(.{ .name = "tls-handshake", .root_module = testing_tls });
    const run = b.addRunArtifact(check);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("tls-handshake", "Run one TLS handshake against a peer: -- <port> <spki> <host>");
    step.dependOn(&run.step);
    b.installArtifact(check);
}

/// `zig build tls-accept -- <port> <identity-prefix>`: one TLS 1.3 handshake as the server
/// against a client that is not colibri's, then one record each way, which is the second half of
/// design §8 step 5's check. It needs a peer that connects, so it is never part of `zig build
/// test`.
fn add_tls_accept_step(b: *std.Build, testing_tls_server: *std.Build.Module) void {
    const check = b.addExecutable(.{ .name = "tls-accept", .root_module = testing_tls_server });
    const run = b.addRunArtifact(check);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("tls-accept", "Accept one TLS handshake from a peer: -- <port> <identity-prefix>");
    step.dependOn(&run.step);
    b.installArtifact(check);
}

/// `zig build quic-loopback -- <identity-prefix> <hostname> <unix-seconds>`: one QUIC handshake and
/// one stream between two colibri connections over chapulin, in one process. It needs an identity a
/// Go program mints, so it is never part of `zig build test`.
fn add_quic_loopback_step(b: *std.Build, testing_quic: *std.Build.Module) void {
    const check = b.addExecutable(.{ .name = "quic-loopback", .root_module = testing_quic });
    const run = b.addRunArtifact(check);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("quic-loopback", "Run colibri's QUIC client and server over chapulin: -- <identity> <host> <seconds>");
    step.dependOn(&run.step);
    b.installArtifact(check);
}

/// `zig build quic-udp -- server|client ...`: design §9's UDP QUIC endpoint, as the hq-interop
/// server or client, over chapulin's `TRANSPORT=quic-nonblocking ROLE=both` object.
/// `zig build qif -- encode|decode ...`: design §9's two QPACK command-line tools, for the QIF
/// interop of step 11.
fn add_qif_step(b: *std.Build, testing_qif: *std.Build.Module) void {
    const tool = b.addExecutable(.{ .name = "qif", .root_module = testing_qif });
    const run = b.addRunArtifact(tool);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("qif", "Run a QIF tool: -- encode|decode <input> <output> <capacity> <blocked> [<ack>]");
    step.dependOn(&run.step);
    b.installArtifact(tool);
}

fn add_quic_udp_step(b: *std.Build, testing_udp: *std.Build.Module) void {
    const endpoint = b.addExecutable(.{ .name = "quic-udp", .root_module = testing_udp });
    const run = b.addRunArtifact(endpoint);
    if (b.args) |args| run.addArgs(args);
    const step = b.step("quic-udp", "Run the UDP QUIC endpoint: -- server|client ...");
    step.dependOn(&run.step);
    b.installArtifact(endpoint);
}

/// `zig build interop-endpoint`: installs the UDP QUIC endpoint as `quic-udp-interop`, which
/// `tools/quic_interop/Dockerfile` copies into the runner's image.
fn add_interop_endpoint_step(b: *std.Build, module: *std.Build.Module) void {
    const endpoint = b.addExecutable(.{ .name = "quic-udp-interop", .root_module = module });
    const step = b.step("interop-endpoint", "Install the UDP QUIC endpoint for the QUIC Interop Runner");
    step.dependOn(&b.addInstallArtifact(endpoint, .{}).step);
}

fn add_hooks_step(b: *std.Build) void {
    const run = b.addSystemCommand(&.{ "git", "config", "core.hooksPath", hooks_directory });
    const step = b.step("hooks", "Point this clone's core.hooksPath at " ++ hooks_directory);
    step.dependOn(&run.step);
}
