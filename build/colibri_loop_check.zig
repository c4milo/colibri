//! `zig build colibri-loop-check` (design §8 step 44d, decision 159): what the compiler and a run
//! must refuse in `colibri.Server` and `colibri.Client`, from `src/colibri/loop_check_test.zig`, and
//! for `.shared` from `src/colibri/rotor_host_shared_loop_check_test.zig` (decision 204). The build
//! option `case` names one case, and each case is a program of its own:
//! - `hosted_init` must compile and run to its end: a `.hosted` server and client start, turn
//!   and stop with no socket.
//! - Each case with a compile `message` must fail to compile with it: `run`, `fetch` and `port`
//!   on `.hosted`, and `turn` and `complete` on `.private` (decision 156 ruling 4 as amended).
//!   `.shared` has none of them but `port`, and holds no QUIC connection yet.
//! - Each case with a halt `message` must compile, and its run must halt with SIGABRT and write
//!   the message: decision 159's rules 2, 4 and 6, and decision 163 ruling 3 for a route's
//!   `server.RequestContext`, which a test binary does not live through.
const std = @import("std");
const modules = @import("modules.zig");

/// How a case must end.
const Ending = enum { runs, compile_error, halt };

const Case = struct {
    name: []const u8,
    ending: Ending,
    message: []const u8 = "",
    /// The file that holds the case. The one of `.shared` names Rotor's reactor.
    file: []const u8 = "src/colibri/loop_check_test.zig",
};

/// The file of the cases of `.shared` (decision 204).
pub const shared_file = "src/colibri/rotor_host_shared_loop_check_test.zig";

const no_run = "colibri: a .hosted object has no run(); its host calls turn() and complete() (decision 159)";
const no_port = "colibri: a .hosted Server has no port(); its host bound the sockets (decision 159)";
const no_fetch = "colibri: a .hosted object has no fetch(); call request() and read on_finished (decision 159)";
const no_turn = "colibri: a .private object has no turn(); run() calls it on colibri's own loop (decision 159)";
const no_complete = "colibri: a .private object has no complete(); run() calls it on colibri's own loop (decision 159)";

const shared_no_run = "colibri: a .shared object has no run(); the program ticks its reactor (decision 204)";
const shared_no_turn = "colibri: a .shared object has no turn(); the ticks of the program's reactor run it (decision 204)";
const shared_no_complete = "colibri: a .shared object has no complete(); the ticks of the program's reactor run it (decision 204)";
const shared_no_fetch = "colibri: a .shared object has no fetch(); call request() and read on_finished (decision 204)";
const shared_server_quic = "colibri: a .shared Server holds no QUIC connection yet; set .quic_connections = 0 (decision 204)";
const shared_client_quic = "colibri: a .shared Client holds no QUIC connection yet; set .quic = false (decision 204)";
const shared_deinit = "colibri: deinit of a .shared object before stopped() (decision 159, rule 2)";
const shared_full = "colibri: the program's reactor is full; give its Options.operations";
const shared_after_deinit = "colibri: a call on a .shared object after deinit() (decision 204)";

const turn_inside = "colibri: turn() called inside turn() or complete() (decision 159, rule 4)";
const complete_inside = "colibri: complete() called inside turn() or complete() (decision 159, rule 4)";
const run_inside = "colibri: run() called inside turn() or complete() (decision 159, rule 4)";
const fetch_inside = "colibri: fetch() called inside turn() or complete() (decision 159, rule 4)";
const instant_back = "colibri: now_ns went back (decision 159, rule 6)";

// Decision 163 ruling 3: a call of a route's context with a type the router did not lend.
const values_type = "server.RequestContext.values: loop_check_test.Other asked, loop_check_test.Values held (decision 163)";
const path_type = "server.RequestContext.path: loop_check_test.Other asked, loop_check_test.Name held (decision 163)";
const query_type = "server.RequestContext.query: loop_check_test.Other asked, loop_check_test.Mark held (decision 163)";
const path_early = "server.RequestContext.path: this callback has no loop_check_test.Name (decision 163)";

const cases = [_]Case{
    .{ .name = "hosted_init", .ending = .runs },
    .{ .name = "hosted_server_run", .ending = .compile_error, .message = no_run },
    .{ .name = "hosted_server_port", .ending = .compile_error, .message = no_port },
    .{ .name = "hosted_client_run", .ending = .compile_error, .message = no_run },
    .{ .name = "hosted_client_fetch", .ending = .compile_error, .message = no_fetch },
    .{ .name = "private_server_turn", .ending = .compile_error, .message = no_turn },
    .{ .name = "private_server_complete", .ending = .compile_error, .message = no_complete },
    .{ .name = "private_client_turn", .ending = .compile_error, .message = no_turn },
    .{ .name = "private_client_complete", .ending = .compile_error, .message = no_complete },
    .{
        .name = "halt_stray_completion",
        .ending = .halt,
        .message = "colibri: a completion names operation 0xffffffff, which is not in flight (decision 159, rule 6)",
    },
    .{
        .name = "halt_deinit_early",
        .ending = .halt,
        .message = "colibri: deinit of a .hosted object before stopped() (decision 159, rule 2)",
    },
    .{ .name = "halt_client_turn_in_handler", .ending = .halt, .message = turn_inside },
    .{ .name = "halt_client_complete_in_handler", .ending = .halt, .message = complete_inside },
    .{ .name = "halt_client_run_in_handler", .ending = .halt, .message = run_inside },
    .{ .name = "halt_client_fetch_in_handler", .ending = .halt, .message = fetch_inside },
    .{ .name = "halt_server_turn_in_route", .ending = .halt, .message = turn_inside },
    .{ .name = "halt_server_complete_in_route", .ending = .halt, .message = complete_inside },
    .{ .name = "halt_server_run_in_route", .ending = .halt, .message = run_inside },
    .{ .name = "halt_server_turn_before_init", .ending = .halt, .message = instant_back },
    .{ .name = "halt_server_complete_back", .ending = .halt, .message = instant_back },
    .{ .name = "halt_client_turn_before_init", .ending = .halt, .message = instant_back },
    .{ .name = "halt_client_complete_back", .ending = .halt, .message = instant_back },
    .{ .name = "halt_client_cancel_back", .ending = .halt, .message = instant_back },
    .{ .name = "halt_context_values_type", .ending = .halt, .message = values_type },
    .{ .name = "halt_context_path_type", .ending = .halt, .message = path_type },
    .{ .name = "halt_context_query_type", .ending = .halt, .message = query_type },
    .{ .name = "halt_context_path_early", .ending = .halt, .message = path_early },
    .{ .name = "shared_server_run", .ending = .compile_error, .message = shared_no_run, .file = shared_file },
    .{ .name = "shared_server_turn", .ending = .compile_error, .message = shared_no_turn, .file = shared_file },
    .{ .name = "shared_server_complete", .ending = .compile_error, .message = shared_no_complete, .file = shared_file },
    .{ .name = "shared_client_run", .ending = .compile_error, .message = shared_no_run, .file = shared_file },
    .{ .name = "shared_client_fetch", .ending = .compile_error, .message = shared_no_fetch, .file = shared_file },
    .{ .name = "shared_client_turn", .ending = .compile_error, .message = shared_no_turn, .file = shared_file },
    .{ .name = "shared_client_complete", .ending = .compile_error, .message = shared_no_complete, .file = shared_file },
    .{ .name = "shared_server_quic", .ending = .compile_error, .message = shared_server_quic, .file = shared_file },
    .{ .name = "shared_client_quic", .ending = .compile_error, .message = shared_client_quic, .file = shared_file },
    .{ .name = "halt_shared_deinit_early", .ending = .halt, .message = shared_deinit, .file = shared_file },
    .{ .name = "halt_shared_reactor_full", .ending = .halt, .message = shared_full, .file = shared_file },
    .{ .name = "halt_shared_after_deinit", .ending = .halt, .message = shared_after_deinit, .file = shared_file },
};

/// Adds `zig build colibri-loop-check` and returns its step, which `zig build test` depends on.
pub fn add(
    b: *std.Build,
    graph: modules.Modules,
    rotor: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step {
    const step = b.step("colibri-loop-check", "Require the calls each kind of colibri object lacks to fail, and its halts to halt");
    for (cases) |case| {
        const program = add_program(b, graph, graph.colibri, rotor, b.fmt("colibri_loop_{s}", .{case.name}), case.name, case.file, target, optimize);
        switch (case.ending) {
            // Zig fails the step when the compile succeeds, or when no error line ends with the
            // message.
            .compile_error => {
                program.expect_errors = .{ .contains = case.message };
                step.dependOn(&program.step);
            },
            .runs => step.dependOn(&b.addRunArtifact(program).step),
            .halt => {
                const run = b.addRunArtifact(program);
                run.addCheck(.{ .expect_term = .{ .signal = .ABRT } });
                run.addCheck(.{ .expect_stderr_match = case.message });
                step.dependOn(&run.step);
            },
        }
    }
    return step;
}

/// A program over `colibri` that runs the case `case_name` of `file`. `colibri_hosted_check.zig` gives
/// it the `colibri` that has no Rotor.
pub fn add_program(
    b: *std.Build,
    graph: modules.Modules,
    colibri: *std.Build.Module,
    rotor: *std.Build.Module,
    name: []const u8,
    case_name: []const u8,
    file: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const options = b.addOptions();
    options.addOption([]const u8, "case", case_name);
    const loop_case = b.createModule(.{
        .root_source_file = b.path(file),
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
    // A program of `.shared` makes its own reactor, whether `colibri` has Rotor or not.
    if (std.mem.eql(u8, file, shared_file)) loop_case.addImport("rotor", rotor);
    loop_case.addOptions("loop_case", options);
    return b.addExecutable(.{ .name = name, .root_module = loop_case });
}
