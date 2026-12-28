//! `zig build colibri-loop-check` (design §8 step 44d, decision 159): what the compiler and a run
//! must refuse in `colibri.Server` and `colibri.Client`, from `src/colibri/loop_check_test.zig`, and
//! for `.attached` from `src/colibri/rotor_host_attached_loop_check_test.zig` (decision 205). The build
//! option `case` names one case, and each case is a program of its own:
//! - `hosted_init` must compile and run to its end: a `.hosted` server and client start, turn
//!   and stop with no socket.
//! - Each case with a compile `message` must fail to compile with it: `run`, `fetch` and `port`
//!   on `.hosted`, and `turn` and `complete` on `.private` (decision 156 ruling 4 as amended).
//!   `.attached` has none of them but `port`.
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
    /// The file that holds the case. The one of `.attached` names Rotor's reactor.
    file: []const u8 = "src/colibri/loop_check_test.zig",
};

/// The file of the cases of `.attached` (decision 205).
pub const attached_file = "src/colibri/rotor_host_attached_loop_check_test.zig";

const no_run = "colibri: a .hosted object has no run(); its host calls turn() and complete() (decision 159)";
const no_port = "colibri: a .hosted Server has no port(); its host bound the sockets (decision 159)";
const no_fetch = "colibri: a .hosted object has no fetch(); call request() and read on_finished (decision 159)";
const no_turn = "colibri: a .private object has no turn(); run() calls it on colibri's own loop (decision 159)";
const no_complete = "colibri: a .private object has no complete(); run() calls it on colibri's own loop (decision 159)";

const attached_no_run = "colibri: an .attached object has no run(); the program ticks its reactor (decision 205)";
const attached_no_turn = "colibri: an .attached object has no turn(); the ticks of the program's reactor run it (decision 205)";
const attached_no_complete = "colibri: an .attached object has no complete(); the ticks of the program's reactor run it (decision 205)";
const attached_no_fetch = "colibri: an .attached object has no fetch(); call request() and read on_finished (decision 205)";
const attached_deinit = "colibri: deinit of an .attached object before stopped() (decision 159, rule 2)";
const attached_full = "colibri: the program's reactor is full; give its Options.operations";
const attached_h3_identity = "colibri: an .attached server for h3 alone needs Config.identity (decision 205)";
const no_add_private = "colibri: a .private object has no add_connection(); use .attached (decision 209)";
const no_add_hosted = "colibri: a .hosted object has no add_connection(); use .attached (decision 209)";
const attached_h3_host = "colibri: an .attached server for h3 alone needs Config.host (decision 209)";
const exporter_private = "colibri: a TraceExporter has no loop of its own; its reactor is .hosted or .attached (decision 205)";
const attached_after_deinit = "colibri: a call on an .attached object after deinit() (decision 205)";

const turn_inside = "colibri: turn() called inside turn() or complete() (decision 159, rule 4)";
const complete_inside = "colibri: complete() called inside turn() or complete() (decision 159, rule 4)";
const run_inside = "colibri: run() called inside turn() or complete() (decision 159, rule 4)";
const fetch_inside = "colibri: fetch() called inside turn() or complete() (decision 159, rule 4)";
const instant_back = "colibri: now_ns went back (decision 159, rule 6)";
// Decision 208: a handler with no function for a body that goes in pieces.
const no_body_taken = "colibri: a request with streamed.request needs a handler that declares on_body_taken (decision 208)";
const no_body = "colibri: a request with streamed.response needs a handler that declares on_body (decision 208)";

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
    .{ .name = "halt_client_streamed_request", .ending = .halt, .message = no_body_taken },
    .{ .name = "halt_client_streamed_response", .ending = .halt, .message = no_body },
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
    .{ .name = "attached_server_run", .ending = .compile_error, .message = attached_no_run, .file = attached_file },
    .{ .name = "attached_server_turn", .ending = .compile_error, .message = attached_no_turn, .file = attached_file },
    .{ .name = "attached_server_complete", .ending = .compile_error, .message = attached_no_complete, .file = attached_file },
    .{ .name = "attached_client_run", .ending = .compile_error, .message = attached_no_run, .file = attached_file },
    .{ .name = "attached_client_fetch", .ending = .compile_error, .message = attached_no_fetch, .file = attached_file },
    .{ .name = "attached_client_turn", .ending = .compile_error, .message = attached_no_turn, .file = attached_file },
    .{ .name = "attached_client_complete", .ending = .compile_error, .message = attached_no_complete, .file = attached_file },
    .{ .name = "private_exporter", .ending = .compile_error, .message = exporter_private, .file = attached_file },
    .{ .name = "private_server_add_connection", .ending = .compile_error, .message = no_add_private, .file = attached_file },
    .{ .name = "hosted_server_add_connection", .ending = .compile_error, .message = no_add_hosted, .file = attached_file },
    .{ .name = "halt_attached_h3_without_host", .ending = .halt, .message = attached_h3_host, .file = attached_file },
    .{ .name = "halt_attached_deinit_early", .ending = .halt, .message = attached_deinit, .file = attached_file },
    .{ .name = "halt_attached_reactor_full", .ending = .halt, .message = attached_full, .file = attached_file },
    .{ .name = "halt_attached_after_deinit", .ending = .halt, .message = attached_after_deinit, .file = attached_file },
    .{ .name = "halt_attached_h3_without_identity", .ending = .halt, .message = attached_h3_identity, .file = attached_file },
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
    // A program of `.attached` makes its own reactor, whether `colibri` has Rotor or not.
    if (std.mem.eql(u8, file, attached_file)) loop_case.addImport("rotor", rotor);
    loop_case.addOptions("loop_case", options);
    return b.addExecutable(.{ .name = name, .root_module = loop_case });
}
