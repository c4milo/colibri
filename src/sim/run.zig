//! The simulator's driver: the checks of design §8 and the command line `zig build sim` runs.
//!
//! This file is a module of its own, `sim_run`, not part of `sim`. A check drives a protocol module
//! through the harness, and `sim` must import none, so the one module that imports both is this
//! one and build/modules.zig enforces the direction. Every file it reaches imports `sim` by its
//! module name, never by path, so no file of `sim` is compiled into this module a second time.
//!
//! The check of step 2 is `chunk_check.zig`, the check of step 4 is `connection_check.zig`, and
//! the check of step 11 is `qpack_check.zig`. Each one's test runs in `zig build test`, silently,
//! and `zig build sim -- --<check>-seed <hex>` or `--<check>-check [seeds]` runs it by hand
//! (`run_main.zig`).
const std = @import("std");

pub const chunk_stream = @import("chunk_stream.zig");
pub const chunk_check = @import("chunk_check.zig");
pub const connection_invariants = @import("connection_invariants.zig");
pub const connection_stream = @import("connection_stream.zig");
pub const connection_check = @import("connection_check.zig");
pub const tls_check = @import("tls_check.zig");
pub const cost_check = @import("cost_check.zig");
pub const qpack_plan = @import("qpack_plan.zig");
pub const qpack_check = @import("qpack_check.zig");
pub const qpack_input_check = @import("qpack_input_check.zig");
pub const h2_input_check = @import("h2_input_check.zig");
pub const h3_plan = @import("h3_plan.zig");
pub const h3_check = @import("h3_check.zig");
pub const h3_trace_plan = @import("h3_trace_plan.zig");
pub const h3_trace_check = @import("h3_trace_check.zig");
pub const h3_trace_tla = @import("h3_trace_tla.zig");
pub const h2_trace_plan = @import("h2_trace_plan.zig");
pub const h2_trace_check = @import("h2_trace_check.zig");
pub const h2_trace_tla = @import("h2_trace_tla.zig");
pub const client_trace_plan = @import("client_trace_plan.zig");
pub const client_trace_ledger = @import("client_trace_ledger.zig");
pub const client_trace_link = @import("client_trace_link.zig");
pub const client_trace_check = @import("client_trace_check.zig");
pub const pool_trace_check = @import("pool_trace_check.zig");
pub const h11_plan = @import("h11_plan.zig");
pub const h11_split_check = @import("h11_split_check.zig");
pub const h11_exchange_plan = @import("h11_exchange_plan.zig");
pub const h11_exchange_run = @import("h11_exchange_run.zig");
pub const h11_exchange_check = @import("h11_exchange_check.zig");
pub const h11_coding_plan = @import("h11_coding_plan.zig");
pub const h11_coding_check = @import("h11_coding_check.zig");
pub const content_coding_check = @import("content_coding_check.zig");
pub const deadline_check = @import("deadline_check.zig");
pub const deadline_trace_check = @import("deadline_trace_check.zig");
pub const h3_deadline_check = @import("h3_deadline_check.zig");
pub const h3_deadline_trace_check = @import("h3_deadline_trace_check.zig");
pub const tcp_trace_check = @import("tcp_trace_check.zig");
pub const h2_stall_check = @import("h2_stall_check.zig");
pub const h2_window_check = @import("h2_window_check.zig");
pub const h2_hostile_check = @import("h2_hostile_check.zig");
pub const h3_hostile_check = @import("h3_hostile_check.zig");
pub const engine_hostile_check = @import("engine_hostile_check.zig");
pub const engine_secure_hostile_check = @import("engine_secure_hostile_check.zig");
pub const pool_hostile_check = @import("pool_hostile_check.zig");
pub const pool_secure_hostile_check = @import("pool_secure_hostile_check.zig");
pub const h11_hostile_check = @import("h11_hostile_check.zig");
pub const websocket_hostile_check = @import("websocket_hostile_check.zig");
pub const tunnel_flood_check = @import("tunnel_flood_check.zig");
pub const h11_calls_replay = @import("h11_calls_replay.zig");
pub const endpoint_check = @import("endpoint/endpoint_check.zig");
const run_main = @import("run_main.zig");

pub const main = run_main.main;
/// The process's panic handler, which prints the walk of an h11 calls replay that halted.
pub const panic = run_main.panic;

test {
    std.testing.refAllDecls(@This());
    _ = chunk_stream;
    _ = chunk_check;
    _ = connection_invariants;
    _ = connection_stream;
    _ = connection_check;
    _ = tls_check;
    _ = cost_check;
    _ = qpack_plan;
    _ = qpack_check;
    _ = qpack_input_check;
    _ = h2_input_check;
    _ = h3_plan;
    _ = h3_check;
    _ = h3_trace_plan;
    _ = h2_trace_plan;
    _ = h2_trace_check;
    _ = h2_trace_tla;
    _ = h3_trace_check;
    _ = h11_plan;
    _ = h11_split_check;
    _ = h11_exchange_plan;
    _ = h11_exchange_run;
    _ = h11_exchange_check;
    _ = h11_coding_plan;
    _ = h11_coding_check;
    _ = content_coding_check;
    _ = @import("content_coding_plan.zig");
    _ = deadline_check;
    _ = @import("deadline_plan.zig");
    _ = deadline_trace_check;
    _ = @import("deadline_trace_plan.zig");
    _ = h3_deadline_check;
    _ = @import("h3_deadline_plan.zig");
    _ = @import("h3_deadline_link.zig");
    _ = h3_deadline_trace_check;
    _ = @import("h3_deadline_trace_plan.zig");
    _ = @import("h3_deadline_trace_tla.zig");
    _ = tcp_trace_check;
    _ = @import("tcp_trace_plan.zig");
    _ = @import("tcp_trace_direction.zig");
    _ = h2_stall_check;
    _ = @import("h2_stall_plan.zig");
    _ = h2_window_check;
    _ = h2_hostile_check;
    _ = h3_hostile_check;
    _ = engine_hostile_check;
    _ = engine_secure_hostile_check;
    _ = pool_hostile_check;
    _ = pool_secure_hostile_check;
    _ = @import("h3_hostile_wire.zig");
    _ = h11_hostile_check;
    _ = websocket_hostile_check;
    _ = @import("websocket_hostile_expected.zig");
    _ = tunnel_flood_check;
    _ = @import("hostile_calls.zig");
    _ = @import("hostile_calls_test.zig");
    _ = h11_calls_replay;
    _ = @import("h11_calls_walk.zig");
    _ = endpoint_check;
    _ = @import("endpoint/endpoint_plan.zig");
    _ = @import("endpoint/endpoint_ledger.zig");
    _ = @import("endpoint/endpoint_program.zig");
    _ = @import("endpoint/endpoint_tcp_test.zig");
    _ = @import("deadline_run_test.zig");
    _ = h3_trace_tla;
    _ = client_trace_plan;
    _ = client_trace_ledger;
    _ = client_trace_link;
    _ = client_trace_check;
    _ = pool_trace_check;
    _ = @import("pool_trace_tla.zig");
    _ = run_main;
}
