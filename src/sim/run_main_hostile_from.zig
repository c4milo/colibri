//! The simulator's command that runs each hostile check from a first seed (decision 187, design
//! §8 step 114), and the tunnel flood check (decision 196). `zig build test` runs the first seeds
//! of each check, which are the same on each run, so they find a halt once. This command runs
//! `hostile_from_seeds` seeds of each check from the seed its caller names, and
//! `tools/hostile_seeds.sh` names a new one each night.
//!
//! A halt inside colibri stops the process before a check can name its seed. So the command
//! prints each check and seed before it runs it, and the last such line names the one that
//! halted.
const std = @import("std");
const sim = @import("sim");
const run_main_h2_hostile = @import("run_main_h2_hostile.zig");
const run_main_quic_hostile = @import("run_main_quic_hostile.zig");
const run_main_h3_hostile = @import("run_main_h3_hostile.zig");
const run_main_h11_hostile = @import("run_main_h11_hostile.zig");
const run_main_websocket_hostile = @import("run_main_websocket_hostile.zig");
const run_main_engine_hostile = @import("run_main_engine_hostile.zig");
const run_main_engine_secure_hostile = @import("run_main_engine_secure_hostile.zig");
const run_main_pool_hostile = @import("run_main_pool_hostile.zig");
const run_main_pool_secure_hostile = @import("run_main_pool_secure_hostile.zig");
const run_main_tunnel_flood = @import("run_main_tunnel_flood.zig");

const Check = struct {
    /// The check's name, and the command that runs one of its seeds.
    name: []const u8,
    command: []const u8,
    seed: *const fn (value: u64) anyerror!void,
};

const checks = [_]Check{
    .{ .name = "h2", .command = "--h2-hostile-seed", .seed = run_main_h2_hostile.seed },
    .{ .name = "quic", .command = "--quic-hostile-seed", .seed = run_main_quic_hostile.seed },
    .{ .name = "h3", .command = "--h3-hostile-seed", .seed = run_main_h3_hostile.seed },
    .{ .name = "h11", .command = "--h11-hostile-seed", .seed = run_main_h11_hostile.seed },
    .{ .name = "websocket", .command = "--websocket-hostile-seed", .seed = run_main_websocket_hostile.seed },
    .{ .name = "engine", .command = "--engine-hostile-seed", .seed = run_main_engine_hostile.seed },
    .{ .name = "engine-secure", .command = "--engine-secure-hostile-seed", .seed = run_main_engine_secure_hostile.seed },
    .{ .name = "pool", .command = "--pool-hostile-seed", .seed = run_main_pool_hostile.seed },
    .{ .name = "pool-secure", .command = "--pool-secure-hostile-seed", .seed = run_main_pool_secure_hostile.seed },
    .{ .name = "tunnel-flood", .command = "--tunnel-flood-seed", .seed = run_main_tunnel_flood.seed },
};

/// Runs seeds `[first, first + hostile_from_seeds)` of each check, and stops at the
/// first seed that fails.
pub fn run(first: u64) !void {
    const seeds = sim.constants.hostile_from_seeds;
    for (checks) |check| {
        for (0..seeds) |index| {
            const value = first +% index;
            std.debug.print("hostile-from: {s} seed 0x{x}\n", .{ check.name, value });
            check.seed(value) catch |failure| {
                std.debug.print("hostile-from: {s} seed 0x{x} failed: {t}; rerun it with {s}\n", .{ check.name, value, failure, check.command });
                return failure;
            };
        }
    }
    std.debug.print("hostile-from: {d} checks, {d} seeds of each from 0x{x}, no halt and no violation\n", .{ checks.len, seeds, first });
}
