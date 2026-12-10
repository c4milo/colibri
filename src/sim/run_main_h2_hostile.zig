//! The simulator's h2 hostile commands (design §8 step 105, decision 187), split off `run_main.zig`
//! because a hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig`
//! parses the command line and calls these: one runs a seed and prints its plan and what the run
//! did, and the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const h2_hostile_check = @import("h2_hostile_check.zig");
const h2_hostile_peer = @import("h2_hostile_peer.zig");
const h2_hostile_program = @import("h2_hostile_program.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: h2_hostile_check.Storage align(@alignOf(h2_hostile_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = h2_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("h2-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    const counts = &result.record.counts;
    std.debug.print("h2-hostile: seed=0x{x} role={t} shape={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.role, result.plan.shape, result.record.crc32, result.record.draws,
    });
    std.debug.print("h2-hostile: lives={d} failures={d} frames_fed={d} frames_taken={d} events={d} calls={d} calls_refused={d}\n", .{
        counts.lives, counts.failures, counts.frames_fed, counts.frames_taken, counts.events, counts.calls, counts.calls_refused,
    });
}

pub fn check(seeds: u64) !void {
    var census: h2_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("h2-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        h2_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("h2-hostile: seed 0x{x} failed: {t}; rerun it with --h2-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    const counts = &census.counts;
    std.debug.print("h2-hostile: seeds={d} crc32=0x{x:0>8} lives={d} failures={d} frames_fed={d} frames_taken={d} events={d} calls={d} calls_refused={d}\n", .{
        census.seeds, census.crc32.final(), counts.lives, counts.failures, counts.frames_fed, counts.frames_taken, counts.events, counts.calls, counts.calls_refused,
    });
    for (std.enums.values(h2_hostile_peer.Kind), census.peer) |kind, steps| std.debug.print("h2-hostile: peer {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(h2_hostile_program.Kind), census.program) |kind, steps| std.debug.print("h2-hostile: program {t} steps={d}\n", .{ kind, steps });
    for (census.failure_codes, 0..) |connections, code| std.debug.print("h2-hostile: failure code=0x{x} connections={d}\n", .{ code, connections });
}
