//! The simulator's pool hostile commands (decision 187), split off `run_main.zig` because a
//! hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig` parses the
//! command line and calls these: one runs a seed and prints its plan and what the run did, and
//! the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const pool_hostile_check = @import("pool_hostile_check.zig");
const pool_hostile_peer = @import("pool_hostile_peer.zig");
const pool_hostile_program = @import("pool_hostile_program.zig");
const pool_hostile_world = @import("pool_hostile_world.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: pool_hostile_check.Storage align(@alignOf(pool_hostile_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = pool_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("pool-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("pool-hostile: seed=0x{x} shape={t} mix={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.shape, result.plan.mix, result.record.crc32, result.record.draws,
    });
    print_counts(&result.record.counts);
}

fn print_counts(counts: *const pool_hostile_world.Counts) void {
    inline for (std.meta.fields(pool_hostile_world.Counts)) |field| {
        std.debug.print("pool-hostile: {s}={d}\n", .{ field.name, @field(counts, field.name) });
    }
}

pub fn check(seeds: u64) !void {
    var census: pool_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("pool-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        pool_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("pool-hostile: seed 0x{x} failed: {t}; rerun it with --pool-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("pool-hostile: seeds={d} crc32=0x{x:0>8}\n", .{ census.seeds, census.crc32.final() });
    for (std.enums.values(pool_hostile_world.Shape), census.shapes) |shape, count| std.debug.print("pool-hostile: shape {t} seeds={d}\n", .{ shape, count });
    for (std.enums.values(pool_hostile_world.Mix), census.mixes) |mix, count| std.debug.print("pool-hostile: mix {t} seeds={d}\n", .{ mix, count });
    print_counts(&census.counts);
    for (std.enums.values(pool_hostile_peer.Kind), census.peer) |kind, steps| std.debug.print("pool-hostile: peer {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(pool_hostile_program.Kind), census.program) |kind, steps| std.debug.print("pool-hostile: program {t} steps={d}\n", .{ kind, steps });
}
