//! The simulator's tunnel flood commands (decision 196), split off `run_main.zig` because a
//! hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig` parses the
//! command line and calls these: one runs a seed and prints its plan and what the run did, and
//! the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const tunnel_flood_check = @import("tunnel_flood_check.zig");
const tunnel_flood_world = @import("tunnel_flood_world.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: tunnel_flood_check.Storage align(@alignOf(tunnel_flood_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = tunnel_flood_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("tunnel-flood: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("tunnel-flood: seed=0x{x} sends_one_in={d} crc32=0x{x:0>8} draws={d} held_max={d}\n", .{
        value, result.plan.sends_one_in, result.record.crc32, result.record.draws, result.record.held_max,
    });
    print_counts(&result.record.counts);
}

fn print_counts(counts: *const tunnel_flood_world.Counts) void {
    inline for (std.meta.fields(tunnel_flood_world.Counts)) |field| {
        std.debug.print("tunnel-flood: {s}={d}\n", .{ field.name, @field(counts, field.name) });
    }
}

pub fn check(seeds: u64) !void {
    var census: tunnel_flood_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("tunnel-flood: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        tunnel_flood_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("tunnel-flood: seed 0x{x} failed: {t}; rerun it with --tunnel-flood-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("tunnel-flood: seeds={d} crc32=0x{x:0>8} held_max={d}\n", .{ census.seeds, census.crc32.final(), census.held_max });
    print_counts(&census.counts);
    for (std.enums.values(tunnel_flood_check.Kind), census.steps) |kind, steps| std.debug.print("tunnel-flood: step {t} steps={d}\n", .{ kind, steps });
}
