//! The simulator's h3 hostile commands (design §8 step 107, decision 187), split off `run_main.zig`
//! because a hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig`
//! parses the command line and calls these: one runs a seed and prints its plan and what the run
//! did, and the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const h3_hostile_check = @import("h3_hostile_check.zig");
const h3_hostile_peer = @import("h3_hostile_peer.zig");
const h3_hostile_program = @import("h3_hostile_program.zig");
const h3_hostile_world = @import("h3_hostile_world.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: h3_hostile_check.Storage align(@alignOf(h3_hostile_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = h3_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("h3-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("h3-hostile: seed=0x{x} role={t} shape={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.role, result.plan.shape, result.record.crc32, result.record.draws,
    });
    print_counts(&result.record.counts);
}

pub fn check(seeds: u64) !void {
    var census: h3_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("h3-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        h3_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("h3-hostile: seed 0x{x} failed: {t}; rerun it with --h3-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("h3-hostile: seeds={d} crc32=0x{x:0>8}\n", .{ census.seeds, census.crc32.final() });
    print_counts(&census.counts);
    for (std.enums.values(h3_hostile_world.Shape), census.shapes) |shape, count| std.debug.print("h3-hostile: shape {t} seeds={d}\n", .{ shape, count });
    for (std.enums.values(h3_hostile_peer.Kind), census.peer) |kind, steps| std.debug.print("h3-hostile: peer {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(h3_hostile_program.Kind), census.program) |kind, steps| std.debug.print("h3-hostile: program {t} steps={d}\n", .{ kind, steps });
    for (census.failure_codes, 0..) |connections, index| std.debug.print("h3-hostile: failure index={d} connections={d}\n", .{ index, connections });
}

fn print_counts(counts: *const h3_hostile_world.Counts) void {
    std.debug.print("h3-hostile: lives={d} failures={d} closes={d} datagrams={d} peer_writes={d} peer_refused={d}\n", .{
        counts.lives, counts.failures, counts.closes, counts.datagrams, counts.peer_writes, counts.peer_refused,
    });
    std.debug.print("h3-hostile: events={d} heads={d} contents={d} holds={d} released={d} calls={d} calls_refused={d}\n", .{
        counts.events, counts.heads, counts.contents, counts.holds, counts.released, counts.calls, counts.calls_refused,
    });
}
