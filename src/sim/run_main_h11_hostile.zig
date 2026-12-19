//! The simulator's h11 hostile commands (decision 187), split off `run_main.zig` because a
//! hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig` parses the
//! command line and calls these: one runs a seed and prints its plan and what the run did, and
//! the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const h11_hostile_check = @import("h11_hostile_check.zig");
const h11_hostile_world = @import("h11_hostile_world.zig");
const h11_hostile_peer = @import("h11_hostile_peer.zig");
const h11_hostile_program = @import("h11_hostile_program.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: h11_hostile_check.Storage align(@alignOf(h11_hostile_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = h11_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("h11-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("h11-hostile: seed=0x{x} role={t} shape={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.role, result.plan.shape, result.record.crc32, result.record.draws,
    });
    print_counts(&result.record.counts);
}

pub fn check(seeds: u64) !void {
    var census: h11_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("h11-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        h11_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("h11-hostile: seed 0x{x} failed: {t}; rerun it with --h11-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("h11-hostile: seeds={d} crc32=0x{x:0>8}\n", .{ census.seeds, census.crc32.final() });
    print_counts(&census.counts);
    for (std.enums.values(h11_hostile_world.Shape), census.shapes) |shape, count| std.debug.print("h11-hostile: shape {t} seeds={d}\n", .{ shape, count });
    for (std.enums.values(h11_hostile_peer.Kind), census.peer) |kind, steps| std.debug.print("h11-hostile: peer {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(h11_hostile_program.Kind), census.program) |kind, steps| std.debug.print("h11-hostile: program {t} steps={d}\n", .{ kind, steps });
    for (std.meta.fieldNames(@import("h11").Connection.Event), census.events) |name, events| std.debug.print("h11-hostile: event {s} count={d}\n", .{ name, events });
    for (h11_hostile_world.failure_set, census.failures) |failure, connections| std.debug.print("h11-hostile: failure {s} connections={d}\n", .{ failure.name, connections });
}

fn print_counts(counts: *const h11_hostile_world.Counts) void {
    std.debug.print("h11-hostile: lives={d} failures={d} closes={d} units={d} units_blocked={d} receives={d} consumed={d} events={d} events_after_failure={d} calls={d} calls_refused={d}\n", .{
        counts.lives,    counts.failures, counts.closes,               counts.units, counts.units_blocked, counts.receives,
        counts.consumed, counts.events,   counts.events_after_failure, counts.calls, counts.calls_refused,
    });
    std.debug.print("h11-hostile: switches_written={d} switches_read={d}\n", .{ counts.switches_written, counts.switches_read });
}
