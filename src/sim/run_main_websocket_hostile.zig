//! The simulator's websocket hostile commands (decision 187), split off `run_main.zig` because a
//! hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig` parses the
//! command line and calls these: one runs a seed and prints its plan and what the run did, and
//! the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const websocket_hostile_check = @import("websocket_hostile_check.zig");
const websocket_hostile_world = @import("websocket_hostile_world.zig");
const websocket_hostile_peer = @import("websocket_hostile_peer.zig");
const websocket_hostile_program = @import("websocket_hostile_program.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: websocket_hostile_check.Storage align(@alignOf(websocket_hostile_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = websocket_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("websocket-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("websocket-hostile: seed=0x{x} role={t} shape={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.role, result.plan.shape, result.record.crc32, result.record.draws,
    });
    print_counts(&result.record.counts);
}

pub fn check(seeds: u64) !void {
    var census: websocket_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("websocket-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        websocket_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("websocket-hostile: seed 0x{x} failed: {t}; rerun it with --websocket-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("websocket-hostile: seeds={d} crc32=0x{x:0>8}\n", .{ census.seeds, census.crc32.final() });
    print_counts(&census.counts);
    for (std.enums.values(websocket_hostile_world.Shape), census.shapes) |shape, count| std.debug.print("websocket-hostile: shape {t} seeds={d}\n", .{ shape, count });
    for (std.enums.values(websocket_hostile_peer.Kind), census.peer) |kind, steps| std.debug.print("websocket-hostile: peer {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(websocket_hostile_program.Kind), census.program) |kind, steps| std.debug.print("websocket-hostile: program {t} steps={d}\n", .{ kind, steps });
    for (std.meta.fieldNames(@import("websocket").Connection.Event), census.events) |name, events| std.debug.print("websocket-hostile: event {s} count={d}\n", .{ name, events });
    for (websocket_hostile_world.failure_set, census.failures) |failure, connections| std.debug.print("websocket-hostile: failure {s} connections={d}\n", .{ failure.name, connections });
}

fn print_counts(counts: *const websocket_hostile_world.Counts) void {
    inline for (std.meta.fields(websocket_hostile_world.Counts)) |field| {
        std.debug.print("websocket-hostile: {s}={d}\n", .{ field.name, @field(counts, field.name) });
    }
}
