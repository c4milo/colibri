//! The simulator's engine secure hostile commands (decision 187), split off `run_main.zig`
//! because a hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig`
//! parses the command line and calls these: one runs a seed and prints its plan and what the run
//! did, and the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const engine_hostile_program = @import("engine_hostile_program.zig");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_secure_hostile_check = @import("engine_secure_hostile_check.zig");
const engine_secure_hostile_world = @import("engine_secure_hostile_world.zig");
const engine_secure_hostile_stream = @import("engine_secure_hostile_stream.zig");
const engine_secure_hostile_packet = @import("engine_secure_hostile_packet.zig");
const engine_secure_hostile_program = @import("engine_secure_hostile_program.zig");

const Storage = engine_secure_hostile_check.Storage;

/// The storage the check writes into, placed outside any stack frame.
var storage: Storage align(@alignOf(Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = engine_secure_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("engine-secure-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("engine-secure-hostile: seed=0x{x} shape={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.shape, result.record.crc32, result.record.draws,
    });
    print_counts(engine_hostile_world.Counts, &result.record.counts);
    print_counts(engine_secure_hostile_world.Counts, &result.record.secure);
}

fn print_counts(comptime Counts: type, counts: *const Counts) void {
    inline for (std.meta.fields(Counts)) |field| {
        std.debug.print("engine-secure-hostile: {s}={d}\n", .{ field.name, @field(counts, field.name) });
    }
}

fn print_kinds(comptime Kind: type, who: []const u8, steps: []const u64) void {
    for (std.enums.values(Kind), steps) |kind, count| std.debug.print("engine-secure-hostile: {s} {t} steps={d}\n", .{ who, kind, count });
}

pub fn check(seeds: u64) !void {
    var census: engine_secure_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("engine-secure-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        engine_secure_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("engine-secure-hostile: seed 0x{x} failed: {t}; rerun it with --engine-secure-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("engine-secure-hostile: seeds={d} crc32=0x{x:0>8}\n", .{ census.seeds, census.crc32.final() });
    for (std.enums.values(engine_hostile_world.Shape), census.shapes) |shape, count| std.debug.print("engine-secure-hostile: shape {t} seeds={d}\n", .{ shape, count });
    print_counts(engine_hostile_world.Counts, &census.counts);
    print_counts(engine_secure_hostile_world.Counts, &census.secure);
    print_kinds(engine_secure_hostile_stream.Kind, "tcp peer", &census.stream);
    print_kinds(engine_secure_hostile_packet.Kind, "quic peer", &census.packet);
    print_kinds(engine_hostile_program.Kind, "program", &census.program);
    print_kinds(engine_secure_hostile_program.Kind, "quic program", &census.datagram);
}
