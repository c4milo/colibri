//! The simulator's pool secure hostile commands (decision 187), split off `run_main.zig` because
//! a hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig` parses the
//! command line and calls these: one runs a seed and prints its plan and what the run did, and
//! the other runs a range of seeds and prints the census.
//!
//! A halt inside colibri stops the process before the check can name its seed. So `check` prints
//! each seed before it runs it, and the last line printed names the seed that halted.
const std = @import("std");
const pool_secure_hostile_check = @import("pool_secure_hostile_check.zig");
const pool_secure_hostile_tcp = @import("pool_secure_hostile_tcp.zig");
const pool_secure_hostile_quic = @import("pool_secure_hostile_quic.zig");
const pool_secure_hostile_program = @import("pool_secure_hostile_program.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");

/// The storage the check writes into, placed outside any stack frame.
var storage: pool_secure_hostile_check.Storage align(@alignOf(pool_secure_hostile_check.Storage)) = undefined;

pub fn seed(value: u64) !void {
    const result = pool_secure_hostile_check.run_seed(&storage, value) catch |failure| {
        std.debug.print("pool-secure-hostile: seed 0x{x} failed: {t}\n", .{ value, failure });
        return failure;
    };
    std.debug.print("pool-secure-hostile: seed=0x{x} shape={t} paths={t} crc32=0x{x:0>8} draws={d}\n", .{
        value, result.plan.shape, result.plan.paths, result.record.crc32, result.record.draws,
    });
    print_counts(&result.record.counts);
}

fn print_counts(counts: *const pool_secure_hostile_world.Counts) void {
    inline for (std.meta.fields(pool_secure_hostile_world.Counts)) |field| {
        std.debug.print("pool-secure-hostile: {s}={d}\n", .{ field.name, @field(counts, field.name) });
    }
}

pub fn check(seeds: u64) !void {
    var census: pool_secure_hostile_check.Census = .{};
    for (0..seeds) |value| {
        std.debug.print("pool-secure-hostile: seed 0x{x}\n", .{value});
        var failed_seed: ?u64 = null;
        pool_secure_hostile_check.run_range(&storage, value, value + 1, &census, &failed_seed) catch |failure| {
            std.debug.print("pool-secure-hostile: seed 0x{x} failed: {t}; rerun it with --pool-secure-hostile-seed\n", .{ value, failure });
            return failure;
        };
    }
    std.debug.print("pool-secure-hostile: seeds={d} crc32=0x{x:0>8}\n", .{ census.seeds, census.crc32.final() });
    for (std.enums.values(pool_secure_hostile_world.Shape), census.shapes) |shape, count| std.debug.print("pool-secure-hostile: shape {t} seeds={d}\n", .{ shape, count });
    for (std.enums.values(pool_secure_hostile_world.Paths), census.paths) |paths, count| std.debug.print("pool-secure-hostile: paths {t} seeds={d}\n", .{ paths, count });
    print_counts(&census.counts);
    for (std.enums.values(pool_secure_hostile_tcp.Kind), census.tcp) |kind, steps| std.debug.print("pool-secure-hostile: tcp {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(pool_secure_hostile_quic.Kind), census.quic) |kind, steps| std.debug.print("pool-secure-hostile: quic {t} steps={d}\n", .{ kind, steps });
    for (std.enums.values(pool_secure_hostile_program.Kind), census.program) |kind, steps| std.debug.print("pool-secure-hostile: program {t} steps={d}\n", .{ kind, steps });
}
