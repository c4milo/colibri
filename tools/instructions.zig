//! `zig build instructions`: pepegrillo's `instructions` tool over
//! `bench/websocket/websocket_count.zig` (design §8 step 129, decision 193). It holds each case of
//! the `websocket` module's work to the instructions that one round takes, against
//! `bench/instructions.zon`. A case that moves past the threshold fails, so a change that makes a
//! WebSocket echo cost more fails `tools/ci.sh`.
//!
//! The tool counts under cachegrind, which runs on Linux. Anywhere else it says that it cannot
//! count, and exits 2. The baseline names its counter, its Zig release and its target, and the
//! tool refuses to judge a count under another.
//!
//! The names are the cases that `bench/websocket/websocket_count.zig` takes, each the argument of
//! its case.
const std = @import("std");
const pepegrillo = @import("pepegrillo");

/// 2%, the floor of pepegrillo's method: only the code moves a count, so a move past it is the
/// code's.
const threshold_per_mille = 20;

/// The rounds of a short run of a case whose round takes few instructions. The two short runs
/// must agree within a tenth of the threshold's space, and the start of the program moves by a few
/// instructions from run to run.
const short_case_rounds = 10_000;

/// The cases, in the order that the engine counts and writes them.
const cases = [_]pepegrillo.instructions.Case{
    .{ .name = "echo-64", .arguments = &.{"echo-64"}, .rounds = short_case_rounds },
    .{ .name = "echo-16k", .arguments = &.{"echo-16k"} },
    .{ .name = "echo-text-1k", .arguments = &.{"echo-text-1k"} },
    .{ .name = "echo-deflate-1k", .arguments = &.{"echo-deflate-1k"} },
    .{ .name = "echo-into-64", .arguments = &.{"echo-into-64"}, .rounds = short_case_rounds },
    .{ .name = "echo-into-16k", .arguments = &.{"echo-into-16k"} },
    .{ .name = "echo-whole-64", .arguments = &.{"echo-whole-64"}, .rounds = short_case_rounds },
    .{ .name = "echo-whole-16k", .arguments = &.{"echo-whole-16k"} },
    .{ .name = "client-64", .arguments = &.{"client-64"}, .rounds = short_case_rounds },
    .{ .name = "handshake", .arguments = &.{"handshake"}, .rounds = short_case_rounds },
};

pub fn main(init: std.process.Init) !void {
    return pepegrillo.instructions.main(init, .{
        .cases = &cases,
        .threshold_per_mille = threshold_per_mille,
    });
}

/// The baseline as the engine writes it.
const Baseline = struct {
    counter: []const u8,
    zig: []const u8,
    target: []const u8,
    cases: []const struct { name: []const u8, rounds: u64, instructions: u64 },
};

/// The instructions of one round of the case `name`.
fn round_of(baseline: *const Baseline, name: []const u8) !u64 {
    for (baseline.cases) |case| {
        if (std.mem.eql(u8, case.name, name)) return case.instructions / case.rounds;
    }
    return error.TestCaseMissing;
}

test "the baseline names each case, in the order of the cases" {
    const baseline: Baseline = @import("instructions_baseline");
    try std.testing.expectEqual(cases.len, baseline.cases.len);
    for (cases, baseline.cases) |case, written| try std.testing.expectEqualStrings(case.name, written.name);
}

test "the baseline is the count of tools/ci.sh's runner" {
    // tools/ci.sh counts where valgrind is on the path of an x86-64 Linux host.
    const baseline: Baseline = @import("instructions_baseline");
    try std.testing.expectEqualStrings("x86_64-linux", baseline.target);
    try std.testing.expect(std.mem.startsWith(u8, baseline.counter, "cachegrind "));
}

test "a longer message, a checked text and a compressed message each cost more than a short one" {
    // A case that counted no work, as a program whose round the compiler removed, breaks the order.
    const baseline: Baseline = @import("instructions_baseline");
    const short = try round_of(&baseline, "echo-64");
    try std.testing.expect(short > 0);
    try std.testing.expect(try round_of(&baseline, "echo-text-1k") > short);
    try std.testing.expect(try round_of(&baseline, "echo-16k") > try round_of(&baseline, "echo-text-1k"));
    try std.testing.expect(try round_of(&baseline, "echo-deflate-1k") > try round_of(&baseline, "echo-text-1k"));
    try std.testing.expect(try round_of(&baseline, "client-64") > 0);
    try std.testing.expect(try round_of(&baseline, "handshake") > 0);
}

test "design §8 step 132: an echo placed where its frame holds it costs less than one copied there" {
    const baseline: Baseline = @import("instructions_baseline");
    try std.testing.expect(try round_of(&baseline, "echo-into-64") > 0);
    try std.testing.expect(try round_of(&baseline, "echo-into-64") < try round_of(&baseline, "echo-64"));
    try std.testing.expect(try round_of(&baseline, "echo-into-16k") < try round_of(&baseline, "echo-16k"));
    // One call for a whole message costs less than its three events.
    try std.testing.expect(try round_of(&baseline, "echo-whole-64") > 0);
    try std.testing.expect(try round_of(&baseline, "echo-whole-64") < try round_of(&baseline, "echo-into-64"));
    try std.testing.expect(try round_of(&baseline, "echo-whole-16k") <= try round_of(&baseline, "echo-into-16k"));
}
