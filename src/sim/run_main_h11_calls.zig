//! The simulator's h11 calls command (design §8 step 112), split off `run_main.zig` because a
//! hand-written source file stays at or under 500 lines (CLAUDE.md). `run_main.zig` reads the
//! file of walks, because it is the one simulator file that does I/O, and gives each line to
//! `line`. `report` prints the census, or the mismatch with its walk.
//!
//! A halt inside colibri stops the process before the replay can name the step. So
//! `run_main.zig` gives the process a panic handler that calls `halted`, which prints the walk as
//! far as the step that halted. `line` also prints a step that the model says halts before the
//! replay makes it.
const std = @import("std");
const sim = @import("sim");
const h11_calls_replay = @import("h11_calls_replay.zig");
const h11_calls_walk = @import("h11_calls_walk.zig");

const limits = sim.constants.h11_calls;

/// The replay, outside any stack frame.
var replay: h11_calls_replay.Replay align(@alignOf(h11_calls_replay.Replay)) = undefined;

/// The walks between two lines of progress.
const progress_walks: u64 = 1000;

/// The result class of a step where the model says that the code's assertion stops the process.
const halt_result = " halt | ";

pub fn start() void {
    replay.init();
    running = true;
}

/// A replay runs, so a halt is a halt of one of its steps.
var running: bool = false;

/// Prints the walk whose last step halted the process. The panic handler calls it.
pub fn halted() void {
    if (!running) return;
    std.debug.print("h11-calls: walk {d} halted at its last step:\n{s}", .{ replay.census.walks, replay.walk() });
}

/// One line of the file of walks.
pub fn line(text: []const u8) !void {
    if (std.mem.indexOf(u8, text, halt_result) != null) {
        std.debug.print("h11-calls: walk {d}: the model says that this step halts the process:\n{s}{s}\n", .{ replay.census.walks, replay.walk(), text });
    }
    replay.feed(text) catch |failure| return fail(failure);
    const walks = replay.census.walks;
    const starts_walk = replay.walk().len == text.len + 1;
    if (starts_walk and walks % progress_walks == 0) std.debug.print("h11-calls: walk {d}\n", .{walks});
}

fn fail(failure: h11_calls_replay.Error) h11_calls_replay.Error {
    const mismatch = replay.mismatch orelse {
        std.debug.print("h11-calls: walk {d} failed: {t}\n{s}", .{ replay.census.walks, failure, replay.walk() });
        return failure;
    };
    std.debug.print("h11-calls: walk {d} step {d}: {s} differs: the model has {s}, the code has {s}\n{s}", .{
        mismatch.walk, mismatch.step, mismatch.field, mismatch.model, mismatch.code, replay.walk(),
    });
    return failure;
}

/// The census of the walks read, after the last line.
pub fn report() void {
    replay.end_walk();
    const census = &replay.census;
    std.debug.print("h11-calls: walks={d} steps={d} units={d} calls={d} calls_refused={d} walks_failed={d} walks_closed={d}\n", .{
        census.walks, census.steps, census.units, census.calls, census.calls_refused, census.walks_failed, census.walks_closed,
    });
    for (std.meta.fieldNames(h11_calls_walk.Event), census.events) |name, steps| std.debug.print("h11-calls: event {s} steps={d}\n", .{ name, steps });
}
