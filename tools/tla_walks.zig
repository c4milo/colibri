//! The walks of `spec/tla/h11_server_calls` for the replay (`src/sim/h11_calls_replay.zig`,
//! design §8 step 112): TLC's simulation mode over `H11ServerCallsTrace.tla`, on one worker and
//! seeded by the caller, so a seed always writes the same walks. The walks go to standard
//! output, with TLC's quotes taken off each line and TLC's own lines left out.
//!
//! Run:  zig build tla -- walks <seed> <walks> <depth>
//!
//! `tools/h11_calls_replay.sh` runs it. A walk of `<depth>` holds that many states of the trace
//! module, which takes two states for each step: a walk of depth 81 holds 40 steps.
const std = @import("std");
const Io = std.Io;
const pepegrillo = @import("pepegrillo");

/// Where the walks come from, from the repository's root: the model's directory, which TLC runs
/// in, the configuration inside it, and the module that writes the walks.
const model_directory = "spec/tla/h11_server_calls";
const configuration = "trace/H11ServerCallsTrace.cfg";
const trace_module = "H11ServerCallsTrace";

/// The heap of the run. A walk keeps one state and its successors, so a run needs little.
const java_heap = "-Xmx1g";
/// Where Java keeps its temporary files: TLC unpacks its standard modules there, and two runs
/// that share a directory read a module that the other still writes.
const java_temporary_option = "-Djava.io.tmpdir=";
/// The longest line of the run's output. A line of a walk is under 200 bytes; TLC's own lines
/// about an error can be longer, and are read only to be reported.
const line_bytes_max: usize = 64 * 1024;
/// Lines of a failed run's output reported, from its end.
const failure_tail_lines: usize = 40;
/// The mark TLC's `PrintT` puts around a string, which a line of the walks starts and ends with.
const quote = '"';
/// The arguments after `walks`: the seed, the walks and the depth.
const arguments_len: usize = 3;

const exit_success: u8 = 0;
const exit_failure: u8 = 1;
const exit_usage: u8 = 2;

pub const usage = "usage: tla walks <seed> <walks> <depth>\n";

/// Writes the walks, and returns the exit status: 0 when TLC took every walk.
pub fn run(
    init: std.process.Init,
    comptime project: pepegrillo.tla.Config,
    arguments: []const []const u8,
    out: *Io.Writer,
    errors: *Io.Writer,
) !u8 {
    const arena = init.arena.allocator();
    if (!is_request(arguments)) {
        try errors.writeAll(usage);
        return exit_usage;
    }
    const context: pepegrillo.Context = .{ .arena = arena, .io = init.io, .environ = init.environ_map, .out = out, .errors = errors };
    const jar = try pepegrillo.tla.verified_jar(&context, project);
    // The checkout's own state directory: two checkouts may ask for the same walks at once.
    const checkout = std.hash.Wyhash.hash(0, try std.process.currentPathAlloc(init.io, arena));
    const label = try std.fmt.allocPrint(arena, "walks-{x}-{s}-{s}-{s}", .{ checkout, arguments[0], arguments[1], arguments[2] });
    const states = try pepegrillo.tla.states_path(arena, init.environ_map, label);
    Io.Dir.cwd().deleteTree(init.io, states) catch {};
    try Io.Dir.cwd().createDirPath(init.io, states);
    defer Io.Dir.cwd().deleteTree(init.io, states) catch {};
    const output = try std.fs.path.join(arena, &.{ states, "walks.out" });
    const term = try simulate(init, project, jar, arguments, states, output);
    const ended = term == .exited and term.exited == exit_success;
    if (!ended) {
        try errors.print("{s}/{s}: TLC ended {any}; the end of its output:\n", .{ model_directory, configuration, term });
        try copy_lines(arena, init.io, output, errors, .tail);
        return exit_failure;
    }
    try copy_lines(arena, init.io, output, out, .walks);
    return exit_success;
}

/// Whether the arguments are a seed, a count of walks above 0 and a depth.
fn is_request(arguments: []const []const u8) bool {
    if (arguments.len != arguments_len) return false;
    for (arguments) |argument| _ = std.fmt.parseInt(u64, argument, 10) catch return false;
    return !std.mem.eql(u8, arguments[1], "0");
}

/// Runs TLC's simulation with its output in the file `output`, and waits for it.
fn simulate(
    init: std.process.Init,
    comptime project: pepegrillo.tla.Config,
    jar: []const u8,
    arguments: []const []const u8,
    states: []const u8,
    output: []const u8,
) !std.process.Child.Term {
    const arena = init.arena.allocator();
    const file = try Io.Dir.cwd().createFile(init.io, output, .{});
    defer file.close(init.io);
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ project.java_program, java_heap });
    try argv.append(arena, try std.fmt.allocPrint(arena, "{s}{s}", .{ java_temporary_option, states }));
    try argv.appendSlice(arena, project.java_options);
    try argv.appendSlice(arena, &.{ "-cp", jar, "tlc2.TLC", "-simulate" });
    try argv.append(arena, try std.fmt.allocPrint(arena, "num={s}", .{arguments[1]}));
    try argv.appendSlice(arena, &.{ "-depth", arguments[2], "-seed", arguments[0] });
    try argv.appendSlice(arena, &.{ "-workers", "1", "-metadir", states, "-config", configuration, trace_module });
    var child = try std.process.spawn(init.io, .{
        .argv = argv.items,
        .cwd = .{ .path = model_directory },
        .stdin = .ignore,
        .stdout = .{ .file = file },
        .stderr = .{ .file = file },
    });
    return child.wait(init.io);
}

/// Which lines of TLC's output a copy keeps: the walks' lines, or the last of TLC's own lines,
/// which say why it stopped.
const Kept = enum { walks, tail };

fn copy_lines(arena: std.mem.Allocator, io: Io, path: []const u8, writer: *Io.Writer, kept: Kept) !void {
    var tail: [failure_tail_lines][]const u8 = undefined;
    var count: usize = 0;
    const buffer = try arena.alloc(u8, line_bytes_max);
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var reader = file.reader(io, buffer);
    while (try reader.interface.takeDelimiter('\n')) |line| {
        const text = walk_line(line);
        if (kept == .walks) {
            if (text) |walk_text| try writer.print("{s}\n", .{walk_text});
        } else if (text == null) {
            tail[count % failure_tail_lines] = try arena.dupe(u8, line);
            count += 1;
        }
    }
    const reported = @min(count, failure_tail_lines);
    for (count - reported..count) |index| try writer.print("  {s}\n", .{tail[index % failure_tail_lines]});
}

/// The line of a walk that `line` of TLC's output carries, or null when it is one of TLC's own.
fn walk_line(line: []const u8) ?[]const u8 {
    if (line.len < 2 or line[0] != quote or line[line.len - 1] != quote) return null;
    const text = line[1 .. line.len - 1];
    // A line of a walk never holds a quote, so one inside is not a line of the walks.
    if (std.mem.indexOfScalar(u8, text, quote) != null) return null;
    return text;
}

const testing = std.testing;

test "a request is a seed, a count of walks above 0 and a depth" {
    try testing.expect(is_request(&.{ "1", "10", "81" }));
    try testing.expect(!is_request(&.{ "1", "10" }));
    try testing.expect(!is_request(&.{ "1", "x", "81" }));
    try testing.expect(!is_request(&.{ "1", "0", "81" }));
    try testing.expect(!is_request(&.{ "1", "10", "81", "3" }));
}

test "walk_line takes the quotes off a printed string and keeps nothing else" {
    try testing.expectEqualStrings("config 4", walk_line("\"config 4\"").?);
    try testing.expectEqual(null, walk_line("Progress: 17823 states checked."));
    try testing.expectEqual(null, walk_line("\""));
    try testing.expectEqual(null, walk_line("\"a\" and \"b\""));
    try testing.expectEqual(null, walk_line(""));
}
