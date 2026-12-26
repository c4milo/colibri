//! The h11 calls replay (design §8 step 112, decision 187's "What it leaves open"): a real h11
//! connection in its server role, driven down the walks of `spec/tla/h11_server_calls`.
//!
//! TLC writes random walks of the model (`tools/h11_calls_replay.sh`). Each line of a walk is
//! one step, a unit of the peer's bytes or a call of the program, with the result class that
//! the model states for the call and the model's state after it (`h11_calls_walk.zig`). The
//! replay makes each step on the connection (`h11_calls_world.zig`), and requires the code's
//! result class and the connection's fields to equal the model's after each step.
//!
//! A mismatch stops the replay. `Replay.mismatch` then names the walk, the step, the field, the
//! model's value and the code's value, and `Replay.walk()` is the walk's lines up to the step.
//!
//! A halt inside colibri stops the process before the replay can name the step. The command
//! prints each walk's number before it runs it, so the last line printed names the walk.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h11_calls_walk = @import("h11_calls_walk.zig");
const h11_calls_world = @import("h11_calls_world.zig");

const limits = sim.constants.h11_calls;
const State = h11_calls_walk.State;

pub const Error = h11_calls_walk.Error || h11_calls_world.Error || error{
    /// The code's result class or one of the connection's fields differs from the model's.
    Mismatch,
    /// A step before the line that starts a walk, or a walk longer than `walk_len_max`.
    WalkOutOfPlace,
};

/// What differed, in text that is valid until the replay's next line.
pub const Mismatch = struct {
    walk: u64,
    step: u32,
    /// `result`, `has_pending and should_close`, or the name of a field of `State`.
    field: []const u8,
    model: []const u8,
    code: []const u8,
};

/// What a replay did, which its command prints.
pub const Census = struct {
    walks: u64 = 0,
    steps: u64 = 0,
    /// The steps that are a unit of the peer's bytes, and the calls of the program.
    units: u64 = 0,
    calls: u64 = 0,
    /// The calls that the connection refused with an error.
    calls_refused: u64 = 0,
    /// The walks whose connection failed, and those whose connection closed.
    walks_failed: u64 = 0,
    walks_closed: u64 = 0,
    /// The steps of each kind of event.
    events: [event_kinds]u64 = @splat(0),
};

pub const event_kinds = std.meta.fields(h11_calls_walk.Event).len;

pub const Replay = struct {
    world: h11_calls_world.World,
    census: Census,
    /// Whether a line has started a walk, and what its connection did.
    in_walk: bool,
    failed: bool,
    closed: bool,
    mismatch: ?Mismatch,
    /// The lines of the current walk, each with its line feed.
    walk_text: [limits.walk_len_max]u8,
    walk_text_len: usize,
    model_value: [limits.value_len_max]u8,
    code_value: [limits.value_len_max]u8,

    pub fn init(replay: *Replay) void {
        replay.world.start(0);
        replay.census = .{};
        replay.in_walk = false;
        replay.failed = false;
        replay.closed = false;
        replay.mismatch = null;
        replay.walk_text = @splat(0);
        replay.walk_text_len = 0;
        replay.model_value = @splat(0);
        replay.code_value = @splat(0);
    }

    /// The lines of the current walk that the replay has read.
    pub fn walk(replay: *const Replay) []const u8 {
        return replay.walk_text[0..replay.walk_text_len];
    }

    /// Reads one line of a file of walks: the line that starts a walk, or one step.
    pub fn feed(replay: *Replay, text: []const u8) Error!void {
        assert(replay.mismatch == null);
        if (text.len == 0) return;
        if (try h11_calls_walk.config(text)) |discard_len_max| {
            replay.end_walk();
            replay.world.start(discard_len_max);
            replay.in_walk = true;
            replay.census.walks += 1;
            replay.walk_text_len = 0;
            return replay.keep(text);
        }
        if (!replay.in_walk) return error.WalkOutOfPlace;
        try replay.keep(text);
        try replay.step(try h11_calls_walk.parse(text));
    }

    /// Counts the walk that the last line ended. The command calls it after the last line.
    pub fn end_walk(replay: *Replay) void {
        if (replay.failed) replay.census.walks_failed += 1;
        if (replay.closed) replay.census.walks_closed += 1;
        replay.failed = false;
        replay.closed = false;
        replay.in_walk = false;
    }

    fn keep(replay: *Replay, text: []const u8) Error!void {
        const space = replay.walk_text.len - replay.walk_text_len;
        if (text.len >= space) return error.WalkOutOfPlace;
        @memcpy(replay.walk_text[replay.walk_text_len..][0..text.len], text);
        replay.walk_text[replay.walk_text_len + text.len] = '\n';
        replay.walk_text_len += text.len + 1;
    }

    /// Makes one step on the connection, and compares what the code did with the model.
    fn step(replay: *Replay, line: h11_calls_walk.Line) Error!void {
        const applied = try replay.world.apply(line.event);
        replay.count(line.event, applied.refused);
        if (!std.mem.eql(u8, applied.result, line.result)) {
            return replay.differ(line.step, "result", line.result, applied.result);
        }
        const code = replay.world.state();
        try replay.compare(line.step, line.state.compared(), code.compared());
        if (!replay.world.observers_agree()) {
            return replay.differ(line.step, "has_pending and should_close", "as the fields say", "another answer");
        }
        replay.failed = replay.failed or code.failed;
        replay.closed = replay.closed or code.phase == .closed;
    }

    fn count(replay: *Replay, event: h11_calls_walk.Event, refused: bool) void {
        const census = &replay.census;
        census.events[@intFromEnum(event)] += 1;
        if (event == .init) return;
        census.steps += 1;
        if (event == .peer) census.units += 1 else census.calls += 1;
        if (refused) census.calls_refused += 1;
    }

    /// Requires each field of the code's state to equal the model's, and names the first that
    /// differs.
    fn compare(replay: *Replay, at: u32, model: State, code: State) Error!void {
        inline for (std.meta.fields(State)) |field| {
            const model_field = @field(model, field.name);
            const code_field = @field(code, field.name);
            if (model_field != code_field) {
                const format = if (@typeInfo(field.type) == .@"enum") "{t}" else "{}";
                const model_text = std.fmt.bufPrint(&replay.model_value, format, .{model_field}) catch unreachable;
                const code_text = std.fmt.bufPrint(&replay.code_value, format, .{code_field}) catch unreachable;
                return replay.differ(at, field.name, model_text, code_text);
            }
        }
    }

    fn differ(replay: *Replay, at: u32, field: []const u8, model: []const u8, code: []const u8) Error {
        replay.mismatch = .{ .walk = replay.census.walks, .step = at, .field = field, .model = model, .code = code };
        return error.Mismatch;
    }
};

/// Replays every walk of `text`, a file of walks read whole.
pub fn replay_text(replay: *Replay, text: []const u8) Error!Census {
    replay.init();
    var lines = std.mem.splitScalar(u8, text, '\n');
    // Bounded by the lines of `text`.
    while (lines.next()) |line| try replay.feed(line);
    replay.end_walk();
    return replay.census;
}

/// The storage the tests write into, placed outside any stack frame.
var test_replay: Replay align(@alignOf(Replay)) = undefined;

test "design §8 step 112: the committed walks of the model replay against the code" {
    const census = try replay_text(&test_replay, @embedFile("h11_calls_walks.txt"));
    try std.testing.expectEqual(limits.committed_walks, census.walks);
    try std.testing.expectEqual(limits.committed_steps, census.steps);
    try std.testing.expect(census.calls_refused > 0 and census.walks_failed > 0 and census.walks_closed > 0);
}

test "RFC 9112 §9.3: the pinned walk ends a response while a chunk-size line is half read under a bound of 1" {
    // Seed 56, walk 72 of `zig build tla -- walks 56 2600 81`. About 1 walk in 26,000 reaches
    // this order, and the committed walks hold none, so this one is kept by hand.
    const census = try replay_text(&test_replay, @embedFile("h11_calls_walks_pinned.txt"));
    try std.testing.expectEqual(1, census.walks);
}

test "a result class that differs from the model's is a mismatch that names its step" {
    const walk_text =
        \\config 0
        \\0 init - | head ----- p0 wnone/0/- rnone/0/size_line/0 d0 q0/0
        \\1 body:1:full NoBody | head ----- p0 wnone/0/- rnone/0/size_line/0 d0 q0/0
        \\2 end:-:full wrote | head ----- p0 wnone/0/- rnone/0/size_line/0 d0 q0/0
    ;
    try std.testing.expectError(error.Mismatch, replay_text(&test_replay, walk_text));
    const mismatch = test_replay.mismatch.?;
    try std.testing.expect(mismatch.walk == 1 and mismatch.step == test_replay.census.steps);
    try std.testing.expectEqualStrings("result", mismatch.field);
    try std.testing.expectEqualStrings("wrote", mismatch.model);
    try std.testing.expectEqualStrings("NoBody", mismatch.code);
}

test "a field that differs from the model's is a mismatch that names the field" {
    const walk_text =
        \\config 0
        \\0 init - | head ----- p0 wnone/0/- rnone/0/size_line/0 d0 q0/0
        \\1 peer:Hn sent | head ----- p0 wnone/0/- rnone/0/size_line/0 d0 q1/0
        \\2 receive:all 1:request | head ----- p0 wnone/0/- rnone/0/size_line/0 d0 q0/0
    ;
    try std.testing.expectError(error.Mismatch, replay_text(&test_replay, walk_text));
    try std.testing.expectEqualStrings("phase", test_replay.mismatch.?.field);
    try std.testing.expectEqualStrings("head", test_replay.mismatch.?.model);
    try std.testing.expectEqualStrings("waiting", test_replay.mismatch.?.code);
}

test "a step before the line that starts a walk is refused" {
    try std.testing.expectError(error.WalkOutOfPlace, replay_text(&test_replay, "1 closed whole | closed"));
}
