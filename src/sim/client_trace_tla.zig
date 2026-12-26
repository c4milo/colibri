//! Writes one seed of the client trace run as TLA+ (decision 105): a module whose `SeedTrace` is
//! the sequence of the model's states the run went through, and a TLC configuration that checks
//! it against `spec/tla/client_exchanges/ClientExchangesTrace.tla`. `tools/client_trace.sh`
//! writes them for many seeds and runs TLC over them.
const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const quic = @import("quic");
const state_module = @import("client_trace_state.zig");
const plan_module = @import("client_trace_plan.zig");

const Writer = quic.core.Writer;
const State = state_module.State;
const Plan = plan_module.Plan;

pub const Error = quic.core.Writer.Error;

/// The longest line one `print` writes.
const line_len_max: usize = 256;

fn print(writer: *Writer, comptime format: []const u8, arguments: anytype) Error!void {
    var line: [line_len_max]u8 = undefined;
    const text = std.fmt.bufPrint(&line, format, arguments) catch return error.NoSpaceLeft;
    try writer.write_bytes(text);
}

/// The module's name for `seed`, which its file and its configuration's file carry.
pub fn module_name(seed: u64, name: []u8) []const u8 {
    return std.fmt.bufPrint(name, "ClientTraceSeed{x:0>4}", .{seed}) catch unreachable;
}

pub fn write_module(writer: *Writer, name: []const u8, plan: *const Plan, states: []const State) Error!void {
    assert(states.len > 0);
    try print(writer, "---- MODULE {s} ----\nEXTENDS ClientExchangesTrace\n\nSeedTrace == <<\n", .{name});
    for (states, 0..) |*state, index| {
        try write_state(writer, plan.requests, state);
        try writer.write_bytes(if (index + 1 < states.len) ",\n" else "\n");
    }
    try writer.write_bytes(">>\n\nSeedGoal == Len(SeedTrace)\n\n====\n");
}

/// The configuration: the model's constants as the seed's plan and its run set them. Every
/// transport may fail, refuse, reset and send a GOAWAY, since the trace shows which did.
pub fn write_config(writer: *Writer, plan: *const Plan, last: *const State, goaways: u32, steps_max: u64) Error!void {
    try writer.write_bytes("\\* expect: violated\nSPECIFICATION TraceSpec\nCONSTANTS\n");
    const opens = @max(1, @max(last.opens[0], last.opens[1]));
    try print(writer, "    N = {d}\n    Opens = {d}\n    MovesMax = {d}\n", .{ plan.requests, opens, client.constants.limits.moves_max });
    // The run's client speaks h2 over TCP, so TCP is allowed in every seed.
    try print(writer, "    QuicPolicy = \"{t}\"\n    TcpAllowed = TRUE\n", .{plan.policy});
    // Design §8 step 43: the transport the pool opens first.
    try print(writer, "    Prefer = \"{t}\"\n", .{plan.prefer});
    const all = "{\"quic\", \"tcp\"}";
    try print(writer, "    HandshakeFails = {s}\n    Breaks = {s}\n    Goaways = {s}\n", .{ all, all, all });
    try print(writer, "    GoawaysMax = {d}\n    Refusals = {s}\n    Resets = {s}\n", .{ goaways, all, all });
    try write_set(writer, "Idempotent", plan, Plan.idempotent);
    try write_set(writer, "Streamed", plan, Plan.is_streamed);
    // Decision 125: the run's pool holds one TCP connection, which holds every exchange at once.
    try print(writer, "    TcpSlots = {{\"tcp\"}}\n    TcpCapacity = {d}\n", .{plan.requests});
    // h2 resets a cancelled exchange's stream with CANCEL (RFC 9113 §6.4), so its TCP connection
    // drops no response.
    try writer.write_bytes("    TcpDrops = FALSE\n");
    try writer.write_bytes("    ReleaseOnFail = TRUE\n    CloseWhenDrained = TRUE\n    ReportWhenReleased = TRUE\n");
    try writer.write_bytes("    CancelReleases = TRUE\n    SentFailsClosed = TRUE\n    MoveRefused = TRUE\n");
    try writer.write_bytes("    RetireStale = TRUE\n    KeepAlive = TRUE\n    TakeAtHandshake = TRUE\n");
    try writer.write_bytes("    TcpWhenAllowed = TRUE\n    ResendIdempotent = TRUE\n    OneBudget = TRUE\n");
    try writer.write_bytes("    TakeWithinCapacity = TRUE\n    TryOncePerWait = TRUE\n    EndWhenIdle = TRUE\n");
    try writer.write_bytes("    FinishWhenReleased = TRUE\n    CreditAfterRelease = TRUE\n    ResendBeforeTaken = TRUE\n");
    try writer.write_bytes("    Trace <- SeedTrace\n    Goal <- SeedGoal\n");
    try print(writer, "    StepsMax = {d}\nCONSTRAINT Within\nINVARIANT Unfinished\nCHECK_DEADLOCK FALSE\n", .{steps_max});
}

/// The model's set `name` of the exchanges `member` holds for, counted from 1: `Idempotent`, the
/// GETs (decision 124), and `Streamed`, whose bodies go in pieces (decision 153).
fn write_set(writer: *Writer, name: []const u8, plan: *const Plan, member: fn (*const Plan, usize) bool) Error!void {
    try print(writer, "    {s} = {{", .{name});
    var written: usize = 0;
    for (0..plan.requests) |index| {
        if (!member(plan, index)) continue;
        try print(writer, "{s}{d}", .{ separator(written), index + 1 });
        written += 1;
    }
    try writer.write_bytes("}\n");
}

fn boolean(value: bool) []const u8 {
    return if (value) "TRUE" else "FALSE";
}

fn write_state(writer: *Writer, requests: u32, state: *const State) Error!void {
    const n: usize = requests;
    try writer.write_bytes("[");
    try write_names(writer, "stage", state.stage[0..n]);
    try write_names(writer, "carrier", state.carrier[0..n]);
    try write_booleans(writer, "holds", state.holds[0..n]);
    try write_names(writer, "outcome", state.outcome[0..n]);
    try write_numbers(writer, "moved", state.moved[0..n]);
    try write_booleans(writer, "seen", state.seen[0..n]);
    try write_numbers(writer, "processed", state.processed[0..n]);
    try writer.write_bytes("drops |-> <<");
    for (0..n) |index| try print(writer, "{s}FALSE", .{separator(index)});
    try writer.write_bytes(">>, ");
    try print(writer, "phase |-> [quic |-> \"{t}\", tcp |-> \"{t}\"], ", .{ state.phase[0], state.phase[1] });
    try print(writer, "opens |-> [quic |-> {d}, tcp |-> {d}], ", .{ state.opens[0], state.opens[1] });
    try writer.write_bytes("tried |-> {");
    if (state.tried[0]) try writer.write_bytes("\"quic\"");
    if (state.tried[0] and state.tried[1]) try writer.write_bytes(", ");
    if (state.tried[1]) try writer.write_bytes("\"tcp\"");
    try print(writer, "}}, fallback |-> {s}, learned |-> {s}, shut |-> {s}, ", .{ boolean(state.fallback), boolean(state.learned), boolean(state.shut) });
    try print(writer, "stale |-> {s}, ", .{boolean(state.stale)});
    try write_booleans(writer, "handed", state.handed[0..n]);
    try write_booleans(writer, "taken", state.taken[0..n]);
    // The record's last field, with no separator after it.
    try writer.write_bytes("pieces |-> <<");
    for (state.pieces[0..n], 0..) |value, index| try print(writer, "{s}{d}", .{ separator(index), value });
    try writer.write_bytes(">>]");
}

fn write_numbers(writer: *Writer, field: []const u8, values: []const u8) Error!void {
    try print(writer, "{s} |-> <<", .{field});
    for (values, 0..) |value, index| try print(writer, "{s}{d}", .{ separator(index), value });
    try writer.write_bytes(">>, ");
}

fn write_booleans(writer: *Writer, field: []const u8, values: []const bool) Error!void {
    try print(writer, "{s} |-> <<", .{field});
    for (values, 0..) |value, index| try print(writer, "{s}{s}", .{ separator(index), boolean(value) });
    try writer.write_bytes(">>, ");
}

/// A sequence of enum values, each written as the model's string, which is the value's name.
fn write_names(writer: *Writer, field: []const u8, values: anytype) Error!void {
    try print(writer, "{s} |-> <<", .{field});
    for (values, 0..) |value, index| try print(writer, "{s}\"{t}\"", .{ separator(index), value });
    try writer.write_bytes(">>, ");
}

fn separator(index: usize) []const u8 {
    return if (index == 0) "" else ", ";
}
