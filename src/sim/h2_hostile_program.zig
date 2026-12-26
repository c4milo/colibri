//! The program of the h2 hostile check (`h2_hostile_check.zig`): one call a step, or a burst of
//! one. Each call keeps the contract its doc comment states, since a program that breaks one is in
//! error and colibri may halt on it. What the seed chooses is the order: a call between any two
//! frames of the peer, on any stream, on a connection that failed, and no write of colibri's
//! pending frames for as long as the seed says (decision 187 rulings 1 and 2).
//!
//! `release_stream` is not called with a stream the peer opened: it has a contract over what the
//! program read before, which this driver does not track. A call may
//! name stream 0 and an identifier past 31 bits, which name no stream (RFC 9113 §5.1.1): colibri
//! refuses each, and `release_stream` is called with those alone.
const std = @import("std");
const sim = @import("sim");
const h2 = @import("h2");
const h2_hostile_world = @import("h2_hostile_world.zig");
const h2_hostile_peer = @import("h2_hostile_peer.zig");

const limits = sim.constants.h2_hostile;
const protocol = h2.constants.protocol;
const World = h2_hostile_world.World;
const Violation = h2_hostile_world.Violation;

/// What the program does at one step.
pub const Kind = enum(u8) {
    write_pending,
    write_replies,
    /// A request at a client, and a response at a server.
    head,
    data,
    trailers,
    alt_svc,
    reset,
    widen,
    shutdown,
    fail,
    /// The calls that change nothing.
    query,
    /// A stream opened and reset, again and again, at a client.
    churn,
};

/// The statuses a response carries: one RFC 9110 §15 does not define, an interim one, and four
/// final ones, two of which take no content (§15.3.5, §15.4.5).
const status_undefined: u16 = 99;
const status_continue: u16 = 100;
const status_ok: u16 = 200;
const status_no_content: u16 = 204;
const status_not_modified: u16 = 304;
const status_not_found: u16 = 404;
const statuses = [_]u16{ status_undefined, status_continue, status_ok, status_no_content, status_not_modified, status_not_found };

/// The window lengths a program asks for, up to every value of the type.
const window_large: u64 = 1_048_576;
const window_lens = [_]u64{ 0, 1, protocol.initial_window_size_initial, window_large, std.math.maxInt(u64) };

/// The error codes a reset draws from: each RFC 9113 §7 defines, and the one after them.
const error_code_bound: u64 = protocol.error_http_1_1_required + 1 + 1;

const request_get: h2.Connection.RequestHead = .{ .method = "GET", .scheme = "https", .path = "/", .authority = "example.test" };
const request_post: h2.Connection.RequestHead = .{ .method = "POST", .scheme = "https", .path = "/", .authority = "example.test" };

/// The Alt-Svc field value a server advertises (RFC 7838 §3).
const alt_svc_value = "h3=\":443\"";

/// A stream identifier for a call: any the driver aims a frame at, stream 0 among them, and
/// now and then one past 31 bits.
fn stream_of(world: *World) u32 {
    const id = world.stream_id();
    return if (world.one_in(limits.hostile_one_in)) id | ~protocol.stream_id_max else id;
}

/// An identifier that names no stream: stream 0, or one past 31 bits.
fn no_stream(world: *World) u32 {
    return if (world.coin()) protocol.connection_stream_id else world.stream_id() | ~protocol.stream_id_max;
}

/// Takes one step of the program and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = draw_kind(world);
    const repeats: u64 = if (kind == .churn) draw_repeats(world) else 1;
    for (0..repeats) |_| try call(world, kind);
    return kind;
}

fn draw_kind(world: *World) Kind {
    return allowed_or_query(world, @enumFromInt(world.random.below(std.meta.fields(Kind).len)));
}

/// A program that writes none of colibri's pending frames asks a question where another would
/// write. So does each program at most of the calls that end what its connection does.
fn allowed_or_query(world: *World, kind: Kind) Kind {
    return switch (kind) {
        .write_pending, .write_replies => if (world.plan.shape == .busy) kind else .query,
        .shutdown, .fail => if (world.one_in(limits.ending_one_in)) kind else .query,
        else => kind,
    };
}

fn draw_repeats(world: *World) u64 {
    if (world.one_in(limits.burst_long_one_in)) return h2_hostile_peer.burst_long;
    return world.random.between(1, limits.burst_short_max);
}

fn call(world: *World, kind: Kind) Violation!void {
    const connection = &world.connection;
    switch (kind) {
        .write_pending => {
            const space = world.output[0..world.pick(usize, &limits.write_spaces)];
            _ = try world.written(connection.write_pending(space, world.now_ns), space.len);
        },
        .write_replies => {
            const space = world.output[0..world.pick(usize, &limits.write_spaces)];
            _ = try world.written(connection.write_replies(space), space.len);
        },
        .head => try head(world),
        .data => try data(world),
        .trailers => try sent(world, connection.write_trailers(&world.output, stream_of(world), &.{.{ .name = "x-t", .value = "1" }})),
        .alt_svc => try alt_svc(world),
        .reset => refusable(world, connection.reset_stream(stream_of(world), @intCast(world.random.below(error_code_bound)))),
        .widen => {
            connection.widen_stream_window(stream_of(world), world.pick(u64, &window_lens));
            connection.release_stream(no_stream(world), 1);
        },
        .shutdown => connection.shutdown(protocol.error_no_error),
        .fail => {
            if (!connection.has_failed()) world.count_failure(protocol.error_internal_error);
            connection.fail(protocol.error_internal_error) catch {};
        },
        .query => query(world),
        .churn => try churn(world),
    }
}

/// Counts a call that can refuse, and whether it did.
fn refusable(world: *World, result: anyerror!void) void {
    world.counts.calls += 1;
    result catch {
        world.counts.calls_refused += 1;
        world.fold(tag_refused, 0);
    };
}

/// Takes the count a send returned, or its refusal.
fn sent(world: *World, result: anyerror!usize) Violation!void {
    const len = result catch return refusable(world, error.Refused);
    refusable(world, {});
    _ = try world.written(len, world.output.len);
}

fn head(world: *World) Violation!void {
    const end = world.coin();
    if (world.plan.role == .server) {
        return sent(world, world.connection.write_response(&world.output, stream_of(world), world.pick(u16, &statuses), &.{}, end));
    }
    const request = if (world.coin()) &request_get else &request_post;
    const opened = world.connection.write_request(&world.output, request, &.{}, &.{}, end) catch return refusable(world, error.Refused);
    refusable(world, {});
    world.note_stream(opened.stream_id);
    _ = try world.written(opened.written, world.output.len);
}

fn data(world: *World) Violation!void {
    const max = h2.constants.limits.frame_size_max;
    const len = if (world.one_in(limits.full_frame_one_in)) max else world.pick(u32, &limits.data_lens);
    const id = stream_of(world);
    if (world.one_in(limits.data_header_one_in)) return data_header(world, id, len);
    const result = world.connection.write_data(&world.output, id, h2_hostile_world.payload[0..len], world.one_in(limits.end_stream_one_in)) catch return refusable(world, error.Refused);
    refusable(world, {});
    _ = world.connection.sendable_len(id, world.output.len, len);
    _ = try world.written(result.written, world.output.len);
}

/// Writes the header of a DATA frame alone, as a program that sends the content from its own
/// memory does (decision 138), and copies the content after it.
fn data_header(world: *World, id: u32, len: u32) Violation!void {
    const header = world.output[0..protocol.frame_header_len];
    const end = world.one_in(limits.end_stream_one_in);
    const result = world.connection.write_data_header(header, world.output.len, id, len, end) catch return refusable(world, error.Refused);
    refusable(world, {});
    // The header states the bytes the caller sends after it, which fit the space.
    if (result.consumed > len or result.written > header.len) return error.WrittenPastBuffer;
    const frame_len = try world.written(result.written + result.consumed, world.output.len);
    @memcpy(world.output[result.written..frame_len], h2_hostile_world.payload[0..result.consumed]);
}

fn alt_svc(world: *World) Violation!void {
    // `write_alt_svc` is a server's call.
    const id = stream_of(world);
    if (world.plan.role != .server) return query(world);
    return sent(world, world.connection.write_alt_svc(&world.output, id, alt_svc_value));
}

fn query(world: *World) void {
    const connection = &world.connection;
    var answers: u64 = @intFromBool(connection.has_pending());
    answers = answers << 1 | @intFromBool(connection.window_update_due());
    answers = answers << 1 | @intFromBool(connection.has_failed());
    answers = answers << 1 | @intFromBool(connection.preface_done());
    answers = answers << 1 | @intFromBool(connection.settings_deadline_ns() != null);
    world.fold(tag_query, answers);
}

/// Opens a stream, cancels it, and writes the RST_STREAM when the program writes at all. A
/// server opens no stream (decision 17), so there the step resets one the peer opened.
fn churn(world: *World) Violation!void {
    if (world.plan.role == .client) try head(world);
    refusable(world, world.connection.reset_stream(world.known[(world.known_next + limits.known_streams_max - 1) % limits.known_streams_max], protocol.error_cancel));
    if (world.plan.shape != .busy) return;
    _ = try world.written(world.connection.write_pending(&world.output, world.now_ns), world.output.len);
}

const tag_refused: u8 = 0xe0;
const tag_query: u8 = 0xe1;
