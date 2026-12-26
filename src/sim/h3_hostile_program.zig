//! The program of the h3 hostile check (`h3_hostile_check.zig`): one public call of colibri's h3
//! connection a step, or a burst of one, in the order the seed draws. A connection that failed
//! or closed is called as an open one is, and each call must return.
//!
//! Each call keeps what its doc comment says of its arguments: a space of one byte or more for
//! `receive`, a length that `release_data` was told of, the bytes of each frame kept as the
//! stream's next. What the calls are for is the seed's: a stream that never opened, a response
//! before a request, DATA after the stream ended.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const h3 = @import("h3");
const h3_hostile_world = @import("h3_hostile_world.zig");
const h3_hostile_streams = @import("h3_hostile_streams.zig");
const h3_hostile_wire = @import("h3_hostile_wire.zig");

const Writer = h3.core.Writer;
const limits = sim.constants.h3_hostile;
const protocol = h3.constants.protocol;
const World = h3_hostile_world.World;
const Violation = h3_hostile_world.Violation;
const Indexing = h3.qpack.Encoder.Indexing;

/// What the program does at one step.
pub const Kind = enum(u8) {
    receive,
    /// Sends the datagrams colibri's `quic` has to send, and gives it the peer's answers.
    send,
    /// `write_request` at a client, and `write_response` at a server.
    head,
    data,
    trailers,
    peek,
    release,
    cancel,
    stop_reading,
    shutdown,
    fail,
    /// The calls that change nothing a peer sees: `field_section`, `goaway_acknowledged`,
    /// `no_error_code`, and a server's `oldest_head_wait` and `delay_head_waits`.
    query,
    start,
};

/// How often the program draws each call: a program calls `receive` and `send` in a loop, and
/// writes more messages than it cancels.
const draws = [_]Kind{
    .receive,      .receive,  .receive, .receive, .receive,  .receive, .receive, .receive,
    .send,         .send,     .send,    .send,    .send,     .send,    .send,    .send,
    .head,         .head,     .head,    .head,    .data,     .data,    .data,    .data,
    .trailers,     .trailers, .peek,    .peek,    .release,  .release, .query,   .cancel,
    .stop_reading, .query,    .query,   .query,   .shutdown, .fail,    .start,
};

/// One section the program writes in this many is one colibri refuses to send.
const invalid_one_in: u64 = 8;

/// A line of a field section: its name and its value.
const Line = [line_parts][]const u8;
const line_parts: usize = 2;

/// The requests the program writes: a GET, a POST that declares five bytes, a HEAD, and one
/// with no `:path`, which colibri refuses to send (RFC 9114 §4.3.1).
const requests = [_][]const Line{
    &.{ .{ ":method", "GET" }, .{ ":scheme", "https" }, .{ ":authority", "example.com" }, .{ ":path", "/" }, .{ "x-c", "colibri" } },
    &.{ .{ ":method", "POST" }, .{ ":scheme", "https" }, .{ ":authority", "example.com" }, .{ ":path", "/" }, .{ "content-length", "5" } },
    &.{ .{ ":method", "HEAD" }, .{ ":scheme", "https" }, .{ ":authority", "example.com" }, .{ ":path", "/" } },
    &.{ .{ ":method", "GET" }, .{ ":scheme", "https" } },
};

/// The responses the program writes: 200, 200 with five bytes declared, 204, an interim 100,
/// 404, and one with no `:status`, which colibri refuses to send (RFC 9114 §4.3.2).
const responses = [_][]const Line{
    &.{ .{ ":status", "200" }, .{ "x-c", "colibri" } },
    &.{ .{ ":status", "200" }, .{ "content-length", "5" } },
    &.{.{ ":status", "204" }},
    &.{.{ ":status", "100" }},
    &.{.{ ":status", "404" }},
    &.{.{ "x-c", "colibri" }},
};

/// The trailer sections the program writes: one line, and a pseudo-header field, which colibri
/// refuses to send (RFC 9114 §4.3).
const trailer_sections = [_][]const Line{
    &.{.{ "x-t", "1" }},
    &.{.{ "x-t", "1" }},
    &.{.{ ":status", "200" }},
};

/// How the program has each line of a section go out (RFC 9204 §4.5).
const indexings = [_]Indexing{ .may_insert, .no_insert, .never_indexed };

/// The error codes a cancel, a stop and a failure draw from: each RFC 9114 §8.1 defines, and
/// the one after them.
const error_codes: u64 = protocol.error_version_fallback - protocol.error_no_error + 1 + 1;

/// The time before the instant that `delay_head_waits` is told of, at most.
const delay_ns_max: u64 = limits.step_long_ns;

/// Takes one step of the program and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = draw_kind(world);
    const repeats = draw_repeats(world);
    for (0..repeats) |_| try act(world, kind);
    return kind;
}

/// The first call of a client's program on a connection: a request.
pub fn first(world: *World) Violation!void {
    if (world.plan.role == .client) try request(world);
}

fn draw_kind(world: *World) Kind {
    var kind = world.pick(Kind, &draws);
    if (kind == .receive and world.receive_rare and !world.one_in(limits.receive_rare_one_in)) kind = .query;
    // The program of a stalled seed sends no datagram.
    if (kind == .send and world.plan.shape == .stalled) kind = .receive;
    // `start` is called once.
    if (kind == .start and world.started) kind = .receive;
    // Each ends what a connection does, so a program calls few.
    if (kind == .shutdown or kind == .fail) return if (world.one_in(limits.ending_one_in)) kind else .query;
    return kind;
}

fn draw_repeats(world: *World) u64 {
    if (!world.one_in(limits.burst_one_in)) return 1;
    if (world.one_in(limits.burst_long_one_in)) return h3.constants.limits.request_streams_max + limits.burst_short_max;
    return world.random.between(1, limits.burst_short_max);
}

fn act(world: *World, kind: Kind) Violation!void {
    const transport = &world.colibri.connection;
    switch (kind) {
        .receive => try receive(world),
        .send => {
            try world.carry(&world.colibri, &world.peer);
            try world.carry(&world.peer, &world.colibri);
        },
        .head => if (world.plan.role == .client) try request(world) else try response(world),
        .data => try data(world),
        .trailers => try trailers(world),
        .peek => try peek(world),
        .release => release(world),
        .cancel => world.h3.cancel(transport, world.stream_to_end(true), error_code(world)),
        .stop_reading => stop_reading(world),
        .shutdown => {
            try refusable(world, world.h3.shutdown(transport, world.now_ns));
            world.shorten_life();
        },
        .fail => {
            const failure = world.h3.fail(transport, error_code(world));
            assert(failure == error.ConnectionFailed);
            try world.failure_recorded();
        },
        .query => query(world),
        .start => if (!world.started) world.start_h3(),
    }
}

fn stop_reading(world: *World) void {
    const id = world.stream_to_end(true);
    world.h3.stop_reading(&world.colibri.connection, id, error_code(world));
}

fn error_code(world: *World) u64 {
    return protocol.error_no_error + world.random.below(error_codes);
}

/// Counts a call that can refuse. One that says the connection failed must have recorded the
/// code (RFC 9114 §8).
fn refusable(world: *World, result: anyerror!void) Violation!void {
    world.refusable(result);
    result catch |refusal| {
        if (refusal == error.ConnectionFailed) try world.failure_recorded();
    };
}

/// Reads events until `receive` has none, into a space the seed draws.
fn receive(world: *World) Violation!void {
    const space = world.pick(usize, &limits.body_spaces);
    for (0..limits.receives_per_step_max) |_| {
        const body = h3_hostile_streams.guarded(&world.body, space);
        const failed = world.h3.failure != null;
        const event = world.h3.receive(&world.colibri.connection, body, world.now_ns) catch {
            world.fold(tag_receive_failed, 0);
            return world.failure_recorded();
        };
        // RFC 9000 §10.2: a connection that is closing reads nothing more from its peer.
        if (failed) return error.ReadAfterFailure;
        if (!h3_hostile_streams.guard_holds(&world.body, space)) return error.WrittenPastBuffer;
        try on_event(world, event orelse return, body);
    }
}

fn on_event(world: *World, event: h3.Connection.Event, body: []const u8) Violation!void {
    world.counts.events += 1;
    world.fold(tag_event, @intFromEnum(std.meta.activeTag(event)));
    switch (event) {
        .settings => {},
        .request => |taken| {
            world.counts.heads += 1;
            world.note_stream(taken.stream_id);
            world.fold(tag_stream, taken.stream_id);
        },
        .response => |taken| {
            world.counts.heads += 1;
            world.fold(tag_stream, taken.stream_id);
        },
        .data => |taken| {
            // `receive` writes content to the front of the space it was given.
            if (taken.octets.len > body.len or (taken.octets.len > 0 and taken.octets.ptr != body.ptr)) return error.WrittenPastBuffer;
            world.counts.contents += 1;
            world.fold(tag_stream, taken.stream_id);
            world.fold(tag_len, taken.octets.len);
        },
        .data_available => |taken| {
            if (world.table.find(taken.stream_id)) |entry| entry.held_len = taken.len;
            world.counts.holds += 1;
            world.fold(tag_stream, taken.stream_id);
            world.fold(tag_len, taken.len);
        },
        .trailers, .end, .goaway => |value| world.fold(tag_stream, value),
        .reset, .refused => |taken| {
            world.fold(tag_stream, taken.stream_id);
            world.fold(tag_len, taken.error_code);
        },
    }
}

/// Sets the world's field section to one of `sections`, whose last is the one colibri refuses
/// to send.
fn fill(world: *World, sections: []const []const Line) void {
    const invalid = world.one_in(invalid_one_in);
    const lines = if (invalid) sections[sections.len - 1] else world.pick([]const Line, sections[0 .. sections.len - 1]);
    world.section.init();
    // Each section the program writes is shorter than colibri's limits.
    for (lines) |line| world.section.append(line[0], line[1]) catch unreachable;
}

/// How each line of the world's field section goes out: the encoder's own choice, or one choice
/// for every line.
fn indexing(world: *World, storage: *[h3.core.constants.limits.field_count_max]Indexing) []const Indexing {
    if (world.coin()) return &.{};
    storage.* = @splat(world.pick(Indexing, &indexings));
    return storage[0..world.section.len()];
}

/// `write_request`: the program keeps the frame as the first bytes of the stream it opened.
fn request(world: *World) Violation!void {
    const space = world.pick(usize, &limits.write_spaces);
    var writer = Writer.init(h3_hostile_streams.guarded(&world.output, space));
    fill(world, &requests);
    var storage: [h3.core.constants.limits.field_count_max]Indexing = undefined;
    const head: h3.Connection.RequestHead = .{
        .section = &world.section,
        .indexing = indexing(world, &storage),
        .hold_data = !world.one_in(limits.hold_data_one_in),
    };
    world.counts.calls += 1;
    const opened = world.h3.write_request(&world.colibri.connection, &head, &writer, world.now_ns);
    if (!h3_hostile_streams.guard_holds(&world.output, space)) return error.WrittenPastBuffer;
    const id = opened catch |refusal| return refused(world, refusal);
    world.note_stream(id);
    world.requests_opened += 1;
    const entry = world.table.find(id) orelse return;
    // The frame is the stream's first bytes: `quic` took none the program wrote for this
    // identifier before the stream opened. A frame is no longer than its space.
    entry.program.reset();
    const kept = entry.program.append(writer.written());
    assert(kept);
    supply(world, id, entry, world.one_in(limits.end_stream_one_in));
}

fn refused(world: *World, refusal: anyerror) Violation!void {
    world.counts.calls_refused += 1;
    world.fold(tag_refused, @intFromBool(refusal == error.ConnectionFailed));
    if (refusal == error.ConnectionFailed) try world.failure_recorded();
}

/// Tells colibri's `quic` that the program's bytes on stream `id` reach their end, and with
/// `end` that the stream ends there (RFC 9000 §19.8).
fn supply(world: *World, id: u64, entry: *h3_hostile_world.Entry, end: bool) void {
    // colibri's h3 supplies its own three streams (decision 79), so the program supplies request
    // streams alone (RFC 9114 §6.1).
    if ((quic.StreamId{ .value = id }).directionality() != .bidirectional) return;
    world.counts.calls += 1;
    // `quic` refuses a stream that was reset, or that is not open.
    quic.Connection.supply(&world.colibri.connection, .{ .value = id }, entry.program.len, end) catch {
        world.counts.calls_refused += 1;
        return;
    };
    entry.program.finished = end;
}

/// The stream of a write, the bytes the program keeps for it, and a writer on a space of them.
const Target = struct {
    id: u64,
    entry: ?*h3_hostile_world.Entry,
    space: usize,
    writer: Writer,
};

/// Draws the stream of a write and a space for its frame, which leaves `after` bytes free after
/// it. Null when the program ended the stream or keeps no space for it.
fn target(world: *World, after: usize) ?Target {
    const id = world.stream_id(true);
    var space = world.pick(usize, &limits.write_spaces);
    const entry = world.table.find(id) orelse {
        // The program keeps no bytes for this stream, so the frame goes nowhere.
        return .{ .id = id, .entry = null, .space = space, .writer = Writer.init(h3_hostile_streams.guarded(&world.output, space)) };
    };
    const side = &entry.program;
    // A program that ended its stream writes no more on it.
    if (side.finished and !world.one_in(limits.hostile_one_in)) return null;
    if (side.free_len() < after) return null;
    space = @min(space, side.free_len() - after);
    return .{ .id = id, .entry = entry, .space = space, .writer = Writer.init(h3_hostile_streams.guarded(side.free(), space)) };
}

/// Checks the space of a write, and keeps the frame and `content` after it as the stream's next
/// bytes when the call wrote it.
fn finish(world: *World, held: *Target, result: anyerror!void, content: []const u8, end: bool) Violation!void {
    world.counts.calls += 1;
    const buffer: []const u8 = if (held.entry) |entry| entry.program.free() else &world.output;
    if (!h3_hostile_streams.guard_holds(buffer, held.space)) return error.WrittenPastBuffer;
    result catch |refusal| return refused(world, refusal);
    const entry = held.entry orelse return;
    entry.program.len += held.writer.written().len;
    // `target` left space for the content.
    const kept = entry.program.append(content);
    assert(kept);
    supply(world, held.id, entry, end);
}

fn response(world: *World) Violation!void {
    var held = target(world, 0) orelse return;
    fill(world, &responses);
    var storage: [h3.core.constants.limits.field_count_max]Indexing = undefined;
    const lines = indexing(world, &storage);
    const result = world.h3.write_response(&world.colibri.connection, held.id, &world.section, lines, &held.writer, world.now_ns);
    try finish(world, &held, result, "", world.one_in(limits.end_stream_one_in));
}

fn trailers(world: *World) Violation!void {
    var held = target(world, 0) orelse return;
    fill(world, &trailer_sections);
    const result = world.h3.write_trailers(&world.colibri.connection, held.id, &world.section, &held.writer, world.now_ns);
    try finish(world, &held, result, "", world.coin());
}

/// `write_data_header`, and the content it states after it.
fn data(world: *World) Violation!void {
    const len = world.pick(u32, &limits.data_lens);
    var held = target(world, len) orelse return;
    const result = world.h3.write_data_header(held.id, len, &held.writer, world.now_ns);
    try finish(world, &held, result, h3_hostile_wire.content[0..len], world.one_in(limits.end_stream_one_in));
}

/// A stream that holds content the program has not released, or else any stream.
fn held_stream(world: *World) u64 {
    for (world.known) |id| {
        const entry = world.table.find(id) orelse continue;
        if (entry.held_len > 0 and world.coin()) return id;
    }
    return world.stream_id(true);
}

fn peek(world: *World) Violation!void {
    const id = held_stream(world);
    const space = world.pick(usize, &limits.body_spaces);
    const body = h3_hostile_streams.guarded(&world.body, space);
    const len = world.h3.peek_data(&world.colibri.connection, id, body);
    if (len > space or !h3_hostile_streams.guard_holds(&world.body, space)) return error.WrittenPastBuffer;
    world.fold(tag_len, len);
}

/// `release_data`, with a length no greater than the last `data_available` event on the stream
/// reported. The program then holds none until the next event.
fn release(world: *World) void {
    const id = held_stream(world);
    var len: u64 = 0;
    if (world.table.find(id)) |entry| {
        len = if (world.coin()) entry.held_len else world.random.between(0, entry.held_len);
        entry.held_len = 0;
    }
    world.h3.release_data(&world.colibri.connection, id, len);
    world.counts.released += len;
    world.fold(tag_len, len);
}

fn query(world: *World) void {
    world.fold(tag_len, world.h3.field_section().len());
    world.fold(tag_len, @intFromBool(world.h3.goaway_acknowledged(&world.colibri.connection)));
    world.fold(tag_len, world.h3.no_error_code());
    if (world.plan.role != .server) return;
    // `delay_head_waits` takes a span that ends no later than now.
    const from_ns = world.now_ns -| world.random.below(delay_ns_max);
    if (world.coin()) world.h3.delay_head_waits(from_ns, world.now_ns);
    if (world.h3.oldest_head_wait()) |wait| world.fold(tag_stream, wait.stream_id);
}

const tag_event: u8 = 0xd0;
const tag_stream: u8 = 0xd1;
const tag_len: u8 = 0xd2;
const tag_refused: u8 = 0xd3;
const tag_receive_failed: u8 = 0xd4;
