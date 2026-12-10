//! The peer of the h2 hostile check (`h2_hostile_check.zig`): one frame a step, or a burst of
//! one. Each frame is well-formed: colibri's header writer wrote its header, and its payload has
//! the length its type takes. Its values are the seed's, so some are false: a stream that never
//! opened, a field block that ends in another frame or in none, an increment of 0, DATA past a
//! window. The input checks draw the frames that are not well-formed (`h2_input_check.zig`).
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const core = @import("core");
const h2 = @import("h2");
const h2_hostile_world = @import("h2_hostile_world.zig");

const limits = sim.constants.h2_hostile;
const protocol = h2.constants.protocol;
const World = h2_hostile_world.World;
const Violation = h2_hostile_world.Violation;

/// What the peer does at one step.
pub const Kind = enum(u8) {
    headers,
    continuation,
    data,
    rst_stream,
    window_update,
    settings,
    settings_ack,
    ping,
    goaway,
    priority,
    push_promise,
    /// A stream opened and reset at once, again and again (RFC 9113 §6.4).
    churn,
};

/// Field blocks a client sends, in HPACK (RFC 7541 §6): a GET, a POST that declares five bytes,
/// a trailer section, and a request with no `:path`, which RFC 9113 §8.3.1 calls malformed.
const request_blocks = [_][]const u8{
    "\x82\x86\x84\x41\x0bexample.com",
    "\x83\x86\x84\x41\x0bexample.com\x5c\x015",
    "\x40\x03x-t\x011",
    "\x82\x86",
};

/// Field blocks a server sends: 200, 204, 304, 200 with five bytes declared, an interim 100, and
/// a trailer section.
const response_blocks = [_][]const u8{
    "\x88",
    "\x89",
    "\x8b",
    "\x88\x5c\x015",
    "\x48\x03100",
    "\x40\x03x-t\x011",
};

/// Values of settings beside the ones RFC 9113 §6.5.2 names: a few streams, a window 16 times
/// the initial one, and a short and a long field section.
const streams_few: u32 = 100;
const window_large: u32 = 1_048_576;
const header_list_short: u32 = 100;
const header_list_long: u32 = 65_536;
/// SETTINGS_ENABLE_PUSH takes 0 or 1, and any other value is a PROTOCOL_ERROR (§6.5.2).
const enable_push_invalid: u32 = 2;

/// The settings an honest peer sends: each identifier RFC 9113 §6.5.2 defines, at values it allows.
const settings_honest = [_][setting_parts]u32{
    .{ protocol.setting_header_table_size, 0 },
    .{ protocol.setting_header_table_size, protocol.header_table_size_initial },
    .{ protocol.setting_enable_push, 0 },
    .{ protocol.setting_max_concurrent_streams, 1 },
    .{ protocol.setting_max_concurrent_streams, streams_few },
    .{ protocol.setting_initial_window_size, 0 },
    .{ protocol.setting_initial_window_size, protocol.initial_window_size_initial },
    .{ protocol.setting_initial_window_size, window_large },
    .{ protocol.setting_max_frame_size, protocol.max_frame_size_min },
    .{ protocol.setting_max_frame_size, protocol.max_frame_size_max },
    .{ protocol.setting_max_header_list_size, header_list_short },
    .{ protocol.setting_max_header_list_size, header_list_long },
};

/// A setting is its identifier and its value.
const setting_parts: usize = 2;

/// The values a hostile setting takes: each bound §6.5.2 names, and the values beside them.
const setting_values = [_]u32{
    0,
    1,
    enable_push_invalid,
    protocol.max_frame_size_min - 1,
    protocol.max_frame_size_max + 1,
    protocol.window_max,
    protocol.window_max + 1,
    std.math.maxInt(u32),
};

/// The increments an honest WINDOW_UPDATE carries, and the hostile ones: 0, which RFC 9113 §6.9
/// makes an error, and the most, which takes a window past §6.9.1's bound.
const increment_short: u32 = 1024;
const increments_honest = [_]u32{ 1, increment_short, protocol.initial_window_size_initial };
const increments_hostile = [_]u32{ 0, protocol.window_max };

/// The error codes a RST_STREAM draws from: each RFC 9113 §7 defines, and the one after them.
const error_code_bound: u64 = protocol.error_http_1_1_required + 1 + 1;

/// A burst that passes the stream table's length holds this many frames for each record.
const table_passes: u64 = 2;

/// The frames of a burst as long as the stream table and more.
pub const burst_long: u64 = table_passes * h2.constants.limits.concurrent_streams_max;

/// The full DATA frames that carry more than the largest window (RFC 9113 §6.9.1).
pub const flood_frames: u64 = protocol.window_max / h2.constants.limits.frame_size_max + 1 + 1;

/// Takes one step of the peer and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = draw_kind(world);
    const repeats = draw_repeats(world);
    switch (kind) {
        .churn => try churn(world, repeats),
        else => try burst(world, write(world, kind), repeats),
    }
    return kind;
}

/// Sends more DATA than the largest window holds on one stream, which the program may reset
/// first: colibri then counts the frames against the connection's window alone (RFC 9113 §6.9).
pub fn flood(world: *World) Violation!void {
    const id = world.pick(u32, &world.known);
    if (world.coin()) world.connection.reset_stream(id, protocol.error_cancel) catch {};
    const bytes = world.frame(.data, 0, id, h2_hostile_world.payload[0..h2.constants.limits.frame_size_max], &.{});
    try burst(world, bytes, flood_frames);
}

fn draw_kind(world: *World) Kind {
    // RFC 9113 §4.3: a field block in progress takes only its CONTINUATION frames.
    if (world.block_stream != protocol.connection_stream_id and !world.one_in(limits.block_broken_one_in)) return .continuation;
    return honest_or_data(world, @enumFromInt(world.random.below(std.meta.fields(Kind).len)));
}

/// An honest peer sends some kinds only in one role or one state. The driver sends each of those
/// once in `hostile_one_in`, and DATA in its place the other times.
fn honest_or_data(world: *World, kind: Kind) Kind {
    const honest = switch (kind) {
        // RFC 9113 §6.10: a CONTINUATION frame follows a frame that left its block open.
        .continuation => false,
        // §6.5.3: colibri sent one SETTINGS frame, at its preface, and this driver answers no other.
        .settings_ack => false,
        // §8.4: a server promises, and §5.1.1: a client opens streams with HEADERS.
        .push_promise => world.plan.role == .client,
        .churn => world.plan.role == .server,
        else => true,
    };
    // RFC 9113 §6.8: a GOAWAY ends the streams past it, so an honest peer sends few.
    if (kind == .goaway) return if (world.one_in(limits.ending_one_in)) kind else .data;
    return if (honest or world.one_in(limits.hostile_one_in)) kind else .data;
}

fn draw_repeats(world: *World) u64 {
    if (!world.one_in(limits.burst_one_in)) return 1;
    if (world.one_in(limits.burst_long_one_in)) return burst_long;
    return world.random.between(1, limits.burst_short_max);
}

/// Feeds `bytes` up to `repeats` times, and stops once the connection takes none.
fn burst(world: *World, bytes: []const u8, repeats: u64) Violation!void {
    for (0..repeats) |_| {
        if (!try world.feed(bytes)) return;
    }
}

/// Opens a stream with a whole request and resets it, `repeats` times.
fn churn(world: *World, repeats: u64) Violation!void {
    for (0..repeats) |_| {
        const id = world.open_peer_stream();
        const flags = protocol.flag_end_headers | protocol.flag_end_stream;
        if (!try world.feed(world.frame(.headers, flags, id, block_of(world), &.{}))) return;
        if (!try world.feed(world.frame(.rst_stream, 0, id, &int_bytes(protocol.error_cancel), &.{}))) return;
    }
}

/// Writes the frame of `kind` into the world's input and returns it.
fn write(world: *World, kind: Kind) []const u8 {
    return switch (kind) {
        .headers => headers(world),
        .continuation => continuation(world),
        .data => data(world),
        .rst_stream => world.frame(.rst_stream, 0, world.stream_id(), &int_bytes(@intCast(world.random.below(error_code_bound))), &.{}),
        .window_update => window_update(world),
        .settings => settings(world),
        .settings_ack => world.frame(.settings, protocol.flag_ack, protocol.connection_stream_id, &.{}, &.{}),
        .ping => world.frame(.ping, if (world.coin()) protocol.flag_ack else 0, protocol.connection_stream_id, "colibri!", &.{}),
        .goaway => world.frame(.goaway, 0, protocol.connection_stream_id, &int_bytes(world.stream_id()), &int_bytes(protocol.error_no_error)),
        .priority => world.frame(.priority, 0, world.stream_id(), &int_bytes(world.stream_id()), "\x10"),
        .push_promise => push_promise(world),
        .churn => unreachable,
    };
}

/// The four bytes of a 32-bit field, in network byte order (RFC 9113 §2.2).
fn int_bytes(value: u32) [@sizeOf(u32)]u8 {
    var bytes: [@sizeOf(u32)]u8 = undefined;
    var writer = core.Writer.init(&bytes);
    writer.write_int_big(u32, value) catch unreachable;
    return bytes;
}

/// A whole field block the peer's role sends.
fn block_of(world: *World) []const u8 {
    if (world.plan.role == .server) return world.pick([]const u8, &request_blocks);
    return world.pick([]const u8, &response_blocks);
}

/// Cuts `block` where the seed says, keeps the rest for the CONTINUATION frames, and returns the
/// first part and whether the block ends with it.
fn begin_block(world: *World, id: u32, block: []const u8) struct { []const u8, bool } {
    const cut = if (world.coin()) block.len else world.random.below(block.len + 1);
    world.block_rest = block[cut..];
    const whole = cut == block.len;
    // An honest peer sets END_HEADERS on the frame that ends the block, and on no other.
    const ends = if (world.one_in(limits.hostile_one_in)) world.coin() else whole;
    world.block_stream = if (ends) protocol.connection_stream_id else id;
    return .{ block[0..cut], ends };
}

fn headers(world: *World) []const u8 {
    // A server's peer opens a stream with its HEADERS; a client's peer answers a stream.
    const opens = world.plan.role == .server and !world.one_in(limits.known_stream_one_in);
    const id = if (opens) world.open_peer_stream() else world.stream_id();
    const fragment, const ends = begin_block(world, id, block_of(world));
    var flags: u8 = if (ends) protocol.flag_end_headers else 0;
    if (world.one_in(limits.end_stream_one_in)) flags |= protocol.flag_end_stream;
    return world.frame(.headers, flags, id, fragment, &.{});
}

fn continuation(world: *World) []const u8 {
    const open = world.block_stream != protocol.connection_stream_id;
    const id = if (open and !world.one_in(limits.hostile_one_in)) world.block_stream else world.stream_id();
    const rest = world.block_rest;
    const cut = if (world.coin()) rest.len else world.random.below(rest.len + 1);
    world.block_rest = rest[cut..];
    const ends = if (world.one_in(limits.hostile_one_in)) world.coin() else cut == rest.len;
    if (ends) world.block_stream = protocol.connection_stream_id;
    return world.frame(.continuation, if (ends) protocol.flag_end_headers else 0, id, rest[0..cut], &.{});
}

fn data(world: *World) []const u8 {
    const max = h2.constants.limits.frame_size_max;
    var len: u32 = if (world.one_in(limits.full_frame_one_in)) max else world.pick(u32, &limits.data_lens);
    // RFC 9113 §4.2: a frame longer than SETTINGS_MAX_FRAME_SIZE is a FRAME_SIZE_ERROR.
    if (world.one_in(limits.hostile_one_in * limits.hostile_one_in)) len = max + 1;
    const flags: u8 = if (world.one_in(limits.end_stream_one_in)) protocol.flag_end_stream else 0;
    return world.frame(.data, flags, world.stream_id(), h2_hostile_world.payload[0..len], &.{});
}

fn window_update(world: *World) []const u8 {
    const id = if (world.coin()) protocol.connection_stream_id else world.stream_id();
    const increment = if (world.one_in(limits.hostile_one_in)) world.pick(u32, &increments_hostile) else world.pick(u32, &increments_honest);
    return world.frame(.window_update, 0, id, &int_bytes(increment), &.{});
}

fn settings(world: *World) []const u8 {
    var drawn = world.pick([setting_parts]u32, &settings_honest);
    if (world.one_in(limits.hostile_one_in)) {
        // RFC 9113 §6.5.2: a receiver ignores an identifier it does not know, here the one after the last.
        drawn = .{ @intCast(world.random.between(protocol.setting_header_table_size, protocol.setting_max_header_list_size + 1)), world.pick(u32, &setting_values) };
    }
    var setting: [protocol.setting_len]u8 = undefined;
    var writer = core.Writer.init(&setting);
    writer.write_int_big(u16, @intCast(drawn[0])) catch unreachable;
    writer.write_int_big(u32, drawn[1]) catch unreachable;
    return world.frame(.settings, 0, protocol.connection_stream_id, &setting, &.{});
}

fn push_promise(world: *World) []const u8 {
    const id = world.stream_id();
    const promised = world.peer_next_id & ~@as(u32, 1);
    const fragment, const ends = begin_block(world, id, world.pick([]const u8, &request_blocks));
    return world.frame(.push_promise, if (ends) protocol.flag_end_headers else 0, id, &int_bytes(promised), fragment);
}

comptime {
    assert(burst_long > h2.constants.limits.concurrent_streams_max);
    assert(flood_frames * h2.constants.limits.frame_size_max > protocol.window_max);
}
