//! The calls on streams that the program of the QUIC hostile check makes
//! (`quic_hostile_program.zig`). Most name a stream the driver knows, and one in
//! `hostile_one_in` names any other.
//!
//! The program goes on calling a stream after `read`, `peek` or `consume` reported the peer's
//! reset (RFC 9000 §3.2), which no doc comment forbids. `consume` then passes a length a `peek`
//! copied before the reset, and colibri refuses it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const quic_hostile_world = @import("quic_hostile_world.zig");

const limits = sim.constants.quic_hostile;
const protocol = quic.constants.protocol;
const Connection = quic.Connection;
const World = quic_hostile_world.World;
const Known = quic_hostile_world.Known;
const Violation = quic_hostile_world.Violation;

/// A stream a call names: its identifier, and the driver's entry when it keeps one.
const Named = struct { id: quic.StreamId, known: ?*Known };

fn named(world: *World) ?Named {
    const id = world.stream_id() orelse return null;
    return .{ .id = .{ .value = id }, .known = world.find_known(id) };
}

fn refused(world: *World, tag: u8, failure: anyerror) void {
    world.counts.calls_refused += 1;
    world.fold_error(tag, failure);
}

/// RFC 9000 §2.1: opens the next stream of a directionality, which the peer's limit may refuse.
pub fn open(world: *World) void {
    const directionality: quic.stream.Directionality = if (world.coin()) .bidirectional else .unidirectional;
    world.counts.calls += 1;
    const id = Connection.open_stream(&world.subject.connection, directionality) catch |failure| return refused(world, tag_open_refused, failure);
    _ = world.note_stream(id.value);
    world.fold(tag_opened, id.value);
}

/// Says the program's bytes on a stream reach further, and ends the stream once in
/// `fin_one_in`. `supply` takes no end under the last, so the program reads the last from the
/// subject's stream, where a real program keeps it itself.
pub fn supply(world: *World) void {
    const stream = named(world) orelse return open(world);
    var end: u64 = 0;
    if (world.live(stream.id.value)) |live| end = live.outgoing.supplied_end + world.pick(u64, &limits.data_lens);
    // RFC 9000 §19.8: a stream reaches 2^62-1 at most, and `supply` refuses an end past it.
    if (world.hostile()) end = protocol.stream_offset_max + 1 + world.random.below(limits.data_long);
    world.counts.calls += 1;
    Connection.supply(&world.subject.connection, stream.id, end, world.one_in(limits.fin_one_in)) catch |failure| return refused(world, tag_supply_refused, failure);
    world.fold(tag_supplied, end);
}

/// Counts a call on a stream whose reset a call reported before.
fn note_after_reset(world: *World, known: ?*const Known) void {
    const entry = known orelse return;
    world.counts.after_reset_calls += @intFromBool(entry.reset_seen);
}

/// What `read`, `peek` and `consume` refused: the reset is remembered, and a length the program
/// peeked stays as it was, for the `consume` after it.
fn read_refused(world: *World, stream: Named, failure: Connection.StreamReadError) void {
    if (failure == error.StreamReset) {
        world.counts.resets_read += 1;
        if (stream.known) |known| known.reset_seen = true;
    }
    refused(world, tag_read_refused, failure);
}

/// The offset of the next byte the program reads on `id`, when the subject holds the stream.
fn read_offset(world: *World, id: quic.StreamId) ?u64 {
    const live = world.live(id.value) orelse return null;
    return live.receive_flow.consumed;
}

/// Requires each byte a call copied to be the byte the peer sent at its offset.
fn check_octets(id: quic.StreamId, offset: ?u64, octets: []const u8) Violation!void {
    const first = offset orelse return;
    for (octets, 0..) |octet, index| {
        if (octet != quic_hostile_world.octet_at(id.value, first + index)) return error.StreamOctetWrong;
    }
}

pub fn read(world: *World) Violation!void {
    const stream = named(world) orelse return open(world);
    const space_len = world.pick(usize, &limits.read_spaces);
    const space = World.guarded(&world.read_buffer, space_len);
    const offset = read_offset(world, stream.id);
    note_after_reset(world, stream.known);
    world.counts.calls += 1;
    const taken = Connection.read(&world.subject.connection, stream.id, space) catch |failure| {
        try World.check_guard(&world.read_buffer, space_len, 0);
        return read_refused(world, stream, failure);
    };
    try World.check_guard(&world.read_buffer, space_len, taken.len);
    try check_octets(stream.id, offset, space[0..taken.len]);
    if (stream.known) |known| known.peeked_len = 0;
    world.counts.octets_read += taken.len;
    world.fold(tag_read, taken.len << 1 | @intFromBool(taken.fin));
}

pub fn peek(world: *World) Violation!void {
    const stream = named(world) orelse return open(world);
    const space_len = world.pick(usize, &limits.read_spaces);
    const space = World.guarded(&world.read_buffer, space_len);
    const offset = read_offset(world, stream.id);
    note_after_reset(world, stream.known);
    world.counts.calls += 1;
    const copied = Connection.peek(&world.subject.connection, stream.id, space) catch |failure| {
        try World.check_guard(&world.read_buffer, space_len, 0);
        return read_refused(world, stream, failure);
    };
    try World.check_guard(&world.read_buffer, space_len, copied.len);
    try check_octets(stream.id, offset, space[0..copied.len]);
    if (stream.known) |known| known.peeked_len = copied.len;
    world.fold(tag_peeked, copied.len << 1 | @intFromBool(copied.fin));
}

/// Takes some of the bytes the last `peek` of the stream copied, and none of a stream the
/// program never peeked.
pub fn consume(world: *World) void {
    const stream = named(world) orelse return open(world);
    var len: usize = 0;
    if (stream.known) |known| {
        const stale = known.reset_seen and known.peeked_len > 0;
        world.counts.after_reset_stale += @intFromBool(stale);
        len = world.random.below(known.peeked_len + 1);
    }
    note_after_reset(world, stream.known);
    world.counts.calls += 1;
    const taken = Connection.consume(&world.subject.connection, stream.id, len) catch |failure| return read_refused(world, stream, failure);
    if (stream.known) |known| known.peeked_len -= len;
    world.counts.octets_read += taken.len;
    world.fold(tag_consumed, taken.len << 1 | @intFromBool(taken.fin));
}

/// RFC 9000 §3.1: abandons sending on a stream.
pub fn reset(world: *World) void {
    const stream = named(world) orelse return open(world);
    world.counts.calls += 1;
    const code = world.random.below(protocol.stream_offset_max + 1);
    Connection.reset_stream(&world.subject.connection, stream.id, code) catch |failure| return refused(world, tag_reset_refused, failure);
    world.fold(tag_reset, stream.id.value);
}

/// RFC 9000 §3.5: asks the peer to stop sending on a stream.
pub fn stop_sending(world: *World) void {
    const stream = named(world) orelse return open(world);
    world.counts.calls += 1;
    const code = world.random.below(protocol.stream_offset_max + 1);
    Connection.stop_sending(&world.subject.connection, stream.id, code) catch |failure| return refused(world, tag_stop_refused, failure);
    world.fold(tag_stopped, stream.id.value);
}

/// RFC 9000 §2.3: says where a stream's bytes go against other streams'.
pub fn priority(world: *World) void {
    const stream = named(world) orelse return open(world);
    world.counts.calls += 1;
    const value: u8 = @truncate(world.random.next());
    Connection.set_stream_priority(&world.subject.connection, stream.id, value) catch |failure| return refused(world, tag_priority_refused, failure);
    world.fold(tag_priority, value);
}

const tag_open_refused: u8 = 0xb0;
const tag_opened: u8 = 0xb1;
const tag_supply_refused: u8 = 0xb2;
const tag_supplied: u8 = 0xb3;
const tag_read_refused: u8 = 0xb4;
const tag_read: u8 = 0xb5;
const tag_peeked: u8 = 0xb6;
const tag_consumed: u8 = 0xb7;
const tag_reset_refused: u8 = 0xb8;
const tag_reset: u8 = 0xb9;
const tag_stop_refused: u8 = 0xba;
const tag_stopped: u8 = 0xbb;
const tag_priority_refused: u8 = 0xbc;
const tag_priority: u8 = 0xbd;
