//! The h2 messages of the engine hostile check's peers (`engine_hostile_peer.zig`): the frames
//! of an honest client, written with colibri's header writer, and about one in `hostile_one_in`
//! with a false value: a stream that never opened or that closed, a field block that does not
//! end, DATA past the declared length or the window, an increment of 0. The h2 hostile check
//! draws more of those against one connection (`h2_hostile_peer.zig`); this one needs requests
//! that the engine reports to its program.
//!
//! A message is every frame of one step, written whole or not at all: a field block's HEADERS
//! and CONTINUATION frames go into the socket together (RFC 9113 §4.3).
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const core = @import("core");
const h2 = @import("h2");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_hostile_peer = @import("engine_hostile_peer.zig");

const limits = sim.constants.engine_hostile;
const protocol = h2.constants.protocol;
const World = engine_hostile_world.World;
const Peer = engine_hostile_world.Peer;
const PeerStream = engine_hostile_world.PeerStream;

/// What follows a request's field block.
const Body = enum { none, declared, open };

const Request = struct {
    block: []const u8,
    body: Body,
};

/// Field blocks a client sends, in HPACK (RFC 7541 §6): a GET, a HEAD, a POST that declares five
/// bytes, a POST that declares none, and a POST that expects a 100 (RFC 9110 §10.1.1).
const requests = [_]Request{
    .{ .block = "\x82\x86\x84\x41\x0bexample.com", .body = .none },
    .{ .block = "\x42\x04HEAD\x86\x84\x41\x0bexample.com", .body = .none },
    .{ .block = "\x83\x86\x84\x41\x0bexample.com\x5c\x015", .body = .declared },
    .{ .block = "\x83\x86\x84\x41\x0bexample.com", .body = .open },
    .{ .block = "\x83\x86\x84\x41\x0bexample.com\x40\x06expect\x0c100-continue", .body = .open },
};

/// A request with no `:path`, which RFC 9113 §8.3.1 calls malformed.
const malformed_block = "\x82\x86";

/// A trailer section (RFC 9110 §6.5).
const trailer_block = "\x40\x03x-t\x011";

/// The settings an honest client sends: identifiers RFC 9113 §6.5.2 defines, at values it allows.
const window_large: u32 = 1_048_576;
const header_list_long: u32 = 65_536;
const setting_parts: usize = 2;
const settings_honest = [_][setting_parts]u32{
    .{ protocol.setting_header_table_size, 0 },
    .{ protocol.setting_header_table_size, protocol.header_table_size_initial },
    .{ protocol.setting_enable_push, 0 },
    .{ protocol.setting_initial_window_size, protocol.initial_window_size_initial },
    .{ protocol.setting_initial_window_size, window_large },
    .{ protocol.setting_max_frame_size, protocol.max_frame_size_min },
    .{ protocol.setting_max_header_list_size, header_list_long },
};

/// False settings: a window past RFC 9113 §6.9.1's bound, a frame size under §6.5.2's, a push
/// flag that is neither 0 nor 1, and a window of 0, which stops each response.
const enable_push_invalid: u32 = 2;
const settings_false = [_][setting_parts]u32{
    .{ protocol.setting_initial_window_size, protocol.window_max + 1 },
    .{ protocol.setting_max_frame_size, protocol.max_frame_size_min - 1 },
    .{ protocol.setting_enable_push, enable_push_invalid },
    .{ protocol.setting_initial_window_size, 0 },
};

/// The increments an honest WINDOW_UPDATE carries, and the false ones: 0, which RFC 9113 §6.9
/// makes an error, and the most, which takes a window past §6.9.1's bound.
const increment_short: u32 = 1024;
const increments_honest = [_]u32{ 1, increment_short, protocol.initial_window_size_initial };
const increments_false = [_]u32{ 0, protocol.window_max };

const Control = enum { ping, settings, window_update, priority };
const FalseRequest = enum { old_stream, even_stream, malformed, block_open };

/// One GOAWAY a peer draws in this many resets; the others are RST_STREAM.
const goaway_one_in: u64 = 8;

/// The frames of one message, written into the space a peer's socket has left.
const Out = struct {
    writer: core.Writer,
    fits: bool = true,

    fn frame(out: *Out, frame_type: h2.frame.Type, flags: u8, id: u32, first: []const u8, second: []const u8) void {
        const header: h2.frame.Header = .{ .length = @intCast(first.len + second.len), .type = frame_type, .flags = flags, .stream_id = id };
        h2.frame.write_header(&out.writer, header) catch {
            out.fits = false;
        };
        out.bytes(first);
        out.bytes(second);
    }

    fn bytes(out: *Out, octets: []const u8) void {
        out.writer.write_bytes(octets) catch {
            out.fits = false;
        };
    }
};

/// Adds the message to the bytes the peer's socket holds, when all of it fit.
fn commit(peer: *Peer, out: *const Out) bool {
    if (!out.fits) return false;
    peer.wire_len += out.writer.written().len;
    return true;
}

/// The four bytes of a 32-bit field, in network byte order (RFC 9113 §2.2).
fn int_bytes(value: u32) [@sizeOf(u32)]u8 {
    var octets: [@sizeOf(u32)]u8 = undefined;
    std.mem.writeInt(u32, &octets, value, .big);
    return octets;
}

/// The client's preface, its SETTINGS, and its acknowledgment of the server's (RFC 9113 §3.4,
/// §6.5.3). colibri writes its SETTINGS before it reads a frame, so the acknowledgment finds
/// them sent. A false preface leaves one of the three out.
pub fn preface(world: *World, peer: *Peer) void {
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    const left_out: ?u64 = if (world.hostile()) world.random.below(preface_parts) else null;
    if (left_out != preface_part_magic) out.bytes(protocol.client_preface);
    if (left_out != preface_part_settings) out.frame(.settings, 0, protocol.connection_stream_id, &.{}, &.{});
    if (left_out != preface_part_ack) out.frame(.settings, protocol.flag_ack, protocol.connection_stream_id, &.{}, &.{});
    _ = commit(peer, &out);
}

const preface_part_magic: u64 = 0;
const preface_part_settings: u64 = 1;
const preface_part_ack: u64 = 2;
const preface_parts: u64 = 3;

/// Writes one message of `kind` into the peer's socket, when it fits.
pub fn write(world: *World, peer: *Peer, kind: engine_hostile_peer.Kind) void {
    switch (kind) {
        .body => data(world, peer),
        .control => control(world, peer),
        .reset => reset(world, peer),
        else => request(world, peer),
    }
}

/// Opens a stream with a request's whole field block (RFC 9113 §8.1).
fn request(world: *World, peer: *Peer) void {
    if (world.hostile()) return request_false(world, peer);
    // RFC 9113 §5.1.2: an honest client opens no more streams than the server's
    // SETTINGS_MAX_CONCURRENT_STREAMS. The driver reads no frame, so it counts each stream it
    // opened as open.
    if (world.honest() and peer.streams_opened >= world.config.limits.requests_max) return control(world, peer);
    const drawn = world.pick(Request, &requests);
    const id = peer.next_stream_id;
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    block(world, &out, id, drawn.block, if (drawn.body == .none) protocol.flag_end_stream else 0);
    if (!commit(peer, &out)) return;
    peer.next_stream_id += protocol.stream_id_step;
    peer.streams_opened += 1;
    if (drawn.body == .none) return;
    peer.streams[peer.streams_next] = .{ .id = id, .open = true, .rest = if (drawn.body == .declared) limits.piece_declared else null };
    peer.streams_next = @intCast((peer.streams_next + 1) % limits.peer_streams_max);
}

/// A field block on stream `id`: one HEADERS frame, or HEADERS and CONTINUATION (RFC 9113 §6.10).
fn block(world: *World, out: *Out, id: u32, octets: []const u8, flags: u8) void {
    if (!world.one_in(limits.continuation_one_in)) {
        return out.frame(.headers, flags | protocol.flag_end_headers, id, octets, &.{});
    }
    const cut = world.random.below(octets.len + 1);
    out.frame(.headers, flags, id, octets[0..cut], &.{});
    out.frame(.continuation, protocol.flag_end_headers, id, octets[cut..], &.{});
}

fn request_false(world: *World, peer: *Peer) void {
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    const next = peer.next_stream_id;
    const ends = protocol.flag_end_stream | protocol.flag_end_headers;
    switch (world.pick(FalseRequest, std.enums.values(FalseRequest))) {
        // RFC 9113 §5.1.1: a new stream's identifier is above each one the client opened, and odd.
        .old_stream => out.frame(.headers, ends, next -| protocol.stream_id_step, requests[0].block, &.{}),
        .even_stream => out.frame(.headers, ends, next + 1, requests[0].block, &.{}),
        .malformed => {
            out.frame(.headers, ends, next, malformed_block, &.{});
            peer.next_stream_id += protocol.stream_id_step;
        },
        // RFC 9113 §4.3: a block that does not end takes only CONTINUATION frames after it.
        .block_open => {
            out.frame(.headers, protocol.flag_end_stream, next, requests[0].block, &.{});
            peer.next_stream_id += protocol.stream_id_step;
        },
    }
    _ = commit(peer, &out);
}

/// A stream whose body the peer still sends, or null.
fn sending_stream(world: *World, peer: *Peer) ?*PeerStream {
    const first = world.random.below(limits.peer_streams_max);
    for (0..limits.peer_streams_max) |index| {
        const stream = &peer.streams[(first + index) % limits.peer_streams_max];
        if (stream.open) return stream;
    }
    return null;
}

/// DATA on a stream whose body is open, or the trailer section that ends it.
fn data(world: *World, peer: *Peer) void {
    const stream = sending_stream(world, peer) orelse return request(world, peer);
    if (world.hostile()) return data_false(world, peer, stream);
    var len: u32 = world.pick(u32, &limits.peer_pieces);
    var end = world.one_in(limits.body_end_one_in);
    if (stream.rest) |rest| {
        // RFC 9110 §8.6: the content is as long as its Content-Length says.
        len = @intCast(world.random.between(1, rest));
        end = len == rest;
    }
    // RFC 9113 §6.9: a sender sends no more DATA than the receiver's window.
    if (len > peer.data_budget) return;
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    const trailers = end and stream.rest == null and world.one_in(limits.trailers_one_in);
    if (trailers) {
        out.frame(.headers, protocol.flag_end_stream | protocol.flag_end_headers, stream.id, trailer_block, &.{});
    } else {
        out.frame(.data, if (end) protocol.flag_end_stream else 0, stream.id, engine_hostile_world.payload[0..len], &.{});
    }
    if (!commit(peer, &out)) return;
    if (!trailers) peer.data_budget -= len;
    if (stream.rest) |rest| stream.rest = rest - len;
    stream.open = !end;
}

/// DATA an honest client never sends: past the declared length, or on a stream that never
/// opened (RFC 9113 §8.1.1, §5.1).
fn data_false(world: *World, peer: *Peer, stream: *PeerStream) void {
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    const id = if (world.coin()) stream.id else peer.next_stream_id;
    out.frame(.data, protocol.flag_end_stream, id, engine_hostile_world.payload[0..limits.piece_short], &.{});
    if (commit(peer, &out) and id == stream.id) stream.open = false;
}

/// A stream the peer opened, or the connection's stream 0 before it opened one.
fn opened_stream(world: *World, peer: *const Peer) u32 {
    if (peer.streams_opened == 0) return protocol.connection_stream_id;
    const index: u32 = @intCast(world.random.below(peer.streams_opened));
    return @min(1 + index * protocol.stream_id_step, peer.next_stream_id -| protocol.stream_id_step);
}

fn control(world: *World, peer: *Peer) void {
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    const hostile = world.hostile();
    switch (world.pick(Control, std.enums.values(Control))) {
        .ping => out.frame(.ping, if (hostile) protocol.flag_ack else 0, protocol.connection_stream_id, "colibri!", &.{}),
        .settings => settings(world, &out, hostile),
        .window_update => window_update(world, peer, &out, hostile),
        // RFC 9113 §6.3: a PRIORITY frame may name a stream in any state, and is ignored.
        .priority => out.frame(.priority, 0, if (hostile) protocol.connection_stream_id else peer.next_stream_id, &int_bytes(protocol.connection_stream_id), "\x10"),
    }
    _ = commit(peer, &out);
}

/// One setting (RFC 9113 §6.5.1), with a value its parameter does not allow in a false one.
fn settings(world: *World, out: *Out, hostile: bool) void {
    const drawn = world.pick([setting_parts]u32, if (hostile) &settings_false else &settings_honest);
    var setting: [protocol.setting_len]u8 = undefined;
    std.mem.writeInt(u16, setting[0..@sizeOf(u16)], @intCast(drawn[0]), .big);
    std.mem.writeInt(u32, setting[@sizeOf(u16)..], drawn[1], .big);
    out.frame(.settings, 0, protocol.connection_stream_id, &setting, &.{});
}

fn window_update(world: *World, peer: *const Peer, out: *Out, hostile: bool) void {
    // RFC 9113 §6.9: a WINDOW_UPDATE names the connection, or a stream that is not idle.
    var id = if (world.coin()) protocol.connection_stream_id else opened_stream(world, peer);
    if (hostile and world.coin()) id = peer.next_stream_id;
    const increment = world.pick(u32, if (hostile) &increments_false else &increments_honest);
    out.frame(.window_update, 0, id, &int_bytes(increment), &.{});
}

/// RST_STREAM on a stream the peer opened (RFC 9113 §6.4), or now and then GOAWAY (§6.8).
fn reset(world: *World, peer: *Peer) void {
    var out: Out = .{ .writer = core.Writer.init(peer.free()) };
    const id = opened_stream(world, peer);
    if (id == protocol.connection_stream_id or world.one_in(goaway_one_in)) {
        out.frame(.goaway, 0, protocol.connection_stream_id, &int_bytes(0), &int_bytes(protocol.error_no_error));
        _ = commit(peer, &out);
        return;
    }
    out.frame(.rst_stream, 0, id, &int_bytes(protocol.error_cancel), &.{});
    if (!commit(peer, &out)) return;
    for (&peer.streams) |*stream| {
        if (stream.id == id) stream.open = false;
    }
}
