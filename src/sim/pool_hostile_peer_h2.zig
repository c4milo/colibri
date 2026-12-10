//! The h2 messages of the pool hostile check's servers (`pool_hostile_peer.zig`): the frames
//! of an honest server, written with colibri's header writer, and about one in
//! `hostile_one_in` with a false value: a frame on a stream that never opened or that closed,
//! a field block with no status, DATA past the declared length, a setting RFC 9113 §6.5.2
//! refuses, GOAWAY, RST_STREAM, and a WINDOW_UPDATE of 0 or past the window's bound.
//!
//! A message is every frame of one step, written whole or not at all. A server writes a
//! response's head in one step and its content in later ones, so the responses of several
//! streams mix.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h2 = @import("h2");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_hostile_peer = @import("pool_hostile_peer.zig");

const limits = sim.constants.pool_hostile;
const protocol = h2.constants.protocol;
const Server = pool_hostile_world.Server;
const Connection = pool_hostile_world.Connection;
const Slot = pool_hostile_world.Slot;
const Reply = pool_hostile_world.Reply;
const Out = pool_hostile_peer.Out;

/// The status of a response's field block, in HPACK's static table (RFC 7541 Appendix A).
const Status = struct {
    code: u16,
    block: []const u8,
};
const status_ok: u16 = 200;
const status_no_content: u16 = 204;
const status_not_found: u16 = 404;
const statuses = [_]Status{
    .{ .code = status_ok, .block = "\x88" },
    .{ .code = status_ok, .block = "\x88" },
    .{ .code = status_not_found, .block = "\x8d" },
    .{ .code = status_no_content, .block = "\x89" },
};

/// An interim response's field block (RFC 9110 §15.2), a header, and a trailer section.
const interim_block = "\x08\x03100";
const header_block = "\x00\x03x-a\x011";
const trailer_block = "\x00\x03x-t\x011";
/// An Alt-Svc line that names h3 at `port_alternative` (RFC 7838 §3), a literal with a new name
/// (RFC 7541 §6.2.2).
const alt_svc_value = std.fmt.comptimePrint("h3=\":{d}\"", .{sim.constants.pool_secure_hostile.port_alternative});
const alt_svc_block = "\x00\x07alt-svc" ++ [_]u8{alt_svc_value.len} ++ alt_svc_value;
/// A field block with no `:status`, which RFC 9113 §8.3.2 calls malformed.
const malformed_block = "\x00\x03x-a\x011";
/// The name of a Content-Length line, a literal with the static table's name (RFC 7541 §6.2.2).
const content_length_name = "\x0f\x0d";

const window_large: u32 = 1_048_576;
const streams_few: u32 = 4;
const streams_many: u32 = 100;
const setting_parts: usize = 2;
/// The settings an honest server sends: identifiers RFC 9113 §6.5.2 defines, at values it
/// allows.
const settings_honest = [_][setting_parts]u32{
    .{ protocol.setting_header_table_size, 0 },
    .{ protocol.setting_header_table_size, protocol.header_table_size_initial },
    .{ protocol.setting_enable_push, 0 },
    .{ protocol.setting_max_concurrent_streams, streams_few },
    .{ protocol.setting_max_concurrent_streams, streams_many },
    .{ protocol.setting_initial_window_size, protocol.initial_window_size_initial },
    .{ protocol.setting_initial_window_size, window_large },
    .{ protocol.setting_max_frame_size, protocol.max_frame_size_min },
};
/// False settings: a window past RFC 9113 §6.9.1's bound, a frame size under §6.5.2's, a push
/// flag a server may not set, and a window and a stream count of 0, which stop each request.
const settings_false = [_][setting_parts]u32{
    .{ protocol.setting_initial_window_size, protocol.window_max + 1 },
    .{ protocol.setting_max_frame_size, protocol.max_frame_size_min - 1 },
    .{ protocol.setting_enable_push, 1 },
    .{ protocol.setting_initial_window_size, 0 },
    .{ protocol.setting_max_concurrent_streams, 0 },
};

const increment_short: u32 = 1024;
const increments_honest = [_]u32{ 1, increment_short, protocol.initial_window_size_initial };
/// RFC 9113 §6.9: an increment of 0 is an error, and the most takes a window past its bound.
const increments_false = [_]u32{ 0, protocol.window_max };

const Control = enum { ping, settings, window_update };
const False = enum { data_unopened, data_even, data_closed, headers_closed, malformed, block_open, continuation, push, reset, goaway, frame_long, ping_ack, length };

fn frame(out: *Out, frame_type: h2.frame.Type, flags: u8, id: u32, first: []const u8, second: []const u8) void {
    const header: h2.frame.Header = .{ .length = @intCast(first.len + second.len), .type = frame_type, .flags = flags, .stream_id = id };
    h2.frame.write_header(&out.writer, header) catch {
        out.fits = false;
    };
    out.bytes(first);
    out.bytes(second);
}

/// The four bytes of a 32-bit field, in network byte order (RFC 9113 §2.2).
fn int_bytes(value: u32) [@sizeOf(u32)]u8 {
    var octets: [@sizeOf(u32)]u8 = undefined;
    std.mem.writeInt(u32, &octets, value, .big);
    return octets;
}

pub fn write(world: anytype, server: *Server, connection: *Connection) void {
    if (!server.greeted) return greet(world, server);
    const hostile = world.hostile();
    const drawn = world.pick(False, std.enums.values(False));
    if (hostile) return false_frame(world, server, drawn);
    switch (world.random.below(actions)) {
        action_head => head(world, server, connection),
        action_control => control(world, server),
        else => data(world, server, connection),
    }
}

const actions: u64 = 4;
const action_head: u64 = 0;
const action_control: u64 = 1;

/// The server's SETTINGS, and its acknowledgment of the client's (RFC 9113 §3.4, §6.5.3). A
/// false start leaves one of the two out.
fn greet(world: anytype, server: *Server) void {
    var out = Out.init(server);
    const left_out: ?bool = if (world.hostile()) world.coin() else null;
    if (left_out != true) frame(&out, .settings, 0, protocol.connection_stream_id, &.{}, &.{});
    if (left_out != false) frame(&out, .settings, protocol.flag_ack, protocol.connection_stream_id, &.{}, &.{});
    if (out.commit(world, server)) server.greeted = true;
}

/// What the head of one response holds.
const Head = struct {
    status: Status,
    interim: bool,
    trailers: bool,
    declares: bool,
    continues: bool,
    len: u32,
};

fn draw_head(world: anytype) Head {
    return .{
        .status = world.pick(Status, &statuses),
        .interim = world.one_in(limits.interim_one_in),
        .trailers = world.one_in(limits.reply_trailers_one_in),
        .declares = world.coin(),
        .continues = world.one_in(limits.continuation_one_in),
        .len = world.pick(u32, &limits.reply_lens),
    };
}

/// The head of the response to the next request the pool sent: an interim response now and
/// then, the status, a header, and a Content-Length when the content has one.
fn head(world: anytype, server: *Server, connection: *Connection) void {
    var drawn = draw_head(world);
    const slot = pool_hostile_peer.next_request(world, server, connection) orelse return;
    const reply = free_reply(server) orelse return;
    if (world.honest() and !pool_hostile_peer.request_whole(connection, slot)) return;
    drawn.len = if (drawn.status.code == status_no_content) 0 else @min(drawn.len, server.data_budget);
    const id: u32 = @intCast(slot.stream_id);
    // An Alt-Svc line goes in the HEADERS frame, and the lines after it in a CONTINUATION.
    const alt_svc: []const u8 = if (pool_hostile_peer.alternative_named(world)) alt_svc_block else "";
    drawn.continues = drawn.continues or alt_svc.len > 0;
    var out = Out.init(server);
    write_head(&out, id, &drawn, alt_svc);
    if (!out.commit(world, server)) return;
    server.answered = id;
    server.data_budget -= drawn.len;
    reply.* = .{ .open = drawn.len > 0, .stream_id = id, .rest = drawn.len, .trailers = drawn.trailers };
    world.counts.replies += 1;
    pool_hostile_peer.expect(world, slot, drawn.status.code, drawn.len, @intFromBool(drawn.interim));
}

/// The frames of a response's head. A response with no content ends with its head, or with its
/// trailer section (RFC 9113 §8.1).
fn write_head(out: *Out, id: u32, drawn: *const Head, alt_svc: []const u8) void {
    if (drawn.interim) frame(out, .headers, protocol.flag_end_headers, id, interim_block, &.{});
    var length: [length_line_len]u8 = undefined;
    const line = if (drawn.declares) length_line(&length, drawn.len) else "";
    const ends: u8 = if (drawn.len == 0 and !drawn.trailers) protocol.flag_end_stream else 0;
    if (drawn.continues) {
        frame(out, .headers, ends, id, drawn.status.block, alt_svc);
        frame(out, .continuation, protocol.flag_end_headers, id, header_block, line);
    } else {
        frame(out, .headers, ends | protocol.flag_end_headers, id, drawn.status.block, line);
    }
    if (drawn.len == 0 and drawn.trailers) frame(out, .headers, protocol.flag_end_stream | protocol.flag_end_headers, id, trailer_block, &.{});
}

/// A Content-Length line of a field block: the static table's name, and the digits.
const length_line_len: usize = 16;
const digits_len_max: usize = 10;
fn length_line(buffer: *[length_line_len]u8, len: u32) []const u8 {
    var digits: [digits_len_max]u8 = undefined;
    const text = std.fmt.bufPrint(&digits, "{d}", .{len}) catch unreachable;
    return std.fmt.bufPrint(buffer, "{s}{c}{s}", .{ content_length_name, @as(u8, @intCast(text.len)), text }) catch unreachable;
}

fn free_reply(server: *Server) ?*Reply {
    for (&server.replies) |*reply| {
        if (!reply.open) return reply;
    }
    return null;
}

/// A reply the server still writes, drawn among them, or null with none.
fn open_reply(world: anytype, server: *Server) ?*Reply {
    var open: usize = 0;
    for (&server.replies) |*reply| open += @intFromBool(reply.open);
    if (open == 0) return null;
    var skip = world.random.below(open);
    for (&server.replies) |*reply| {
        if (!reply.open) continue;
        if (skip == 0) return reply;
        skip -= 1;
    }
    unreachable;
}

/// Whether the pool's connection still awaits the response on stream `id`.
fn awaited(connection: *Connection, id: u32) bool {
    for (connection.slots.used()) |*slot| {
        if (slot.stage == .sent and slot.stream_id == id) return true;
    }
    return false;
}

/// A DATA frame of one response, now and then padded (RFC 9113 §6.1), and after the last one
/// the trailer section when the response has one (§8.1).
fn data(world: anytype, server: *Server, connection: *Connection) void {
    const piece_drawn = world.pick(u32, &limits.server_pieces);
    // RFC 9113 §6.9.1: the Pad Length byte counts against the window, as the content does.
    const padded = world.one_in(limits.padded_one_in) and server.data_budget > 0;
    const reply = open_reply(world, server) orelse return;
    // The pool reset the stream or its connection failed: an honest server writes no more.
    if (!awaited(connection, reply.stream_id)) {
        reply.open = false;
        return;
    }
    // RFC 9113 §4.2: a frame's payload, its Pad Length byte included, fits the frame size.
    const piece = @min(piece_drawn, reply.rest, protocol.max_frame_size_min - @intFromBool(padded));
    const last = piece == reply.rest;
    const content = pool_hostile_world.payload[reply.written..][0..piece];
    var flags: u8 = if (last and !reply.trailers) protocol.flag_end_stream else 0;
    var out = Out.init(server);
    if (padded) {
        flags |= protocol.flag_padded;
        frame(&out, .data, flags, reply.stream_id, "\x00", content);
    } else {
        frame(&out, .data, flags, reply.stream_id, content, &.{});
    }
    if (last and reply.trailers) frame(&out, .headers, protocol.flag_end_stream | protocol.flag_end_headers, reply.stream_id, trailer_block, &.{});
    if (!out.commit(world, server)) return;
    server.data_budget -= @intFromBool(padded);
    reply.rest -= piece;
    reply.written += piece;
    reply.open = !last;
}

fn control(world: anytype, server: *Server) void {
    var out = Out.init(server);
    switch (world.pick(Control, std.enums.values(Control))) {
        .ping => frame(&out, .ping, 0, protocol.connection_stream_id, "colibri!", &.{}),
        .settings => setting(&out, world.pick([setting_parts]u32, &settings_honest)),
        .window_update => frame(&out, .window_update, 0, protocol.connection_stream_id, &int_bytes(world.pick(u32, &increments_honest)), &.{}),
    }
    _ = out.commit(world, server);
}

/// One setting (RFC 9113 §6.5.1).
fn setting(out: *Out, drawn: [setting_parts]u32) void {
    var octets: [protocol.setting_len]u8 = undefined;
    std.mem.writeInt(u16, octets[0..@sizeOf(u16)], @intCast(drawn[0]), .big);
    std.mem.writeInt(u32, octets[@sizeOf(u16)..], drawn[1], .big);
    frame(out, .settings, 0, protocol.connection_stream_id, &octets, &.{});
}

/// A frame no honest server sends.
fn false_frame(world: anytype, server: *Server, drawn: False) void {
    var out = Out.init(server);
    const content = pool_hostile_world.payload[0..limits.piece_short];
    const opened: u32 = @intCast(server.answered);
    const known = if (opened == 0) protocol.stream_id_client_first else opened;
    const unopened = opened + protocol.stream_id_step * unopened_streams + 1 - opened % protocol.stream_id_step;
    const ends = protocol.flag_end_stream | protocol.flag_end_headers;
    switch (drawn) {
        .data_unopened => frame(&out, .data, protocol.flag_end_stream, unopened, content, &.{}),
        .data_even => frame(&out, .data, 0, protocol.stream_id_server_first, content, &.{}),
        .data_closed => frame(&out, .data, protocol.flag_end_stream, known, content, &.{}),
        .headers_closed => frame(&out, .headers, ends, known, statuses[0].block, &.{}),
        .malformed => frame(&out, .headers, ends, known, malformed_block, &.{}),
        .block_open => {
            frame(&out, .headers, 0, known, statuses[0].block, &.{});
            frame(&out, .data, 0, known, content, &.{});
        },
        .continuation => frame(&out, .continuation, protocol.flag_end_headers, known, header_block, &.{}),
        .push => frame(&out, .push_promise, protocol.flag_end_headers, known, &int_bytes(protocol.stream_id_server_first), "\x82\x86\x84"),
        .reset => frame(&out, .rst_stream, 0, known, &int_bytes(world.pick(u32, &reset_codes)), &.{}),
        .goaway => frame(&out, .goaway, 0, protocol.connection_stream_id, &int_bytes(if (world.coin()) 0 else known), &int_bytes(protocol.error_no_error)),
        .frame_long => frame(&out, .data, 0, known, pool_hostile_world.payload[0 .. protocol.max_frame_size_min + 1], &.{}),
        .ping_ack => frame(&out, .ping, protocol.flag_ack, protocol.connection_stream_id, "colibri!", &.{}),
        .length => false_control(world, &out, known),
    }
    if (out.commit(world, server)) world.counts.false_values += 1;
}

const unopened_streams: u32 = 8;
const reset_codes = [_]u32{ protocol.error_no_error, protocol.error_refused_stream, protocol.error_cancel, protocol.error_internal_error };

/// A setting RFC 9113 §6.5.2 refuses, a WINDOW_UPDATE of 0 or past the bound (§6.9), or a
/// response whose Content-Length differs from its content (§8.1.1).
fn false_control(world: anytype, out: *Out, known: u32) void {
    switch (world.random.below(false_controls)) {
        0 => setting(out, world.pick([setting_parts]u32, &settings_false)),
        1 => frame(out, .window_update, 0, if (world.coin()) protocol.connection_stream_id else known, &int_bytes(world.pick(u32, &increments_false)), &.{}),
        else => {
            var length: [length_line_len]u8 = undefined;
            frame(out, .headers, protocol.flag_end_headers, known, statuses[0].block, length_line(&length, limits.piece_declared));
            frame(out, .data, protocol.flag_end_stream, known, pool_hostile_world.payload[0..limits.piece_short], &.{});
        },
    }
}

const false_controls: u64 = 3;
