//! The h3 responses of the pool secure hostile check's QUIC server
//! (`pool_secure_hostile_quic.zig`). The server writes each response's frames with colibri's
//! h3 writer and keeps them: QUIC reads a stream's bytes again when it sends them again (RFC
//! 9000 §3.1). The bytes of a response stream are the server's own, so about one response in
//! `hostile_one_in` holds a false value: a changed bit, a Content-Length that differs from the
//! content, DATA before the head, a frame type h2 reserved, a stream that ends inside a frame,
//! or one that never ends.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const h3 = @import("h3");
const pool_hostile_peer = @import("pool_hostile_peer.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");

const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;
const World = pool_secure_hostile_world.World;
const QuicServer = pool_secure_hostile_world.QuicServer;

/// One request the server read, and the bytes of its response.
pub const Reply = struct {
    stream_id: u64,
    /// The request's end arrived, and the server answered or refused it.
    ended: bool,
    answered: bool,
    prefix: [secure.prefix_len]u8,
    prefix_len: usize,
    content_len: usize,
    suffix: [secure.suffix_len]u8,
    suffix_len: usize,
    /// The bytes of the stream the server supplied, which may end before the frames do.
    total: usize,

    pub fn clear(reply: *Reply) void {
        reply.* = .{ .stream_id = 0, .ended = false, .answered = false, .prefix = @splat(0), .prefix_len = 0, .content_len = 0, .suffix = @splat(0), .suffix_len = 0, .total = 0 };
    }
};

const status_ok: u16 = 200;
const status_no_content: u16 = 204;
const status_not_found: u16 = 404;
const statuses = [_]u16{ status_ok, status_ok, status_not_found, status_no_content };
const status_digits_len: usize = 3;
const length_digits_len: usize = 20;

/// What a false response gets wrong.
const False = enum {
    /// One bit of the frames before the content.
    bit,
    /// A Content-Length longer than the content (RFC 9114 §4.1.2).
    length_long,
    /// DATA before the head, and a frame type RFC 9114 §7.2.8 reserves.
    data_first,
    reserved,
    /// A stream that ends inside its DATA frame, and one that never ends.
    cut,
    open,
    /// A content longer than each space the program gives.
    past_space,
};

const Shape = struct {
    status: u16,
    len: u32,
    interim: bool,
    trailers: bool,
    declares: bool,
    false_value: ?False,
};

fn draw(world: *World) Shape {
    var shape: Shape = .{
        .status = world.pick(u16, &statuses),
        .len = world.pick(u32, &limits.reply_lens),
        .interim = world.one_in(limits.interim_one_in),
        .trailers = world.one_in(limits.reply_trailers_one_in),
        .declares = world.coin(),
        .false_value = null,
    };
    const drawn = world.pick(False, std.enums.values(False));
    if (world.hostile()) shape.false_value = drawn;
    if (shape.status == status_no_content) shape.len = 0;
    if (shape.false_value == .past_space) shape.len = limits.piece_past_space;
    return shape;
}

/// Answers the first request the server has not answered. An honest server waits for the
/// request's end. One that is not answers early now and then.
pub fn answer(world: *World, server: *QuicServer) void {
    const shape = draw(world);
    const early = world.hostile();
    if (!server.h3_started or server.failed or server.connection.termination.state != .active) return;
    const reply = unanswered(server, early) orelse return;
    reply.answered = true;
    write(world, server, reply, &shape) catch return;
    const fin = shape.false_value != .open;
    quic.Connection.supply(&server.connection, .{ .value = reply.stream_id }, reply.total, fin) catch return;
    world.counts.quic_replies += 1;
    world.counts.replies += 1;
    world.counts.false_values += @intFromBool(shape.false_value != null);
    expect(world, reply.stream_id, &shape);
}

fn unanswered(server: *QuicServer, early: bool) ?*Reply {
    for (server.replies[0..server.replies_len]) |*reply| {
        if (!reply.answered and (reply.ended or early)) return reply;
    }
    return null;
}

/// Writes the frames of the response: an interim head now and then, the head, the header of
/// one DATA frame, and after the content a trailer section now and then (RFC 9114 §4.1).
fn write(world: *World, server: *QuicServer, reply: *Reply, shape: *const Shape) !void {
    var writer = quic.core.Writer.init(&reply.prefix);
    const false_value = shape.false_value;
    if (false_value == .reserved) try writer.write_bytes(reserved_frame);
    if (false_value == .data_first) try server.h3.write_data_header(reply.stream_id, shape.len, &writer, world.now_ns);
    if (shape.interim) try head(world, server, reply.stream_id, &writer, status_continue, null);
    const declared: ?u64 = if (shape.declares) shape.len + @as(u64, if (false_value == .length_long) limits.piece_declared else 0) else null;
    try head(world, server, reply.stream_id, &writer, shape.status, declared);
    if (shape.len > 0) try server.h3.write_data_header(reply.stream_id, shape.len, &writer, world.now_ns);
    reply.prefix_len = writer.written().len;
    reply.content_len = shape.len;
    if (shape.trailers) {
        var after = quic.core.Writer.init(&reply.suffix);
        server.section.init();
        try server.section.append("x-t", "1");
        try server.h3.write_trailers(&server.connection, reply.stream_id, &server.section, &after, world.now_ns);
        reply.suffix_len = after.written().len;
    }
    reply.total = reply.prefix_len + reply.content_len + reply.suffix_len;
    if (false_value == .bit) pool_hostile_peer.falsify(world, reply.prefix[0..reply.prefix_len]);
    if (false_value == .cut) reply.total = reply.prefix_len + reply.content_len / half;
}

const half: usize = 2;
const status_continue: u16 = 100;
/// A PRIORITY frame of h2 with no payload, a type RFC 9114 §7.2.8 reserves.
const reserved_frame = "\x02\x00";

fn head(world: *World, server: *QuicServer, stream_id: u64, writer: *quic.core.Writer, status: u16, declared: ?u64) !void {
    var status_digits: [status_digits_len]u8 = undefined;
    var length_digits: [length_digits_len]u8 = undefined;
    server.section.init();
    try server.section.append(":status", std.fmt.bufPrint(&status_digits, "{d}", .{status}) catch unreachable);
    if (status != status_continue) try server.section.append("x-a", "1");
    if (declared) |len| try server.section.append("content-length", std.fmt.bufPrint(&length_digits, "{d}", .{len}) catch unreachable);
    try server.h3.write_response(&server.connection, stream_id, &server.section, &.{}, writer, world.now_ns);
}

/// Notes what an honest server wrote for the exchange on `stream_id`, which its `finished`
/// event must report. The server reads which exchange that is from the pool's own slots.
fn expect(world: *World, stream_id: u64, shape: *const Shape) void {
    if (!world.honest()) return;
    for (world.pool.quic.slots.used()) |*slot| {
        if (slot.stage != .sent or slot.stream_id != stream_id) continue;
        const exchange = world.exchange_at(slot.request) orelse return;
        assert(exchange.live);
        exchange.expected = .{ .status = shape.status, .len = shape.len, .interims = @intFromBool(shape.interim) };
    }
}

/// Resets the stream of a request the server read, and asks the pool to stop sending it, or
/// only asks the pool to stop (RFC 9114 §4.1.1).
pub fn refuse(world: *World, server: *QuicServer, drawn: usize, resets: bool) void {
    if (server.replies_len == 0 or !server.h3_started or server.failed) return;
    if (server.connection.termination.state != .active) return;
    const reply = &server.replies[drawn % server.replies_len];
    if (resets) {
        server.h3.cancel(&server.connection, reply.stream_id, h3.constants.protocol.error_request_cancelled);
        reply.answered = true;
    } else {
        server.h3.stop_reading(&server.connection, reply.stream_id, h3.constants.protocol.error_request_rejected);
    }
    world.counts.quic_resets += 1;
}

pub const vtable: quic.StreamProvider.VTable = .{ .read = read_reply };

/// A response stream's bytes from `offset`: its first frames, its content, and its trailers.
fn read_reply(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
    const server: *QuicServer = @ptrCast(@alignCast(context));
    const reply = server.reply_of(stream_id) orelse return 0;
    var at: usize = @intCast(offset);
    var written: usize = 0;
    // Bounded: each pass copies from one of the response's three parts.
    for (0..reply_parts) |_| {
        if (written == output.len or at >= reply.total) break;
        const part = part_at(reply, at);
        const len = @min(part.len, output.len - written, reply.total - at);
        @memcpy(output[written..][0..len], part[0..len]);
        written += len;
        at += len;
    }
    return written;
}

const reply_parts: usize = 3;

/// The bytes of the response from `at` to the end of the part `at` lies in.
fn part_at(reply: *const Reply, at: usize) []const u8 {
    if (at < reply.prefix_len) return reply.prefix[at..reply.prefix_len];
    const in_content = at - reply.prefix_len;
    if (in_content < reply.content_len) return pool_secure_hostile_world.payload[in_content..reply.content_len];
    return reply.suffix[in_content - reply.content_len .. reply.suffix_len];
}
