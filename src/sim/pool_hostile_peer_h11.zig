//! The h11 messages of the pool hostile check's servers (`pool_hostile_peer.zig`): a response
//! with a Content-Length or chunked (RFC 9112 §6), now and then after an interim response, and
//! about one in `hostile_one_in` with a false value: a status line no server sends, a length
//! that differs from the content, a chunk size that is no number, a 101 that names no
//! protocol, or a response to no request.
//!
//! A server answers one websocket upgrade in two with a 101 (RFC 6455 §4.2.2). Each byte it
//! writes after that is the tunnel's: the content's pattern, which goes on where it stopped.
//!
//! A server writes each response whole. The program passes it to the pool in pieces
//! (`pool_hostile_peer.deliver`).
const std = @import("std");
const sim = @import("sim");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_hostile_peer = @import("pool_hostile_peer.zig");

const limits = sim.constants.pool_hostile;
const Server = pool_hostile_world.Server;
const Connection = pool_hostile_world.Connection;
const Out = pool_hostile_peer.Out;

/// The final statuses a server answers with (RFC 9110 §15). A 204 has no content (§15.3.5).
const status_switching: u16 = 101;
const status_ok: u16 = 200;
const status_no_content: u16 = 204;
const status_not_found: u16 = 404;
const statuses = [_]u16{ status_ok, status_ok, status_not_found, status_no_content };

/// What a false response gets wrong.
const False = enum {
    /// A status line with a version or a status code RFC 9112 §4 does not allow.
    status_line,
    /// A Content-Length that is longer than the content, shorter, or no number (RFC 9110 §8.6).
    length_long,
    length_short,
    length_text,
    /// Two Content-Length lines that differ (RFC 9112 §6.3).
    length_twice,
    /// A chunk size that is no hexadecimal number, and one past each space (RFC 9112 §7.1).
    chunk_text,
    chunk_huge,
    /// A content longer than each space the program gives.
    past_space,
    /// A final status under 200, which only an interim response carries.
    status_interim,
    /// A 101 with no Upgrade line, which switches to no protocol (RFC 9110 §15.2.2).
    switching_unnamed,
};

const status_lines_false = [_][]const u8{ "HTTP/9.9 200 OK\r\n", "HTTP/1.1 2x0 OK\r\n", "HTTP/1.1 20 OK\r\n", "HTP/1.1 200 OK\r\n", "\r\n\r\n" };

/// What one response holds.
const Shape = struct {
    status: u16,
    len: u32,
    chunked: bool,
    interim: bool,
    trailers: bool,
    /// The server takes the websocket upgrade of a request that asks it.
    switches: bool,
    false_value: ?False,
};

/// Writes the response to the next request the pool sent. An honest server waits for the whole
/// request. One that is not answers early, and now and then answers no request.
pub fn write(world: anytype, server: *Server, connection: *Connection) void {
    if (server.tunnel) return tunnel_bytes(world, server);
    var shape = draw(world);
    const slot = pool_hostile_peer.next_request(world, server, connection) orelse {
        if (shape.false_value != null) unasked(world, server, &shape);
        return;
    };
    const early = world.hostile();
    if (!early and !pool_hostile_peer.request_whole(connection, slot)) return;
    const switches = shape.switches and shape.false_value == null and pool_hostile_peer.asks_upgrade(slot);
    if (switches) shape.status = status_switching;
    var out = Out.init(server);
    response(&out, world, &shape);
    if (!out.commit(world, server)) return;
    server.answered = pool_hostile_peer.order_of(world, slot);
    world.counts.replies += 1;
    world.counts.false_values += @intFromBool(shape.false_value != null);
    if (!switches) return pool_hostile_peer.expect(world, slot, shape.status, shape.len, @intFromBool(shape.interim));
    // RFC 6455 §4.2.2: the 101 has no content, and the connection is the tunnel's after it.
    pool_hostile_peer.expect(world, slot, status_switching, 0, @intFromBool(shape.interim));
    server.tunnel = true;
    server.tunnel_id = pool_hostile_peer.program_id(world, slot);
    server.tunnel_written = 0;
}

/// The bytes a server writes into its tunnel: some of the content's pattern, from the byte
/// after the last it wrote. A tunnel carries any byte, so none of them is false.
fn tunnel_bytes(world: anytype, server: *Server) void {
    const len = world.pick(u32, &limits.server_pieces);
    const first = server.tunnel_written % limits.pattern_modulus;
    var out = Out.init(server);
    out.bytes(pool_hostile_world.payload[first..][0..len]);
    if (!out.commit(world, server)) return;
    server.tunnel_written += len;
    world.counts.tunnel_writes += 1;
    if (!world.honest()) return;
    // The exchange's `finished` event reports no more bytes than its server wrote.
    const exchange = world.exchange_of(server.tunnel_id) orelse return;
    if (exchange.expected) |*expected| expected.len += len;
}

fn draw(world: anytype) Shape {
    var shape: Shape = .{
        .status = world.pick(u16, &statuses),
        .len = world.pick(u32, &limits.reply_lens),
        .chunked = world.one_in(limits.chunked_one_in),
        .interim = world.one_in(limits.interim_one_in),
        .trailers = world.one_in(limits.reply_trailers_one_in),
        .switches = world.coin(),
        .false_value = null,
    };
    const drawn = world.pick(False, std.enums.values(False));
    if (world.hostile()) shape.false_value = drawn;
    if (shape.status == status_no_content) shape.len = 0;
    return shape;
}

/// A response to no request (RFC 9112 §9.3).
fn unasked(world: anytype, server: *Server, shape: *const Shape) void {
    var out = Out.init(server);
    response(&out, world, shape);
    if (out.commit(world, server)) world.counts.false_values += 1;
}

fn response(out: *Out, world: anytype, shape: *const Shape) void {
    if (shape.interim) out.bytes("HTTP/1.1 100 Continue\r\n\r\n");
    status_line(out, world, shape);
    out.bytes("x-a: 1\r\n");
    if (pool_hostile_peer.alternative_named(world)) out.bytes(alt_svc_line);
    // RFC 6455 §4.2.2: the 101 names the protocol in Upgrade and the option in Connection.
    if (shape.status == status_switching) out.bytes("upgrade: websocket\r\nconnection: Upgrade\r\n");
    const bodiless = shape.status == status_no_content or shape.status == status_switching;
    if (bodiless and shape.false_value == null) {
        out.bytes("\r\n");
        return;
    }
    if (shape.chunked) chunked(out, world, shape) else sized(out, shape);
}

fn status_line(out: *Out, world: anytype, shape: *const Shape) void {
    const false_value = shape.false_value orelse {
        out.print("HTTP/1.1 {d} Reason\r\n", .{shape.status});
        return;
    };
    switch (false_value) {
        .status_line => out.bytes(world.pick([]const u8, &status_lines_false)),
        .status_interim => out.bytes("HTTP/1.1 199 Reason\r\n"),
        .switching_unnamed => out.bytes("HTTP/1.1 101 Reason\r\n"),
        else => out.print("HTTP/1.1 {d} Reason\r\n", .{shape.status}),
    }
}

/// The content after a Content-Length (RFC 9112 §6.2).
fn sized(out: *Out, shape: *const Shape) void {
    const false_value = shape.false_value orelse .status_line;
    var len: usize = shape.len;
    switch (false_value) {
        .length_long => out.print("content-length: {d}\r\n", .{len + limits.piece_declared}),
        .length_short => out.print("content-length: {d}\r\n", .{len / half}),
        .length_text => out.bytes("content-length: 1x\r\n"),
        .length_twice => out.print("content-length: {d}\r\ncontent-length: {d}\r\n", .{ len, len + 1 }),
        .past_space => {
            len = limits.piece_past_space;
            out.print("content-length: {d}\r\n", .{len});
        },
        else => out.print("content-length: {d}\r\n", .{len}),
    }
    out.bytes("\r\n");
    out.bytes(pool_hostile_world.payload[0..len]);
}

const half: usize = 2;
/// RFC 7838 §3: h3 on the origin's host, at the port `constants_pool_secure_hostile.zig` names.
const alt_svc_line = std.fmt.comptimePrint("alt-svc: h3=\":{d}\"\r\n", .{sim.constants.pool_secure_hostile.port_alternative});

/// The content in chunks, then the last chunk and the trailer section (RFC 9112 §7.1).
fn chunked(out: *Out, world: anytype, shape: *const Shape) void {
    out.bytes("transfer-encoding: chunked\r\n\r\n");
    const false_value = shape.false_value orelse .status_line;
    const len: usize = if (false_value == .past_space) limits.piece_past_space else shape.len;
    var written: usize = 0;
    for (0..len + 1) |_| {
        if (written == len) break;
        const chunk = @min(world.pick(u32, &limits.server_pieces), len - written);
        out.print("{x}\r\n", .{chunk});
        out.bytes(pool_hostile_world.payload[written..][0..chunk]);
        out.bytes("\r\n");
        written += chunk;
    }
    switch (false_value) {
        .chunk_text => out.bytes("zz\r\n"),
        .chunk_huge => out.bytes("ffffffffffffffff\r\nx"),
        else => {},
    }
    out.bytes("0\r\n");
    if (shape.trailers) out.bytes("x-t: 1\r\n");
    out.bytes("\r\n");
}
