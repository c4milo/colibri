//! The h11 messages of the engine hostile check's peers (`engine_hostile_peer.zig`): requests as
//! RFC 9112 §3 writes them, one after another on a connection (§9.3.2), and the pieces of a
//! declared body. The false ones break one rule each.
const std = @import("std");
const sim = @import("sim");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_hostile_peer = @import("engine_hostile_peer.zig");

const limits = sim.constants.engine_hostile;
const World = engine_hostile_world.World;
const Peer = engine_hostile_world.Peer;

/// One request, and the bytes of its declared body that follow in later pieces.
const Message = struct {
    bytes: []const u8,
    body_rest: u64 = 0,
};

const big_body_len_text = std.fmt.comptimePrint("{d}", .{limits.big_body_len});

/// Requests an honest client sends: with no body, with a body of a declared length whole or in
/// later pieces, chunked with and without a trailer section (RFC 9112 §7.1), one that expects a
/// 100 (RFC 9110 §10.1.1), one that closes (RFC 9112 §9.6), one of HTTP/1.0, and one that asks
/// the websocket upgrade (RFC 6455 §4.1). The bytes after that one are a tunnel's once the
/// program answers 101, and requests after any other answer, so the peer writes on either way.
const honest = [_]Message{
    .{ .bytes = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n" },
    .{ .bytes = "GET /a?b=1 HTTP/1.1\r\nHost: example.test\r\nAccept: */*\r\n\r\n" },
    .{ .bytes = "HEAD / HTTP/1.1\r\nHost: example.test\r\n\r\n" },
    .{ .bytes = "POST /p HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhello" },
    .{ .bytes = "POST /p HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n", .body_rest = limits.piece_declared },
    .{ .bytes = "POST /c HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n" },
    .{ .bytes = "POST /t HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n" },
    .{ .bytes = "POST /e HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n", .body_rest = limits.piece_declared },
    .{ .bytes = "POST /big HTTP/1.1\r\nHost: example.test\r\nContent-Length: " ++ big_body_len_text ++ "\r\n\r\n", .body_rest = limits.big_body_len },
    .{ .bytes = "GET /last HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n" },
    .{ .bytes = "GET /old HTTP/1.0\r\n\r\n" },
    .{ .bytes = "OPTIONS * HTTP/1.1\r\nHost: example.test\r\n\r\n" },
    .{ .bytes = "GET /ws HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" },
};

/// Requests no honest client sends: no Host (RFC 9112 §3.2), a version colibri does not speak,
/// two framings at once and a length that is no number (§6.1, §6.3), a chunk size that is no
/// hex number (§7.1), a bare line feed in the head (§2.2), an upgrade, and half of h2's preface.
/// A CONNECT is here too: the bytes after it are a tunnel's when the program answers so.
const false_values = [_]Message{
    .{ .bytes = "GET / HTTP/1.1\r\n\r\n" },
    .{ .bytes = "GET / HTTP/3.0\r\nHost: example.test\r\n\r\n" },
    .{ .bytes = "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n" },
    .{ .bytes = "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: -1\r\n\r\n" },
    .{ .bytes = "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" },
    .{ .bytes = "GET / HTTP/1.1\nHost: example.test\n\n" },
    .{ .bytes = "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n" },
    .{ .bytes = "PRI * HTTP/2.0\r\n\r\n" },
    .{ .bytes = "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n" },
    .{ .bytes = "\r\n\r\n\r\n" },
};

/// Writes one message of `kind` into the peer's socket, when it fits.
pub fn write(world: *World, peer: *Peer, kind: engine_hostile_peer.Kind) void {
    switch (kind) {
        .body => body(world, peer),
        else => request(world, peer),
    }
}

fn request(world: *World, peer: *Peer) void {
    const hostile = world.hostile();
    // RFC 9112 §9.3.2: a client sends its next request after the whole of the one before.
    if (peer.body_rest > 0 and !hostile) return body(world, peer);
    const message = if (hostile) world.pick(Message, &false_values) else world.pick(Message, &honest);
    const space = peer.free();
    if (space.len < message.bytes.len) return;
    @memcpy(space[0..message.bytes.len], message.bytes);
    peer.wire_len += message.bytes.len;
    peer.body_rest = message.body_rest;
}

/// A piece of the body the last request declared. With none declared, a hostile peer writes a
/// piece all the same, and an honest one a request.
fn body(world: *World, peer: *Peer) void {
    var len: u64 = world.pick(u32, &limits.peer_pieces);
    if (peer.body_rest == 0 and !world.hostile()) return request(world, peer);
    if (peer.body_rest > 0) len = @min(len, peer.body_rest);
    const space = peer.free();
    if (space.len < len) return;
    @memcpy(space[0..len], engine_hostile_world.payload[0..len]);
    peer.wire_len += @intCast(len);
    peer.body_rest -= @min(peer.body_rest, len);
}
