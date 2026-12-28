//! The peers of the engine hostile check (`engine_hostile_check.zig`): one step of one peer.
//! A peer asks for a connection, writes a message into its socket, has the program pass the
//! engine the bytes its socket holds, or closes its socket at any step. The messages are those
//! of an honest client of h11 or h2 (`engine_hostile_peer_h11.zig`,
//! `engine_hostile_peer_h2.zig`), and about one value in `hostile_one_in` is false. A delivery
//! cuts the bytes where the seed says, so a head, a body and a frame arrive in any pieces.
//!
//! The driver reads none of the engine's output. So an h2 peer sends no more DATA than the
//! connection's first window, and acknowledges the server's SETTINGS at its preface.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const server = @import("server");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_hostile_peer_h11 = @import("engine_hostile_peer_h11.zig");
const engine_hostile_peer_h2 = @import("engine_hostile_peer_h2.zig");

const limits = sim.constants.engine_hostile;
const World = engine_hostile_world.World;
const Peer = engine_hostile_world.Peer;
const Violation = engine_hostile_world.Violation;

/// What a peer does at one step.
pub const Kind = enum(u8) {
    /// A peer with no connection waits.
    idle,
    connect,
    /// The program passes the engine bytes the peer's socket holds.
    deliver,
    request,
    body,
    /// h2: PING, SETTINGS, WINDOW_UPDATE or PRIORITY.
    control,
    /// h2: RST_STREAM or GOAWAY.
    reset,
    /// Bytes of no protocol.
    garbage,
    /// The socket closes: the program calls `transport_closed`.
    close,
};

/// The kinds a peer with an open socket draws from, each as often as it is listed.
const open_kinds = [_]Kind{
    .deliver, .deliver, .deliver, .deliver, .request, .request, .request,
    .body,    .body,    .body,    .control, .reset,   .garbage, .close,
};

/// The bytes of a piece of garbage at most.
const garbage_len_max: u64 = 64;

/// Takes one step of one peer and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const peer = &world.peers[world.random.below(limits.peers)];
    const kind = draw_kind(world, peer);
    switch (kind) {
        .idle => {},
        .connect => try connect(world, peer),
        .deliver => try deliver(world, peer),
        .close => close(world, peer),
        .garbage => garbage(world, peer),
        .request, .body, .control, .reset => write(world, peer, kind),
    }
    return kind;
}

fn draw_kind(world: *World, peer: *const Peer) Kind {
    if (peer.socket == .none) return if (world.coin()) .connect else .idle;
    const drawn = world.pick(Kind, &open_kinds);
    // A socket that closed holds what its peer wrote before, which the program may still pass.
    if (peer.socket == .closed) return .deliver;
    return switch (drawn) {
        .close, .reset, .garbage => rare_kind(world, drawn),
        else => drawn,
    };
}

/// An honest peer closes nothing early, resets no stream and writes no garbage.
fn rare_kind(world: *World, drawn: Kind) Kind {
    const honest = world.honest();
    return switch (drawn) {
        .close => if (!honest and world.one_in(limits.close_one_in)) .close else .deliver,
        .reset => if (honest) .control else .reset,
        else => if (world.hostile()) .garbage else .request,
    };
}

/// Writes one message of `kind` into the peer's socket, and falsifies it once in
/// `hostile_one_in` messages.
pub fn write(world: *World, peer: *Peer, kind: Kind) void {
    const before = peer.wire_len;
    switch (peer.protocol) {
        .h11 => engine_hostile_peer_h11.write(world, peer, kind),
        .h2 => engine_hostile_peer_h2.write(world, peer, kind),
    }
    falsify(world, peer, before);
}

/// Changes one bit of the message a peer wrote, once in `hostile_one_in` messages.
fn falsify(world: *World, peer: *Peer, before: usize) void {
    const written = peer.wire[before..peer.wire_len];
    world.fold(tag_wrote, written.len);
    if (written.len == 0 or !world.hostile()) return;
    const bit: u3 = @intCast(world.random.below(@bitSizeOf(u8)));
    written[world.random.below(written.len)] ^= @as(u8, 1) << bit;
}

/// Asks the engine for a connection in cleartext.
fn connect(world: *World, peer: *Peer) Violation!void {
    return connect_as(world, peer, .{ .tls = false });
}

/// Asks the engine for a connection. `accept` gives none after `shutdown`, and while each slot
/// holds a connection whose `ended` has not come.
pub fn connect_as(world: *World, peer: *Peer, drawn: engine_hostile_world.Engine.Accepted) Violation!void {
    assert(peer.socket == .none);
    var socket = drawn;
    socket.client_address = address_of(world);
    // A number of its own for each connection, from 0 (decision 209).
    socket.user_data = world.counts.accepted;
    const handle = world.engine.accept(socket, world.now_ns) orelse {
        if (!world.shut_down and world.holding() < limits.slots) return error.AcceptWrong;
        world.counts.accepts_refused += 1;
        world.fold(tag_accept, 0);
        return;
    };
    if (world.shut_down or handle.slot >= limits.slots or handle.generation == 0) return error.AcceptWrong;
    if (world.peer_of(handle) != null) return error.AcceptWrong;
    for (world.ended_connections[0..world.ended_connections_len]) |ended| {
        if (ended == handle) return error.AcceptWrong;
    }
    world.counts.accepted += 1;
    world.counts.recycled += @intFromBool(world.slot_used[handle.slot]);
    world.slot_used[handle.slot] = true;
    world.fold(tag_accept, @as(u64, @bitCast(handle)));
    start(world, peer, handle);
    peer.address = socket.client_address;
    peer.user_data = socket.user_data;
}

/// The address of the next peer that connects: a port of its own for each, and none for one peer
/// of each `unnamed_one_in`, whose address the program does not know (decision 200).
fn address_of(world: *const World) ?server.Address {
    const count = world.counts.accepted;
    if (count % limits.unnamed_one_in == 0) return null;
    return .init(&limits.peer_host, limits.peer_port_first + @as(u16, @truncate(count)));
}

fn start(world: *World, peer: *Peer, handle: engine_hostile_world.ConnectionHandle) void {
    peer.socket = .open;
    peer.handle = handle;
    peer.protocol = if (world.coin()) .h11 else .h2;
    peer.reads = !world.one_in(limits.never_reads_one_in);
    peer.in_place = world.coin();
    peer.in_flight_len = 0;
    peer.half_closed = false;
    peer.wire_len = 0;
    peer.offered_len = 0;
    peer.next_stream_id = 1;
    peer.streams_opened = 0;
    peer.streams = @splat(.{ .id = 0, .open = false, .rest = null });
    peer.streams_next = 0;
    peer.data_budget = limits.data_budget;
    peer.body_rest = 0;
    if (peer.protocol == .h2) engine_hostile_peer_h2.preface(world, peer);
}

/// Passes the engine the bytes the peer's socket holds, or the first of them: each byte a call
/// was given and did not consume, and then as many more as the seed says (decision 119).
fn deliver(world: *World, peer: *Peer) Violation!void {
    assert(peer.socket != .none and peer.offered_len <= peer.wire_len);
    var len = peer.wire_len;
    if (world.one_in(limits.deliver_part_one_in)) len = @intCast(world.random.between(peer.offered_len, peer.wire_len));
    if (len == 0 and !world.one_in(limits.deliver_none_one_in)) return;
    const open = peer.socket == .open;
    const consumed = try world.receive(.{ .stream = .{ .connection = peer.handle, .bytes = peer.wire[0..len] } });
    // A connection whose socket closed reads no more: its bytes are consumed and dropped.
    if (!open and consumed != len) return error.DroppedNotConsumed;
    @memmove(peer.wire[0 .. peer.wire_len - consumed], peer.wire[consumed..peer.wire_len]);
    peer.wire_len -= consumed;
    peer.offered_len = len - consumed;
}

/// The peer's socket closed or failed: the program says so, at any step.
pub fn close(world: *World, peer: *Peer) void {
    assert(peer.socket == .open);
    world.engine.transport_closed(peer.handle);
    peer.socket = .closed;
    world.fold(tag_close, @as(u64, @bitCast(peer.handle)));
}

fn garbage(world: *World, peer: *Peer) void {
    const len: usize = @intCast(world.random.between(1, garbage_len_max));
    const space = peer.free();
    if (space.len < len) return;
    for (space[0..len]) |*byte| byte.* = @truncate(world.random.next());
    peer.wire_len += len;
}

const tag_wrote: u8 = 0xc0;
const tag_accept: u8 = 0xc1;
const tag_close: u8 = 0xc2;
