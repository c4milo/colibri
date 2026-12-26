//! The TCP peers of the engine secure hostile check (`engine_secure_hostile_check.zig`): one
//! step of one peer. A peer writes the h11 and h2 messages of the engine hostile check's peers
//! (`engine_hostile_peer.zig`), and its TLS session seals them
//! (`engine_secure_hostile_session.zig`). A delivery cuts the ciphertext where the seed says,
//! so a record of the handshake or of data arrives in any pieces, and a socket that closes may
//! close inside one.
//!
//! What TLS adds to a hostile peer: a close_notify at any step, with bytes after it (RFC 9846
//! §6.1), an error alert (§6.2), a changed byte of ciphertext, which fails a record's tag
//! (§5.2), bytes that are no record, and a ticket with a false age (§4.7.1). A peer whose
//! program takes none of the engine's output never completes its handshake.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const engine_hostile_peer = @import("engine_hostile_peer.zig");
const engine_secure_hostile_world = @import("engine_secure_hostile_world.zig");
const engine_secure_hostile_session = @import("engine_secure_hostile_session.zig");

const base = sim.constants.engine_hostile;
const limits = sim.constants.engine_secure_hostile;
const Secure = engine_secure_hostile_world.Secure;
const Peer = engine_secure_hostile_world.Peer;
const Session = engine_secure_hostile_world.Session;
const Offer = engine_secure_hostile_world.Offer;
const Violation = engine_secure_hostile_world.Violation;
const Alert = sim.tls_provider.Alert;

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
    /// Bytes of no protocol, which the session seals.
    garbage,
    /// The socket closes: the program calls `transport_closed`.
    close,
    /// The session's close_notify (RFC 9846 §6.1).
    close_notify,
    /// An error alert (RFC 9846 §6.2).
    alert,
    /// One bit of the ciphertext changes.
    corrupt,
    /// Bytes that are no record.
    raw,
};

/// The kinds a peer with an open socket draws from, each as often as it is listed.
const open_kinds = [_]Kind{
    .deliver, .deliver, .deliver, .deliver, .deliver, .request, .request,      .request, .body,    .body,
    .body,    .control, .reset,   .garbage, .close,   .close,   .close_notify, .alert,   .corrupt, .raw,
};

/// The alerts a hostile peer sends: error alerts, and two that `fail` refuses (RFC 9846 §6.1).
const alerts = [_]Alert{ .unexpected_message, .bad_record_mac, .internal_error, .decode_error, .close_notify, .user_canceled };

/// What a piece that is no record holds.
const Raw = enum { random, header, request };

/// A request in cleartext, which a socket over TLS reads as a record's header.
const request_cleartext = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

/// The header of a record of application data under TLS 1.2's version (RFC 9846 §5.1), before
/// its length.
const record_header_start = "\x17\x03\x03";

/// Takes one step of one peer and returns its kind.
pub fn step(secure: *Secure) Violation!Kind {
    const world = &secure.world;
    const index = world.random.below(base.peers);
    const peer = &world.peers[index];
    const session = &secure.sessions[index];
    const kind = draw_kind(secure, peer);
    switch (kind) {
        .idle => {},
        .connect => try connect(secure, peer, session),
        .deliver => try deliver(secure, peer, session),
        .close => engine_hostile_peer.close(world, peer),
        .request => engine_hostile_peer.write(world, peer, .request),
        .body => engine_hostile_peer.write(world, peer, .body),
        .control => engine_hostile_peer.write(world, peer, .control),
        .reset => engine_hostile_peer.write(world, peer, .reset),
        .garbage => garbage(secure, peer),
        .close_notify => close_notify(secure, session),
        .alert => alert(secure, session),
        .corrupt => corrupt(secure, session),
        .raw => raw(secure, session),
    }
    try secure.check();
    return kind;
}

fn draw_kind(secure: *Secure, peer: *const Peer) Kind {
    const world = &secure.world;
    if (peer.socket == .none) return if (world.coin()) .connect else .idle;
    const drawn = world.pick(Kind, &open_kinds);
    // A socket that closed holds what its peer wrote before, which the program may still pass.
    if (peer.socket == .closed) return .deliver;
    return honest_kind(secure, drawn);
}

/// The kind a peer takes for the kind it drew: an honest peer closes nothing early, resets no
/// stream and writes no false byte, and each other peer does so now and then.
fn honest_kind(secure: *Secure, drawn: Kind) Kind {
    const world = &secure.world;
    const honest = world.honest();
    return switch (drawn) {
        .close => if (!honest and world.one_in(base.close_one_in)) .close else .deliver,
        .reset => if (honest) .control else .reset,
        .garbage => if (world.hostile()) .garbage else .request,
        .close_notify, .alert, .corrupt, .raw => if (!honest and world.one_in(limits.record_fault_one_in)) drawn else .deliver,
        else => drawn,
    };
}

/// Asks the engine for a connection, over TLS or once in `cleartext_one_in` in cleartext, and
/// starts the peer's session.
fn connect(secure: *Secure, peer: *Peer, session: *Session) Violation!void {
    const world = &secure.world;
    const over_tls = !world.one_in(limits.cleartext_one_in);
    try engine_hostile_peer.connect_as(world, peer, .{ .tls = over_tls });
    if (peer.socket != .open) return;
    // RFC 7301 §3.1: a client offers the protocol it speaks. A hostile one offers any.
    var offer: Offer = if (peer.protocol == .h2) .h2 else .h11;
    if (offer == .h11 and world.one_in(limits.no_alpn_one_in)) offer = .none;
    if (world.hostile()) offer = world.pick(Offer, std.enums.values(Offer));
    engine_secure_hostile_session.begin(secure, session, over_tls, offer);
}

/// Seals what the peer wrote, then passes the engine the bytes the peer's socket holds, or the
/// first of them: each byte a call was given and did not consume, and then as many more as the
/// seed says (decision 119).
fn deliver(secure: *Secure, peer: *Peer, session: *Session) Violation!void {
    const world = &secure.world;
    assert(peer.socket != .none and session.offered_len <= session.cipher_len);
    engine_secure_hostile_session.seal(secure, peer, session);
    var len = session.cipher_len;
    if (world.one_in(base.deliver_part_one_in)) len = @intCast(world.random.between(session.offered_len, session.cipher_len));
    if (len == 0 and !world.one_in(base.deliver_none_one_in)) return;
    const open = peer.socket == .open;
    const consumed = try world.receive(.{ .stream = .{ .connection = peer.handle, .bytes = session.cipher[0..len] } });
    if (engine_secure_hostile_world.trace) std.debug.print("  slot {d}: receive of {d} bytes consumed {d}, of {d} held\n", .{ peer.handle.slot, len, consumed, session.cipher_len });
    // A connection whose socket closed reads no more: its bytes are consumed and dropped.
    if (!open and consumed != len) return error.DroppedNotConsumed;
    @memmove(session.cipher[0 .. session.cipher_len - consumed], session.cipher[consumed..session.cipher_len]);
    session.cipher_len -= consumed;
    session.offered_len = len - consumed;
}

/// Bytes of no protocol, which the session seals as it seals a message.
fn garbage(secure: *Secure, peer: *Peer) void {
    const world = &secure.world;
    const len: usize = @intCast(world.random.between(1, limits.raw_len_max));
    const space = peer.free();
    if (space.len < len) return;
    for (space[0..len]) |*byte| byte.* = @truncate(world.random.next());
    peer.wire_len += len;
}

/// The peer's close_notify (RFC 9846 §6.1). A hostile peer goes on, and writes after it.
fn close_notify(secure: *Secure, session: *Session) void {
    if (session.stage != .connected) return;
    const space = session.free();
    if (space.len < limits.seal_space_min) return;
    session.cipher_len += session.client.provider().send_close_notify(space) catch 0;
    session.stage = .over;
    secure.world.fold(tag_fault, @intFromEnum(Kind.close_notify));
}

/// An error alert of the peer's (RFC 9846 §6.2). `fail` takes one on a connected session alone.
fn alert(secure: *Secure, session: *Session) void {
    if (session.stage != .connected) return;
    const space = session.free();
    if (space.len < limits.seal_space_min) return;
    const description = secure.world.pick(Alert, &alerts);
    // `fail` refuses an alert that is no error alert, and the session stays as it was.
    session.cipher_len += session.client.fail(description, space) catch return;
    session.stage = .over;
    secure.world.fold(tag_fault, @intFromEnum(description));
}

/// Changes one bit of the bytes the peer wrote that no `receive` was given. The program holds
/// the bytes a call was given, and passes those again as they were.
fn corrupt(secure: *Secure, session: *Session) void {
    const world = &secure.world;
    const fresh = session.cipher[session.offered_len..session.cipher_len];
    if (fresh.len == 0) return;
    const bit: u3 = @intCast(world.random.below(@bitSizeOf(u8)));
    fresh[world.random.below(fresh.len)] ^= @as(u8, 1) << bit;
    session.changed = true;
    world.fold(tag_fault, @intFromEnum(Kind.corrupt));
}

/// Writes bytes that are no record into the socket: random ones, a record header that states
/// more than RFC 9846 §5.2 allows, or a request in cleartext.
fn raw(secure: *Secure, session: *Session) void {
    const world = &secure.world;
    const space = session.free();
    if (space.len < limits.seal_space_min) return;
    var len: usize = 0;
    switch (world.pick(Raw, std.enums.values(Raw))) {
        .random => {
            len = @intCast(world.random.between(1, limits.raw_len_max));
            for (space[0..len]) |*byte| byte.* = @truncate(world.random.next());
        },
        .header => {
            @memcpy(space[0..record_header_start.len], record_header_start);
            std.mem.writeInt(u16, space[record_header_start.len..][0..@sizeOf(u16)], limits.record_len_false, .big);
            len = record_header_start.len + @sizeOf(u16);
        },
        .request => {
            @memcpy(space[0..request_cleartext.len], request_cleartext);
            len = request_cleartext.len;
        },
    }
    session.cipher_len += len;
    world.fold(tag_fault, len);
}

const tag_fault: u8 = 0xbc;
