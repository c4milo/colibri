//! The TLS session of one TCP peer of the engine secure hostile check
//! (`engine_secure_hostile_check.zig`): a `tls.record.Client`, the ciphertext it wrote that the
//! engine has not consumed, and the engine's bytes the program took that it has not read.
//!
//! The session is chapulin's, as the engine's is. So the driver keeps the session's own
//! contract: it reads no record after a read failed, and seals none after the session closed.
//! What a hostile peer changes is the bytes: `engine_secure_hostile_stream.zig` cuts them,
//! changes them and adds bytes that are no record.
//!
//! chapulin's record mode starts no KeyUpdate (`initiate_key_update` returns
//! `error.Unsupported`), so a peer sends none.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const tls = @import("tls");
const identity = @import("client_trace_identity.zig");
const engine_secure_hostile_world = @import("engine_secure_hostile_world.zig");

const base = sim.constants.engine_hostile;
const limits = sim.constants.engine_secure_hostile;
const Secure = engine_secure_hostile_world.Secure;
const Peer = engine_secure_hostile_world.Peer;
const Offer = engine_secure_hostile_world.Offer;

pub const Stage = enum(u8) {
    /// The peer holds no connection.
    none,
    /// The connection is in cleartext: the peer's bytes go to its socket as they are.
    cleartext,
    handshaking,
    connected,
    /// The session failed or closed. It seals and reads no more.
    over,
};

pub const Session = struct {
    client: tls.record.Client,
    stage: Stage,
    /// `client.start` returned and `client.close` has not been called.
    started: bool,
    /// The bytes the peer wrote into its socket that the engine has not consumed, and how many
    /// of them a `receive` was given.
    cipher: [limits.cipher_len]u8,
    cipher_len: usize,
    offered_len: usize,
    /// The engine's bytes the program took that the session has not read.
    inbound: [limits.inbound_len]u8,
    inbound_len: usize,
    /// What `output_stream` returned that no `sent_stream` has answered (decision 176).
    flight: []const u8,
    /// The CRC-32 of `flight` as `output_stream` returned it.
    flight_crc32: u32,
    /// Whether the session failed on what it read.
    failed: bool,
    /// Whether the peer changed a bit of what the session wrote (`corrupt`).
    changed: bool,

    pub fn init(session: *Session) void {
        session.started = false;
        session.cipher = @splat(0);
        session.inbound = @splat(0);
        session.clear();
    }

    fn clear(session: *Session) void {
        session.stage = .none;
        session.cipher_len = 0;
        session.offered_len = 0;
        session.inbound_len = 0;
        session.flight = &.{};
        session.flight_crc32 = 0;
        session.failed = false;
        session.changed = false;
    }

    /// Ends the session of a connection that ended.
    pub fn abandon(session: *Session) void {
        if (session.started) session.client.close();
        session.started = false;
        session.clear();
    }

    pub fn free(session: *Session) []u8 {
        return session.cipher[session.cipher_len..];
    }

    fn drop(session: *Session, len: usize) void {
        assert(len <= session.inbound_len);
        @memmove(session.inbound[0 .. session.inbound_len - len], session.inbound[len..session.inbound_len]);
        session.inbound_len -= len;
    }
};

/// Starts the session of a connection the engine accepted: in cleartext, or over TLS with the
/// protocols `offer` names, and with the ticket the peers hold once in `resume_one_in`.
pub fn begin(secure: *Secure, session: *Session, over_tls: bool, offer: Offer) void {
    const world = &secure.world;
    session.abandon();
    if (!over_tls) {
        session.stage = .cleartext;
        secure.counts.cleartext += 1;
        return;
    }
    secure.counts.sessions += 1;
    session.stage = .over;
    const config = &secure.client_configs[@intFromEnum(offer)];
    const resumes = secure.ticket != null and world.one_in(limits.resume_one_in);
    var started = false;
    if (resumes) {
        // RFC 9846 §4.7.1: the age a client states is the time since it took the ticket. A
        // hostile peer states another.
        var age_ms = (world.now_ns - secure.ticket_ns) / base.millisecond_ns;
        if (world.hostile()) age_ms = world.random.below(limits.ticket_age_false_max_ms);
        const offered: tls.Resumption = .{ .ticket = &secure.ticket.?, .age_ms = age_ms };
        // chapulin refuses a ticket past its lifetime, and the peer then starts without it.
        started = if (session.client.start(config, identity.now_seconds, offered)) |_| true else |_| false;
    }
    if (!started) session.client.start(config, identity.now_seconds, null) catch return;
    session.started = true;
    session.stage = .handshaking;
    // The first call writes the ClientHello.
    handshake(secure, session);
}

/// The session reads `bytes`, which the program took from its connection's output.
pub fn read(secure: *Secure, session: *Session, bytes: []const u8) void {
    var rest = bytes;
    // Bounded: each pass reads a record, or the session reads no more.
    for (0..limits.records_per_read_max) |_| {
        if (session.stage != .handshaking and session.stage != .connected) return;
        const len = @min(rest.len, session.inbound.len - session.inbound_len);
        @memcpy(session.inbound[session.inbound_len..][0..len], rest[0..len]);
        session.inbound_len += len;
        rest = rest[len..];
        const before = session.inbound_len;
        advance(secure, session);
        if (rest.len == 0 and session.inbound_len == before) return;
        // RFC 9846 §5.2: no record is longer than the space, so a session that reads nothing
        // of a full space was given no record.
        if (len == 0 and session.inbound_len == before) return fail(secure, session, error.RecordPastBuffer);
    }
}

fn advance(secure: *Secure, session: *Session) void {
    // Bounded: each pass takes a record.
    for (0..limits.records_per_read_max) |_| {
        const before = session.inbound_len;
        switch (session.stage) {
            .handshaking => handshake(secure, session),
            .connected => open(secure, session),
            else => return,
        }
        if (session.inbound_len == before) return;
    }
}

fn handshake(secure: *Secure, session: *Session) void {
    const space = session.free();
    if (space.len < limits.handshake_space_min) return;
    const progress = session.client.handshake(session.inbound[0..session.inbound_len], space) catch |cause| {
        // RFC 9846 §6.2: what the client had to send, and then its alert, go out before it closes.
        session.cipher_len += session.client.failure_written();
        return fail(secure, session, cause);
    };
    session.cipher_len += progress.written;
    session.drop(progress.consumed);
    if (!progress.complete) return;
    session.stage = .connected;
    secure.counts.handshakes += 1;
    secure.counts.resumed += @intFromBool(session.client.resumed());
    secure.world.fold(tag_connected, @intFromBool(session.client.resumed()));
}

fn open(secure: *Secure, session: *Session) void {
    const provider = session.client.provider();
    const opened = provider.decrypt_record(session.inbound[0..session.inbound_len], &secure.plain) catch |cause| {
        // RFC 9846 §6: the alert that a failed read raised must go to the peer.
        const space = session.free();
        if (space.len >= limits.seal_space_min) session.cipher_len += provider.handshake_write(space, secure.world.now_ns) catch 0;
        return fail(secure, session, cause);
    };
    session.drop(opened.consumed);
    if (engine_secure_hostile_world.trace) std.debug.print("   record {t} consumed={d} plain={d}\n", .{ opened.content, opened.consumed, opened.plaintext_len });
    switch (opened.content) {
        .incomplete => return,
        .application_data => secure.counts.records_read += 1,
        .without_data => without_data(secure, session),
        .alert => alert(secure, session),
        else => {},
    }
    secure.world.fold(tag_record, @intFromEnum(opened.content));
    secure.world.fold(tag_record, opened.plaintext_len);
}

/// A record with no data: a NewSessionTicket, which the peers keep, or the engine's KeyUpdate.
fn without_data(secure: *Secure, session: *Session) void {
    secure.counts.records_without_data += 1;
    const taken = session.client.take_ticket() orelse return;
    secure.ticket = taken;
    secure.ticket_ns = secure.world.now_ns;
    secure.counts.tickets += 1;
}

/// RFC 9846 §6: after the engine's alert the session reads no more.
fn alert(secure: *Secure, session: *Session) void {
    const report = session.client.provider().take_alert();
    const closed = report != null and report.?.description == .close_notify;
    secure.counts.close_notifies_read += @intFromBool(closed);
    secure.counts.alerts_read += @intFromBool(!closed);
    session.stage = .over;
    session.inbound_len = 0;
}

/// The session failed on what it read. In an honest seed the engine wrote it, so the step that
/// called returns the violation.
fn fail(secure: *Secure, session: *Session, cause: anyerror) void {
    if (engine_secure_hostile_world.trace) std.debug.print("  tcp peer's session failed: {t} at stage {t}\n", .{ cause, session.stage });
    session.stage = .over;
    session.inbound_len = 0;
    secure.counts.sessions_failed += 1;
    session.failed = true;
    secure.world.fold(tag_failed, 0);
    if (!secure.world.honest()) return;
    secure.violation = secure.violation orelse error.PeerSessionFailed;
}

/// Seals the bytes the peer wrote (`peer.wire`) into records of lengths the seed draws, as
/// many as the socket's space holds. In cleartext the bytes go as they are.
pub fn seal(secure: *Secure, peer: *Peer, session: *Session) void {
    const world = &secure.world;
    // Bounded: each pass moves a byte, or returns.
    for (0..limits.seals_per_step_max) |_| {
        if (peer.wire_len == 0) return;
        const space = session.free();
        const drawn = @min(peer.wire_len, world.pick(usize, &limits.record_pieces));
        const moved = seal_one(secure, session, peer.wire[0..drawn], space) orelse return;
        const len = moved.taken;
        const written = moved.written;
        if (len == 0) return;
        session.cipher_len += written;
        @memmove(peer.wire[0 .. peer.wire_len - len], peer.wire[len..peer.wire_len]);
        peer.wire_len -= len;
        if (engine_secure_hostile_world.trace) std.debug.print("  slot {d}: sealed {d} bytes into {d}, stage {t}\n", .{ peer.handle.slot, len, written, session.stage });
        world.fold(tag_sealed, written);
    }
}

/// The bytes of the peer's that one seal took, and the bytes it wrote into the socket.
const Moved = struct { taken: usize, written: usize };

/// Moves the first bytes of `plain` into `space`: sealed as one record, or in cleartext as they
/// are. Null when the session writes nothing more now.
fn seal_one(secure: *Secure, session: *Session, plain: []const u8, space: []u8) ?Moved {
    if (session.stage == .cleartext) {
        const len = @min(plain.len, space.len);
        @memcpy(space[0..len], plain[0..len]);
        return .{ .taken = len, .written = len };
    }
    if (session.stage != .connected or space.len < limits.seal_space_min) return null;
    const provider = session.client.provider();
    const len = @min(plain.len, provider.writable_len(space.len));
    if (len == 0) return null;
    // RFC 9846 §6.1: a session that closed seals nothing more.
    const written = provider.encrypt_parts(plain[0..len], &.{}, space) catch {
        session.stage = .over;
        return null;
    };
    secure.counts.records_sealed += 1;
    return .{ .taken = len, .written = written };
}

const tag_connected: u8 = 0xb8;
const tag_record: u8 = 0xb9;
const tag_failed: u8 = 0xba;
const tag_sealed: u8 = 0xbb;
