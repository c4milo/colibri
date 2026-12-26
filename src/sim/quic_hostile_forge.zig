//! The packets of the peer of the QUIC hostile check (`quic_hostile_check.zig`): the driver
//! writes each packet's frames, seals the packet under the null suite's keys of the honest peer,
//! and gives the datagram to the subject's `receive`.
//!
//! `Payload` writes a frame as RFC 9000 §19 lays it out, one variable-length integer at a time.
//! It does not use `quic.frame.write`, whose assertions refuse the values this check sends on
//! purpose, such as a MAX_STREAMS past 2^60. A frame that does not fit the payload is left out
//! whole.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const quic_hostile_world = @import("quic_hostile_world.zig");

const limits = sim.constants.quic_hostile;
const protocol = quic.constants.protocol;
const Level = quic.core.Level;
const Writer = quic.core.Writer;
const Connection = quic.Connection;
const World = quic_hostile_world.World;
const Violation = quic_hostile_world.Violation;

/// The frames of one packet.
pub const Payload = struct {
    writer: Writer,
    /// Bytes of the frames written whole.
    whole_len: usize = 0,
    /// Whether a write found no space since the last whole frame.
    short: bool = false,

    pub fn init(buffer: []u8) Payload {
        return .{ .writer = Writer.init(buffer) };
    }

    /// A variable-length integer (RFC 9000 §16), which holds 62 bits.
    pub fn int(payload: *Payload, value: u64) void {
        if (payload.short) return;
        quic.wire.varint.encode(&payload.writer, value & quic.wire.constants.protocol.varint_value_max) catch {
            payload.short = true;
        };
    }

    pub fn octets(payload: *Payload, bytes: []const u8) void {
        if (payload.short) return;
        payload.writer.write_bytes(bytes) catch {
            payload.short = true;
        };
    }

    /// Ends a frame. One that did not fit is left out, and the payload takes no later frame.
    pub fn end_frame(payload: *Payload) void {
        if (!payload.short) payload.whole_len = payload.writer.written().len;
    }

    pub fn whole(payload: *const Payload) []const u8 {
        return payload.writer.written()[0..payload.whole_len];
    }
};

/// The key phase a 1-RTT packet is sealed in (RFC 9001 §6).
pub const Phase = enum {
    /// The subject's phase, as a peer that follows each update uses.
    current,
    /// The phase after it: the peer starts a key update (§6.1).
    next,
    /// The phase before it, as a packet the network delayed (§6.5).
    previous,
    /// The subject's phase, with the other Key Phase bit in the header.
    flipped,
};

/// One packet the driver seals.
pub const Packet = struct {
    level: Level,
    number: u64,
    phase: Phase = .current,
};

/// The packet number of the driver's next packet at `level`. Once in `hostile_one_in` it is one
/// the driver used before, or one far past the last (RFC 9000 §12.3).
pub fn number_of(world: *World, level: Level) u64 {
    const next = &world.forge_next[@intFromEnum(level)];
    if (world.hostile()) {
        if (world.coin()) return world.random.below(next.* + 1);
        next.* += world.pick(u64, &number_jumps);
    }
    const number = next.*;
    next.* += 1;
    return number;
}

/// Seals `payload` as one packet into `world.input` at `at`, and returns its length. It returns
/// 0 when the packet does not fit the datagram.
pub fn seal(world: *World, at: usize, packet: Packet, payload: []const u8) usize {
    var header_buffer: [quic.constants.limits.packet_header_len_max]u8 = undefined;
    var header = Writer.init(&header_buffer);
    const truncated: quic.packet.number.Truncated = .{ .value = @truncate(packet.number), .len = protocol.packet_number_len_max };
    const subject_id = world.subject.connection.identity.source();
    const peer_id = world.peer.connection.identity.source();
    // RFC 9369 §4.1: the version the handshake chose, which a server may change (decision 111).
    const version = world.forge.versions.negotiated;
    if (packet.level == .application) {
        const key_phase = set_phase(world, packet.phase);
        // The header buffer holds the longest header colibri writes, so no write falls short.
        quic.packet.header_write.write_short(&header, .{ .dcid = subject_id.slice(), .packet_number = truncated, .key_phase = key_phase }) catch unreachable;
    } else {
        quic.packet.header_write.write_long(&header, .{
            .version = version,
            .type = if (packet.level == .initial) .initial else .handshake,
            .dcid = subject_id.slice(),
            .scid = peer_id.slice(),
            .packet_number = truncated,
            .protected_payload_len = payload.len + protocol.aead_tag_len,
        }) catch unreachable;
    }
    const suite = world.forge.suite();
    return suite.vtable.seal(suite.context, .{
        .level = packet.level,
        .version = version,
        .packet_number = packet.number,
        .header = header.written(),
        .packet_number_len = truncated.len,
        .payload = payload,
    }, world.input[at..]) catch 0;
}

/// Moves the driver's suite to the phase the packet is sealed in, and returns the Key Phase bit
/// its header carries (RFC 9001 §6).
fn set_phase(world: *World, phase: Phase) bool {
    const subject_phase = world.subject.suite.phase;
    world.forge.phase = switch (phase) {
        .current, .flipped => subject_phase,
        .next => subject_phase + 1,
        .previous => subject_phase -| 1,
    };
    const suite = world.forge.suite();
    const bit = suite.vtable.key_phase(suite.context);
    return if (phase == .flipped) !bit else bit;
}

/// The address a datagram of the peer comes from. Once in `moved_one_in` it is a new port or a
/// new host, which the peer keeps one time in two (RFC 9000 §9).
pub fn from_of(world: *World) quic.PeerAddress {
    var address = world.peer_address;
    if (world.one_in(limits.moved_one_in)) {
        if (world.coin()) address.port +%= 1 else address.host +%= 1;
        // A client takes datagrams from its server's address alone (decision 72), so the peer of
        // a client goes back to it.
        if (world.plan.role == .server and world.coin()) world.peer_address = address;
    }
    return quic.PeerAddress.init(&.{address.host}, address.port);
}

/// The ECN codepoint of a datagram of the peer: mostly none or ECT(0), and ECT(1) or ECN-CE
/// once in `hostile_one_in` (RFC 9000 §13.4).
pub fn ecn_of(world: *World) quic.connection_receive.Datagram.Ecn {
    if (world.hostile()) return if (world.coin()) .ect_1 else .ecn_ce;
    return if (world.coin()) .not_ect else .ect_0;
}

/// Gives the subject the first `len` bytes of `world.input` as one datagram.
pub fn feed(world: *World, len: usize, ecn: quic.connection_receive.Datagram.Ecn, from: quic.PeerAddress) Violation!void {
    assert(len > 0 and len <= world.input.len);
    @memcpy(world.replay[0..len], world.input[0..len]);
    world.replay_len = len;
    const connection = &world.subject.connection;
    world.counts.datagrams_fed += 1;
    const received = Connection.receive(
        connection,
        world.subject.suite.suite(),
        world.subject.provider.provider(),
        .{ .octets = world.input[0..len], .now_ns = world.now_ns, .ecn = ecn, .from = from },
        &world.subject.scratch,
    ) catch |failure| {
        // RFC 9000 §10.2: `receive` queues the CONNECTION_CLOSE that carries the error's code.
        if (!world.ended()) return error.CloseNotPending;
        if (world.plan.shape == .honest) return error.HonestPeerRefused;
        world.counts.receive_errors += 1;
        world.fold(tag_receive_failed, Connection.receive_error_code(connection, failure));
        return;
    };
    world.counts.packets_processed += received.processed;
    world.fold(tag_received, received.processed);
    world.fold(tag_received_flags, flags_of(received));
    if (received.migrated) on_migrated(world);
}

/// Gives the subject the last datagram again, byte for byte (RFC 9000 §12.3: a receiver discards
/// a packet number it processed before).
pub fn replay(world: *World) Violation!void {
    if (world.replay_len == 0) return;
    const len = world.replay_len;
    @memcpy(world.input[0..len], world.replay[0..len]);
    try feed(world, len, ecn_of(world), from_of(world));
}

fn flags_of(received: Connection.Received) u64 {
    var flags: u64 = @intFromBool(received.close != null);
    flags = flags << 1 | @intFromBool(received.handshake_completed);
    flags = flags << 1 | @intFromBool(received.migrated);
    flags = flags << 1 | @intFromBool(received.from_unknown_server);
    flags = flags << 1 | @intFromBool(received.highest_non_probing);
    flags = flags << 1 | @intFromBool(received.new_token != null);
    return flags << flag_count_shift | received.completed_streams;
}

/// Decision 72: the path moved, so the program must call `challenge_path` with the data of the
/// PATH_CHALLENGE frames. It gives the data at once, or at a later step of its own.
fn on_migrated(world: *World) void {
    world.counts.moves += 1;
    for (&world.challenge.new_path) |*data| std.mem.writeInt(u64, data, world.random.next(), .big);
    std.mem.writeInt(u64, &world.challenge.previous_path, world.random.next(), .big);
    world.challenge_given = true;
    world.should_call_challenge_path = world.one_in(limits.challenge_later_one_in);
    if (!world.should_call_challenge_path) Connection.challenge_path(&world.subject.connection, world.challenge);
}

/// How far a packet number jumps past the last: a few packets, and more than the ranges a
/// receiver keeps.
const jump_short: u64 = 3;
const jump_long: u64 = 100_000;
const number_jumps = [_]u64{ 1, jump_short, jump_long };

/// The bits `flags_of` leaves for the count of streams a datagram completed.
const flag_count_shift: u6 = 32;

const tag_receive_failed: u8 = 0xd0;
const tag_received: u8 = 0xd1;
const tag_received_flags: u8 = 0xd2;
