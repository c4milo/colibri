//! The peer of the QUIC hostile check (`quic_hostile_check.zig`): one datagram a step, or a burst
//! of them. Each packet opens under the keys of the handshake, and each frame is well formed.
//! Most values are ones an honest peer sends, and one in `hostile_one_in` is not.
//!
//! The frames of streams and of flow control are in `quic_hostile_peer_streams.zig`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const quic_hostile_world = @import("quic_hostile_world.zig");
const quic_hostile_forge = @import("quic_hostile_forge.zig");
const quic_hostile_peer_streams = @import("quic_hostile_peer_streams.zig");

const limits = sim.constants.quic_hostile;
const protocol = quic.constants.protocol;
const Level = quic.core.Level;
const World = quic_hostile_world.World;
const Violation = quic_hostile_world.Violation;
const Payload = quic_hostile_forge.Payload;

/// What a datagram of the peer carries first.
pub const Kind = enum(u8) {
    ping,
    padding,
    ack,
    stream,
    reset_stream,
    stop_sending,
    max_data,
    max_stream_data,
    max_streams,
    blocked,
    new_connection_id,
    retire_connection_id,
    path_challenge,
    path_response,
    new_token,
    handshake_done,
    crypto,
    connection_close,
    replay,
};

const kinds = std.meta.fields(Kind).len;

/// Sends one datagram of a drawn kind, or a burst of them.
pub fn step(world: *World) Violation!Kind {
    const kind: Kind = @enumFromInt(world.random.below(kinds));
    const count = burst_of(world);
    for (0..count) |_| try datagram(world, kind);
    return kind;
}

/// How many times a step repeats: once, a few times, or more times than the table of sent
/// packets holds.
pub fn burst_of(world: *World) u64 {
    if (!world.one_in(limits.burst_one_in)) return 1;
    if (!world.one_in(limits.burst_long_one_in)) return 1 + world.random.below(limits.burst_short_max);
    return quic.constants.limits.sent_packets_max + world.random.below(limits.burst_long_more);
}

fn datagram(world: *World, kind: Kind) Violation!void {
    if (kind == .replay) return quic_hostile_forge.replay(world);
    var at: usize = 0;
    if (world.one_in(limits.coalesced_one_in)) at = lead_packet(world);
    const level = level_of(world, kind);
    var payload = Payload.init(&world.payload);
    write_frame(world, &payload, kind, level);
    // RFC 9000 §12.4, Table 3: an Initial or a Handshake packet takes few frame types, so an
    // honest packet of those levels carries its one frame.
    const more = world.one_in(limits.more_frames_one_in);
    if (more and (level == .application or world.hostile())) {
        for (0..more_frames) |_| write_frame(world, &payload, more_kind(world), level);
    }
    const packet: quic_hostile_forge.Packet = .{
        .level = level,
        .number = quic_hostile_forge.number_of(world, level),
        .phase = phase_of(world),
    };
    at += quic_hostile_forge.seal(world, at, packet, payload.whole());
    if (at == 0) return;
    try quic_hostile_forge.feed(world, at, quic_hostile_forge.ecn_of(world), quic_hostile_forge.from_of(world));
}

/// Seals a long header packet at the front of the datagram, which the datagram's last packet
/// follows (RFC 9000 §12.2), and returns its length.
fn lead_packet(world: *World) usize {
    const level: Level = if (world.coin()) .initial else .handshake;
    var payload = Payload.init(&world.payload);
    write_frame(world, &payload, if (world.coin()) .ack else .ping, level);
    const packet: quic_hostile_forge.Packet = .{ .level = level, .number = quic_hostile_forge.number_of(world, level) };
    return quic_hostile_forge.seal(world, 0, packet, payload.whole());
}

/// The level of the packet. An honest peer sends its frames in 1-RTT packets once the handshake
/// is over. Its ACK and CRYPTO frames are of the level they answer, and a level whose keys the
/// subject discarded takes no packet (RFC 9001 §4.9).
fn level_of(world: *World, kind: Kind) Level {
    const any = switch (kind) {
        .ack, .crypto, .ping, .padding => world.one_in(limits.other_level_one_in),
        else => world.hostile(),
    };
    if (!any) return .application;
    return @enumFromInt(world.random.below(quic_hostile_world.levels_count));
}

fn phase_of(world: *World) quic_hostile_forge.Phase {
    if (!world.hostile()) return .current;
    return world.pick(quic_hostile_forge.Phase, &.{ .next, .previous, .flipped });
}

/// The kind of a second or third frame. A CONNECTION_CLOSE and a datagram sent again are whole
/// steps of their own.
fn more_kind(world: *World) Kind {
    const kind: Kind = @enumFromInt(world.random.below(kinds));
    return switch (kind) {
        .connection_close, .replay => .ping,
        else => kind,
    };
}

fn write_frame(world: *World, payload: *Payload, kind: Kind, level: Level) void {
    switch (kind) {
        .ping, .replay => ping(payload),
        .padding => padding(world, payload),
        .ack => ack(world, payload, level),
        .stream => quic_hostile_peer_streams.stream(world, payload),
        .reset_stream => quic_hostile_peer_streams.reset_stream(world, payload),
        .stop_sending => quic_hostile_peer_streams.stop_sending(world, payload),
        .max_data => quic_hostile_peer_streams.max_data(world, payload),
        .max_stream_data => quic_hostile_peer_streams.max_stream_data(world, payload),
        .max_streams => quic_hostile_peer_streams.max_streams(world, payload),
        .blocked => quic_hostile_peer_streams.blocked(world, payload),
        .new_connection_id => new_connection_id(world, payload),
        .retire_connection_id => retire_connection_id(world, payload),
        .path_challenge => path_frame(world, payload, protocol.frame_path_challenge, world.random.next()),
        .path_response => path_response(world, payload),
        .new_token => new_token(world, payload),
        .handshake_done => handshake_done(world, payload),
        .crypto => crypto(world, payload),
        .connection_close => connection_close(world, payload),
    }
    payload.end_frame();
}

fn ping(payload: *Payload) void {
    payload.int(protocol.frame_ping);
}

/// RFC 9000 §19.1: PADDING frames alone, which elicit no acknowledgment.
fn padding(world: *World, payload: *Payload) void {
    const len = world.pick(u64, &limits.data_lens);
    @memset(world.data[0..len], 0);
    payload.int(protocol.frame_padding);
    payload.octets(world.data[0..len]);
}

/// RFC 9000 §19.3: an ACK frame of the packets the subject sent at `level`. An honest peer
/// acknowledges up to the largest it saw, or a part of them, as a frame the network delayed.
fn ack(world: *World, payload: *Payload, level: Level) void {
    const index = @intFromEnum(level);
    const sent_largest = world.sent_largest[index] orelse return ping(payload);
    if (!world.acknowledges and !world.hostile()) return ping(payload);
    var largest = if (world.coin()) sent_largest else world.random.below(sent_largest + 1);
    // RFC 9000 §13.1: acknowledging a packet that was never sent is a PROTOCOL_VIOLATION.
    if (world.hostile()) largest = sent_largest + 1 + world.random.below(never_sent_span);
    const ecn = world.reports_ecn != world.hostile();
    payload.int(if (ecn) protocol.frame_ack_ecn else protocol.frame_ack);
    payload.int(largest);
    payload.int(if (world.hostile()) world.random.next() else world.random.below(ack_delay_max));
    const first_smallest = largest - world.random.below(largest + 1);
    var ranges: [ack_ranges_max]AckRange = undefined;
    const count = ack_ranges(world, &ranges, first_smallest);
    payload.int(count);
    payload.int(largest - first_smallest);
    for (ranges[0..count]) |range| {
        payload.int(range.gap);
        payload.int(range.len);
    }
    if (ecn) ecn_counts(world, payload, index);
}

/// The Gap and the ACK Range Length of one range of an ACK frame after its first.
const AckRange = struct { gap: u64, len: u64 };

/// Draws the Gap and the ACK Range Length of each range under `first_smallest` (RFC 9000
/// §19.3.1), and returns how many it drew. Once in `hostile_one_in` a range reaches under
/// packet 0, which is a FRAME_ENCODING_ERROR.
fn ack_ranges(world: *World, ranges: *[ack_ranges_max]AckRange, first_smallest: u64) usize {
    var smallest = first_smallest;
    const wanted = world.random.below(ack_ranges_max + 1);
    for (0..wanted) |index| {
        if (world.hostile()) {
            ranges[index] = .{ .gap = smallest, .len = 0 };
            return index + 1;
        }
        // §19.3.1: a range ends two packets under the smallest of the range before it, at the
        // nearest, so no honest range fits under packet 1.
        if (smallest < ack_gap_space) return index;
        const gap = world.random.below(smallest - 1);
        const range_largest = smallest - gap - ack_gap_space;
        const len = world.random.below(range_largest + 1);
        ranges[index] = .{ .gap = gap, .len = len };
        smallest = range_largest - len;
    }
    return wanted;
}

/// RFC 9000 §19.3.2: the three counts of an ACK frame at one level. An honest peer reports each
/// packet it received marked ECT(0), some of them as ECN-CE once a router marked them. The
/// others report ECT(1), more than were sent, or a count that falls.
fn ecn_counts(world: *World, payload: *Payload, index: usize) void {
    const sent_ect_0 = world.sent_ect_0[index];
    const marked = &world.peer_ecn_ce[index];
    if (world.one_in(limits.congested_one_in)) marked.* += world.random.below(sent_ect_0 - marked.* + 1);
    var counts = [_]u64{ sent_ect_0 - marked.*, 0, marked.* };
    if (world.hostile()) {
        const count = &counts[world.random.below(counts.len)];
        count.* = if (world.coin()) count.* / ecn_fall else count.* + 1 + world.random.below(never_sent_span);
    }
    for (counts) |count| payload.int(count);
}

/// RFC 9000 §19.15: a connection ID the peer issues. An honest peer issues the next sequence
/// number while the subject's `active_connection_id_limit` has space. Then it retires every one
/// before the next, once in a connection: §5.1.2 lets the subject bound the retirements it has
/// not sent. After that it sends its last frame again. Each connection ID is 8 bytes that no
/// other sequence number has.
fn new_connection_id(world: *World, payload: *Payload) void {
    var sequence = world.peer_id_next;
    var retire_prior_to = world.peer_retire_prior;
    if (sequence - retire_prior_to < limits.active_connection_ids) {
        world.peer_id_next += 1;
    } else if (!world.peer_retired) {
        world.peer_id_next += 1;
        world.peer_retired = true;
        retire_prior_to = sequence;
    } else {
        sequence -= 1;
    }
    var len: u8 = id_len;
    var named = sequence;
    if (world.hostile()) {
        switch (world.pick(IdFault, std.enums.values(IdFault))) {
            // §19.15: a sequence number given again with another connection ID.
            .sequence_again => sequence = world.random.below(sequence + 1),
            // §19.15: a Retire Prior To above the Sequence Number is a FRAME_ENCODING_ERROR.
            .retires_itself => retire_prior_to = sequence + 1 + world.random.below(never_sent_span),
            // §5.1.1: more connection IDs than the limit is a CONNECTION_ID_LIMIT_ERROR.
            .retires_none => retire_prior_to = 0,
            // §19.15: a length under 1 or over 20 is a FRAME_ENCODING_ERROR.
            .empty => len = 0,
            .long => len = protocol.connection_id_len_max + 1,
            // §19.15: one connection ID under two sequence numbers.
            .id_again => named = world.random.below(sequence + 1),
            // §5.1.2: one more frame that retires every connection ID before its own.
            .retires_all => {
                sequence = world.peer_id_next;
                world.peer_id_next += 1;
                retire_prior_to = sequence;
            },
        }
    }
    world.peer_retire_prior = @max(world.peer_retire_prior, @min(retire_prior_to, sequence));
    payload.int(protocol.frame_new_connection_id);
    payload.int(sequence);
    payload.int(retire_prior_to);
    payload.octets(&.{len});
    var bytes: [protocol.connection_id_len_max + 1 + protocol.stateless_reset_token_len]u8 = @splat(id_octet);
    std.mem.writeInt(u64, bytes[0..id_len], named, .big);
    std.mem.writeInt(u64, bytes[len..][0..id_len], named, .big);
    payload.octets(bytes[0 .. len + protocol.stateless_reset_token_len]);
}

const IdFault = enum { sequence_again, retires_itself, retires_none, empty, long, id_again, retires_all };

/// RFC 9000 §19.16: the peer retires a connection ID the program issued. One that was never
/// issued, or the one the packet is addressed to, is a PROTOCOL_VIOLATION.
fn retire_connection_id(world: *World, payload: *Payload) void {
    var sequence = world.issued_last orelse if (world.hostile()) 0 else return ping(payload);
    if (world.hostile()) sequence = if (world.coin()) 0 else sequence + 1 + world.random.below(never_sent_span);
    payload.int(protocol.frame_retire_connection_id);
    payload.int(sequence);
}

fn path_frame(world: *World, payload: *Payload, frame_type: u64, data: u64) void {
    _ = world;
    var bytes: [protocol.path_challenge_len]u8 = undefined;
    std.mem.writeInt(u64, &bytes, data, .big);
    payload.int(frame_type);
    payload.octets(&bytes);
}

/// RFC 9000 §19.18: the data of a PATH_CHALLENGE the program gave `challenge_path`, or data the
/// subject never sent.
fn path_response(world: *World, payload: *Payload) void {
    if (!world.challenge_given or world.hostile()) {
        return path_frame(world, payload, protocol.frame_path_response, world.random.next());
    }
    const data = &world.challenge;
    const index = world.random.below(data.new_path.len + 1);
    const bytes = if (index < data.new_path.len) data.new_path[index] else data.previous_path;
    payload.int(protocol.frame_path_response);
    payload.octets(&bytes);
}

/// RFC 9000 §19.7: a server gives its client a token. A client that sends the frame, and a
/// token of no bytes, are errors.
fn new_token(world: *World, payload: *Payload) void {
    if (world.plan.role == .server and !world.hostile()) return ping(payload);
    const len = if (world.hostile()) 0 else world.pick(u64, limits.data_lens[1..]);
    World.fill(0, world.random.next(), world.data[0..len]);
    payload.int(protocol.frame_new_token);
    payload.int(len);
    payload.octets(world.data[0..len]);
}

/// RFC 9000 §19.20: a server alone sends HANDSHAKE_DONE, and a server that receives it treats
/// it as a PROTOCOL_VIOLATION.
fn handshake_done(world: *World, payload: *Payload) void {
    if (world.plan.role == .server and !world.hostile()) return ping(payload);
    payload.int(protocol.frame_handshake_done);
}

/// RFC 9000 §19.6: handshake bytes after the handshake, which no honest peer of the null
/// provider has. An honest seed sends none.
fn crypto(world: *World, payload: *Payload) void {
    if (world.plan.shape == .honest) return ping(payload);
    const len = world.pick(u64, &limits.data_lens);
    // RFC 9000 §7.5: bytes far past the last the subject read are a CRYPTO_BUFFER_EXCEEDED.
    const offset = if (world.hostile()) world.random.below(protocol.stream_offset_max + 1) else world.random.below(limits.data_short);
    World.fill(0, offset, world.data[0..len]);
    payload.int(protocol.frame_crypto);
    payload.int(offset);
    payload.int(len);
    payload.octets(world.data[0..len]);
}

/// RFC 9000 §19.19: the peer closes the connection, once in `ending_one_in` draws of this kind.
fn connection_close(world: *World, payload: *Payload) void {
    if (!world.one_in(limits.ending_one_in)) return ping(payload);
    const application = world.coin();
    payload.int(if (application) protocol.frame_connection_close_application else protocol.frame_connection_close_transport);
    payload.int(world.random.below(protocol.stream_offset_max + 1));
    if (!application) payload.int(world.random.below(kinds));
    const len = world.pick(u64, limits.data_lens[0..reason_lens]);
    World.fill(0, 0, world.data[0..len]);
    payload.int(len);
    payload.octets(world.data[0..len]);
}

/// The frames a packet carries after its first, when it carries more.
const more_frames: u32 = 2;

/// How far past what the subject sent or issued a false value names.
const never_sent_span: u64 = 1000;

/// The Ack Range Count of a frame at most, and the largest ACK Delay of an honest frame.
const ack_ranges_max: usize = 3;
const ack_delay_max: u64 = 4096;

/// RFC 9000 §19.3.1: a range ends two packets under the smallest of the range before it, at
/// the nearest.
const ack_gap_space: u64 = 2;

/// A count that falls is this fraction of the true one.
const ecn_fall: u64 = 2;

/// The bytes of a connection ID the peer issues, and the byte that fills the rest of the frame.
const id_len: u8 = 8;
const id_octet: u8 = 0x1d;

/// The lengths of a reason phrase: the first of `data_lens`.
const reason_lens: usize = 3;

comptime {
    assert(id_len <= protocol.connection_id_len_max);
    assert(reason_lens <= limits.data_lens.len);
}
