//! The frames of streams and of flow control that the peer of the QUIC hostile check sends
//! (`quic_hostile_peer.zig`). An honest peer sends on the streams it may send on, inside the
//! limits the subject advertised in its transport parameters, and never changes a final size.
const std = @import("std");
const sim = @import("sim");
const quic = @import("quic");
const quic_hostile_world = @import("quic_hostile_world.zig");
const quic_hostile_forge = @import("quic_hostile_forge.zig");

const limits = sim.constants.quic_hostile;
const protocol = quic.constants.protocol;
const World = quic_hostile_world.World;
const Known = quic_hostile_world.Known;
const Payload = quic_hostile_forge.Payload;

fn ping(payload: *Payload) void {
    payload.int(protocol.frame_ping);
}

/// Whether the peer may send on stream `id` (RFC 9000 §2.1), which the subject then receives on.
fn peer_sends_on(world: *const World, id: u64) bool {
    const stream_id: quic.StreamId = .{ .value = id };
    return stream_id.is_receivable_by(world.subject.connection.streams.role);
}

/// Whether the subject may send on stream `id` now: one of its own that it opened, or a
/// bidirectional one of the peer's.
fn subject_sends_on(world: *World, id: u64) bool {
    const stream_id: quic.StreamId = .{ .value = id };
    const role = world.subject.connection.streams.role;
    if (!stream_id.is_sendable_by(role)) return false;
    return !stream_id.is_initiated_by(role) or world.find_known(id) != null;
}

/// A stream the peer names in a frame, and whether an honest peer may send that frame on it.
const Aimed = struct { id: u64, known: ?*Known };

/// Draws the stream of a frame the peer sends bytes or a final size on. It is null when the
/// driver knows no stream, or drew one the peer may not send on and the draw is an honest one.
fn aim_to_send(world: *World, opens: bool) ?Aimed {
    if (opens or world.known_len == 0) {
        if (world.open_peer_stream()) |known| return .{ .id = known.id, .known = known };
    }
    const id = world.stream_id() orelse return null;
    // RFC 9000 §19.8: a STREAM frame on a stream the peer may not send on is a
    // STREAM_STATE_ERROR.
    if (!peer_sends_on(world, id) and !world.hostile()) return null;
    return .{ .id = id, .known = world.find_known(id) };
}

/// RFC 9000 §19.8: a STREAM frame. An honest peer sends new bytes after the last it sent, or
/// bytes it sent before, inside the windows of the stream and of the connection. After its FIN it
/// sends only bytes under the final size.
pub fn stream(world: *World, payload: *Payload) void {
    const aimed = aim_to_send(world, world.one_in(limits.open_stream_one_in)) orelse return ping(payload);
    var scratch: Known = .{ .id = aimed.id };
    const known = aimed.known orelse &scratch;
    const again = known.peer_final or world.coin();
    var offset = if (again) world.random.below(known.peer_end + 1) else known.peer_end;
    var len = world.pick(u64, &limits.data_lens);
    var fin = world.one_in(limits.fin_one_in);
    if (known.peer_final) {
        // RFC 9000 §4.5: the final size does not change, so the frame ends at or under it.
        len = @min(len, known.peer_end - offset);
        fin = fin and offset + len == known.peer_end;
    } else {
        len = @min(len, space_for(world, known, offset));
        // A FIN under bytes the peer sent already changes the final size too.
        fin = fin and offset + len >= known.peer_end;
    }
    if (world.hostile()) {
        // §4.1, §4.5, §19.8: bytes past a limit, past the final size, or past 2^62-1.
        offset = world.pick(u64, &.{ known.peer_end + 1, limits.stream_window, limits.connection_window, protocol.stream_offset_max - len + 1 });
        len = world.pick(u64, limits.data_lens[1..]);
        fin = world.coin();
    }
    on_stream_sent(world, known, offset + len, fin);
    World.fill(aimed.id, offset, world.data[0..len]);
    // §19.8: the OFF bit may be clear for offset 0, and the LEN bit is set here always.
    const explicit = offset > 0 or world.coin();
    var frame_type = protocol.frame_stream_first | protocol.stream_flag_len;
    if (explicit) frame_type |= protocol.stream_flag_off;
    if (fin) frame_type |= protocol.stream_flag_fin;
    payload.int(frame_type);
    payload.int(aimed.id);
    if (explicit) payload.int(offset);
    payload.int(len);
    payload.octets(world.data[0..len]);
}

/// The new bytes an honest peer may send from `offset`: what the stream's window and the
/// connection's window leave (RFC 9000 §4.1).
fn space_for(world: *const World, known: *const Known, offset: u64) u64 {
    const stream_space = limits.stream_window -| offset;
    const connection_space = limits.connection_window -| world.peer_data_sent;
    return @min(stream_space, connection_space + (known.peer_end -| offset));
}

fn on_stream_sent(world: *World, known: *Known, end: u64, fin: bool) void {
    world.peer_data_sent +|= end -| known.peer_end;
    known.peer_end = @max(known.peer_end, end);
    known.peer_final = known.peer_final or fin;
}

/// RFC 9000 §19.4: the peer resets a stream it sends on, with the final size it reached. A
/// final size that differs is a FINAL_SIZE_ERROR.
pub fn reset_stream(world: *World, payload: *Payload) void {
    const aimed = aim_to_send(world, false) orelse return ping(payload);
    var final_size = if (aimed.known) |known| known.peer_end else 0;
    if (world.hostile()) final_size = world.pick(u64, &.{ final_size + 1, final_size / size_fall, limits.connection_window, protocol.stream_offset_max });
    if (aimed.known) |known| on_stream_sent(world, known, final_size, true);
    payload.int(protocol.frame_reset_stream);
    payload.int(aimed.id);
    payload.int(world.random.below(protocol.stream_offset_max + 1));
    payload.int(final_size);
}

/// RFC 9000 §19.5: the peer asks the subject to stop sending on a stream. A stream the subject
/// may not send on, or one of its own it never opened, is a STREAM_STATE_ERROR.
pub fn stop_sending(world: *World, payload: *Payload) void {
    const id = aim_to_receive(world) orelse return ping(payload);
    payload.int(protocol.frame_stop_sending);
    payload.int(id);
    payload.int(world.random.below(protocol.stream_offset_max + 1));
}

/// Draws the stream of a frame about the subject's sending part, or null when the driver knows
/// none that an honest peer may name.
fn aim_to_receive(world: *World) ?u64 {
    const id = world.stream_id() orelse return null;
    if (!subject_sends_on(world, id) and !world.hostile()) return null;
    return id;
}

/// RFC 9000 §19.9: the bytes the subject may send on the connection. A limit under the last is
/// one the network delayed, which the subject ignores.
pub fn max_data(world: *World, payload: *Payload) void {
    var maximum = world.peer_max_data + world.pick(u64, &limits.data_lens);
    if (world.coin()) maximum = world.random.below(world.peer_max_data + 1);
    if (world.hostile()) maximum = protocol.stream_offset_max;
    world.peer_max_data = @max(world.peer_max_data, maximum);
    payload.int(protocol.frame_max_data);
    payload.int(maximum);
}

/// RFC 9000 §19.10: the bytes the subject may send on one stream.
pub fn max_stream_data(world: *World, payload: *Payload) void {
    const id = aim_to_receive(world) orelse return ping(payload);
    var maximum = world.random.below(limits.stream_window + limits.connection_window);
    if (world.hostile()) maximum = protocol.stream_offset_max;
    payload.int(protocol.frame_max_stream_data);
    payload.int(id);
    payload.int(maximum);
}

/// RFC 9000 §19.11: the streams the subject may open. A count past 2^60 is a
/// FRAME_ENCODING_ERROR.
pub fn max_streams(world: *World, payload: *Payload) void {
    const directionality = world.random.below(protocol.stream_directionalities);
    const held = &world.peer_max_streams[directionality];
    var maximum = held.* + world.random.below(streams_more + 1);
    if (world.coin()) maximum = world.random.below(held.* + 1);
    if (world.hostile()) maximum = world.pick(u64, &.{ protocol.max_streams_max, protocol.max_streams_max + 1, protocol.stream_offset_max });
    held.* = @max(held.*, @min(maximum, protocol.max_streams_max));
    payload.int(protocol.frame_max_streams_bidirectional + directionality);
    payload.int(maximum);
}

/// RFC 9000 §19.12 to §19.14: the peer says a limit of the subject holds it back.
pub fn blocked(world: *World, payload: *Payload) void {
    switch (world.pick(Blocked, std.enums.values(Blocked))) {
        .data => {
            payload.int(protocol.frame_data_blocked);
            payload.int(world.random.below(protocol.stream_offset_max + 1));
        },
        .stream_data => {
            const aimed = aim_to_send(world, false) orelse return ping(payload);
            payload.int(protocol.frame_stream_data_blocked);
            payload.int(aimed.id);
            payload.int(world.random.below(protocol.stream_offset_max + 1));
        },
        .streams => {
            // §19.14: a count past 2^60 is a FRAME_ENCODING_ERROR.
            const maximum = if (world.hostile()) protocol.max_streams_max + 1 else world.random.below(protocol.max_streams_max + 1);
            payload.int(protocol.frame_streams_blocked_bidirectional + world.random.below(protocol.stream_directionalities));
            payload.int(maximum);
        },
    }
}

const Blocked = enum { data, stream_data, streams };

/// A final size that falls is this fraction of the true one.
const size_fall: u64 = 2;

/// The streams one honest MAX_STREAMS frame adds at most.
const streams_more: u64 = 4;
