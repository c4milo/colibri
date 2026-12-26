//! The peer of the h3 hostile check (`h3_hostile_check.zig`): one step at a time, or a burst of
//! one. Its QUIC is honest. What it writes on its streams is the seed's: most of it is what RFC
//! 9114 and RFC 9204 allow, and one value in `hostile_one_in` is not: a second control stream, a
//! frame its stream does not take, a field section that is no message, an instruction for an
//! entry that does not exist. `h3_hostile_peer_message.zig` holds the steps that write a message's
//! parts, and `h3_hostile_peer_qpack.zig` the steps on its QPACK streams.
//!
//! After each step the peer's QUIC sends what it has to send, and colibri's QUIC takes it at once.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const h3 = @import("h3");
const h3_hostile_world = @import("h3_hostile_world.zig");
const h3_hostile_wire = @import("h3_hostile_wire.zig");
const h3_hostile_peer_qpack = @import("h3_hostile_peer_qpack.zig");
const h3_hostile_peer_message = @import("h3_hostile_peer_message.zig");

const Writer = h3.core.Writer;
const limits = sim.constants.h3_hostile;
const protocol = h3.constants.protocol;
const World = h3_hostile_world.World;
const Violation = h3_hostile_world.Violation;
const StreamId = quic.StreamId;

/// What the peer does at one step.
pub const Kind = enum(u8) {
    /// Opens a unidirectional stream and writes its type (RFC 9114 §6.2).
    open_stream,
    settings,
    goaway,
    max_push_id,
    cancel_push,
    /// Another frame on the control stream: one of a reserved type, or one the stream refuses.
    control_other,
    headers,
    data,
    /// Another frame on a request stream: one of a reserved type, or one the stream refuses.
    request_other,
    /// Tells `quic` of bytes it held back, and may end the stream (RFC 9000 §19.8).
    finish,
    reset_stream,
    stop_sending,
    encoder_instruction,
    decoder_instruction,
    /// Reads colibri's streams, which gives colibri credit (RFC 9000 §4.1).
    read,
    /// Closes the connection (RFC 9000 §10.2).
    close,
    /// A request stream opened with a whole request and reset at once.
    churn,
};

/// The frames of a burst as long as colibri's request stream table and more.
pub const burst_long: u64 = h3.constants.limits.request_streams_max + limits.burst_short_max;

/// The largest value a variable-length integer holds (RFC 9000 §16).
const varint_max: u64 = h3.wire.constants.protocol.varint_value_max;

/// The push IDs and the reserved types the peer draws from, and the bytes of a frame of a
/// reserved type.
const push_ids: u64 = 8;
const reserved_draws: u64 = 4;
const reserved_payload_max: u64 = 8;

/// The stream types the peer draws from: RFC 9114 §6.2's four, and as many reserved ones.
const stream_type_draws: u64 = 8;

/// The settings an honest peer draws its field section limit from (RFC 9114 §7.2.4.1).
const field_section_short: u64 = 64;
const field_section_long: u64 = 65_536;

/// The frames a control stream refuses (RFC 9114 §7.2.1, §7.2.2, §7.2.5, §11.2.1).
const control_refused = [_]u64{ protocol.frame_data, protocol.frame_headers, protocol.frame_push_promise } ++ protocol.frame_reserved_http2;

/// The frames a request stream refuses (RFC 9114 §7.2.3, §7.2.4, §7.2.6, §7.2.7, §11.2.1), and
/// PUSH_PROMISE, which names a push ID colibri never allowed (§7.2.5).
pub const request_refused = [_]u64{
    protocol.frame_settings,
    protocol.frame_goaway,
    protocol.frame_cancel_push,
    protocol.frame_max_push_id,
    protocol.frame_push_promise,
} ++ protocol.frame_reserved_http2;

/// The error codes a reset, a STOP_SENDING and a close draw from: each RFC 9114 §8.1 defines,
/// and the one after them.
const error_codes: u64 = protocol.error_version_fallback - protocol.error_no_error + 1 + 1;

/// How often the peer draws each step: it writes more of its messages than it ends, and it
/// reads what colibri sends.
const draws = [_]Kind{
    .headers,             .headers,             .headers,             .headers,             .headers,       .headers,
    .data,                .data,                .data,                .data,                .data,          .data,
    .read,                .read,                .read,                .read,                .finish,        .finish,
    .encoder_instruction, .encoder_instruction, .decoder_instruction, .decoder_instruction, .request_other, .control_other,
    .open_stream,         .settings,            .goaway,              .max_push_id,         .cancel_push,   .reset_stream,
    .stop_sending,        .close,               .churn,
};

/// Takes one step of the peer and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = draw_kind(world);
    const repeats = draw_repeats(world);
    // A QUIC connection that closed takes no more from its application (RFC 9000 §10.2).
    if (world.peer.connection.termination.state != .active) return kind;
    for (0..repeats) |_| act(world, kind);
    world.resupply_peer();
    try world.carry(&world.peer, &world.colibri);
    return kind;
}

/// What an honest peer sends first: its control stream with a SETTINGS frame and its two QPACK
/// streams (RFC 9114 §6.2.1, RFC 9204 §4.2), and a client's first request. One connection in
/// `preface_broken_one_in` gets none of the three streams here.
pub fn preface(world: *World) Violation!void {
    if (!world.one_in(limits.preface_broken_one_in)) {
        settings(world);
        open_typed(world, protocol.stream_qpack_encoder);
        open_typed(world, protocol.stream_qpack_decoder);
        if (world.dynamic and !world.one_in(limits.split_one_in)) h3_hostile_peer_qpack.first_insert(world);
    }
    if (world.plan.role == .server) h3_hostile_peer_message.request_on_new_stream(world);
    try world.carry(&world.peer, &world.colibri);
}

fn draw_kind(world: *World) Kind {
    const kind = world.pick(Kind, &draws);
    // RFC 9114 §5.2 and RFC 9000 §10.2: each ends what a connection does, so a peer sends few.
    if (kind == .goaway or kind == .close) return if (world.one_in(limits.ending_one_in)) kind else .read;
    if (honest(world, kind) or world.hostile()) return kind;
    return .read;
}

/// Whether an honest peer takes a step of `kind` now.
fn honest(world: *const World, kind: Kind) bool {
    return switch (kind) {
        // RFC 9114 §7.2.4: "A SETTINGS frame MUST be sent as the first frame of each control
        // stream", and no second one.
        .settings => !world.peer_settings_sent,
        // §7.2.7: a client sends MAX_PUSH_ID, and a server MUST NOT.
        .max_push_id => world.plan.role == .server,
        // §7.2.3: colibri promised no push and allowed none.
        .cancel_push => false,
        // RFC 9204 §3.2.3: an encoder inserts only into a table the decoder allowed.
        .encoder_instruction => world.dynamic,
        // RFC 9114 §6.1: a client opens request streams.
        .churn => world.plan.role == .server,
        else => true,
    };
}

fn draw_repeats(world: *World) u64 {
    if (!world.one_in(limits.burst_one_in)) return 1;
    if (world.one_in(limits.burst_long_one_in)) return burst_long;
    return world.random.between(1, limits.burst_short_max);
}

fn act(world: *World, kind: Kind) void {
    switch (kind) {
        .open_stream => open_stream(world),
        .settings => settings(world),
        .goaway => {
            control_single(world, protocol.frame_goaway, goaway_value(world));
            world.shorten_life();
        },
        .max_push_id => control_single(world, protocol.frame_max_push_id, max_push_id_value(world)),
        .cancel_push => control_single(world, protocol.frame_cancel_push, world.random.below(push_ids)),
        .control_other => other(world, world.peer_control, &control_refused),
        .headers => h3_hostile_peer_message.part(world, .headers),
        .data => h3_hostile_peer_message.part(world, .data),
        .request_other => other(world, world.stream_id(false), &request_refused),
        .finish => finish(world),
        .reset_stream => end_stream(world, .reset_stream),
        .stop_sending => end_stream(world, .stop_sending),
        .encoder_instruction => h3_hostile_peer_qpack.encoder_instruction(world),
        .decoder_instruction => h3_hostile_peer_qpack.decoder_instruction(world),
        .read => read(world),
        .close => close(world),
        .churn => churn(world),
    }
}

/// A writer on the free bytes of the peer's side of stream `id`, or null when the driver keeps
/// no bytes for the stream, the peer ended it, or its bytes are full.
pub fn begin(world: *World, id: u64) ?Writer {
    const entry = world.table.find(id) orelse return null;
    if (entry.peer.finished or entry.peer.free_len() < h3_hostile_wire.space) return null;
    return Writer.init(entry.peer.bytes[entry.peer.len..][0..h3_hostile_wire.space]);
}

/// Keeps what `writer` wrote as the next bytes of the peer's side of stream `id`, and tells the
/// peer's `quic` of them.
pub fn commit(world: *World, id: u64, writer: *const Writer, end: bool) void {
    const entry = world.table.find(id).?;
    entry.peer.len += writer.written().len;
    world.supply_peer(id, end);
}

/// A type RFC 9114 §6.2.3 and §7.2.8 reserve, which a receiver ignores.
fn reserved_type(world: *World) u64 {
    return protocol.reserved_base + protocol.reserved_step * world.random.below(reserved_draws);
}

fn open_stream(world: *World) void {
    var stream_type = world.random.below(stream_type_draws);
    if (stream_type >= protocol.critical_streams + 1) stream_type = reserved_type(world);
    // RFC 9114 §6.2.1 and RFC 9204 §4.2: each critical stream opens once. §4.6: a push stream
    // needs a push ID the client allowed, and colibri allows none.
    if (type_taken(world, stream_type) and !world.hostile()) stream_type = reserved_type(world);
    open_typed(world, stream_type);
}

fn type_taken(world: *const World, stream_type: u64) bool {
    return switch (stream_type) {
        protocol.stream_control => world.peer_control != null,
        protocol.stream_qpack_encoder => world.peer_encoder != null,
        protocol.stream_qpack_decoder => world.peer_decoder != null,
        protocol.stream_push => true,
        else => false,
    };
}

/// Opens a unidirectional stream and writes `stream_type` on it, and returns its identifier.
fn open_typed(world: *World, stream_type: u64) void {
    const id = world.open_peer_stream(.unidirectional) orelse return;
    var writer = begin(world, id) orelse return;
    h3_hostile_wire.varint(&writer, stream_type);
    const slot = switch (stream_type) {
        protocol.stream_control => &world.peer_control,
        protocol.stream_qpack_encoder => &world.peer_encoder,
        protocol.stream_qpack_decoder => &world.peer_decoder,
        else => null,
    };
    if (slot) |held| {
        if (held.* == null) held.* = id;
    } else {
        // RFC 9114 §4.6: a push stream's push ID follows its type. Another stream carries bytes
        // of no meaning.
        h3_hostile_wire.varint(&writer, world.random.below(push_ids));
    }
    // §6.2.1: closing a critical stream is a connection error, so an honest peer ends none.
    commit(world, id, &writer, slot == null and world.coin());
}

/// Writes the peer's SETTINGS frame on its control stream, which it opens first when it has none.
fn settings(world: *World) void {
    if (world.peer_control == null) open_typed(world, protocol.stream_control);
    const id = world.peer_control orelse return;
    var writer = begin(world, id) orelse return;
    var payload_bytes: [h3_hostile_wire.space]u8 = undefined;
    var payload = Writer.init(&payload_bytes);
    if (world.coin()) setting(&payload, protocol.setting_qpack_max_table_capacity, world.pick(u64, &.{ 0, limits.table_capacity }));
    if (world.coin()) setting(&payload, protocol.setting_qpack_blocked_streams, world.pick(u64, &.{ 0, limits.blocked_streams }));
    if (world.coin()) setting(&payload, protocol.setting_max_field_section_size, world.pick(u64, &.{ field_section_short, field_section_long, field_section_long, field_section_long }));
    // RFC 9114 §7.2.4.1: a receiver ignores a reserved identifier.
    if (world.coin()) setting(&payload, reserved_type(world), world.random.below(push_ids));
    if (world.hostile()) {
        // §7.2.4.1: an HTTP/2 setting, or the same identifier twice, is an H3_SETTINGS_ERROR.
        setting(&payload, world.pick(u64, &protocol.setting_reserved_http2), 0);
        setting(&payload, protocol.setting_qpack_blocked_streams, 0);
        setting(&payload, protocol.setting_qpack_blocked_streams, 0);
    }
    h3_hostile_wire.frame(&writer, protocol.frame_settings, payload.written());
    world.peer_settings_sent = true;
    commit(world, id, &writer, false);
}

fn setting(payload: *Writer, identifier: u64, value: u64) void {
    h3_hostile_wire.varint(payload, identifier);
    h3_hostile_wire.varint(payload, value);
}

/// Writes a frame of one integer on the peer's control stream.
fn control_single(world: *World, frame_type: u64, value: u64) void {
    const id = world.peer_control orelse return;
    var writer = begin(world, id) orelse return;
    h3_hostile_wire.single(&writer, frame_type, value);
    commit(world, id, &writer, false);
}

/// The identifier of a GOAWAY (RFC 9114 §5.2): an honest peer sends one no greater than its
/// last, and a server sends a client's request stream.
fn goaway_value(world: *World) u64 {
    const next = world.latest_stream() + quic.constants.protocol.stream_types;
    const honest_value = @min(world.peer_goaway, next);
    if (!world.hostile()) {
        world.peer_goaway = honest_value;
        return honest_value;
    }
    // §5.2: an identifier greater than the last is an H3_ID_ERROR, and so is, from a server, one
    // that is no client's request stream.
    if (world.peer_goaway < varint_max - next) return world.peer_goaway + next;
    return honest_value + 1;
}

/// The value of a MAX_PUSH_ID (RFC 9114 §7.2.7): an honest client sends one no smaller than its
/// last.
fn max_push_id_value(world: *World) u64 {
    const last = world.peer_max_push_id orelse 0;
    if (world.hostile()) return last -| 1;
    const value = last + world.random.below(push_ids);
    world.peer_max_push_id = value;
    return value;
}

/// Writes a frame on stream `stream`: one of a reserved type, which a receiver ignores (RFC
/// 9114 §7.2.8), or once in `hostile_one_in` one of `refused`.
pub fn other(world: *World, stream: ?u64, refused: []const u64) void {
    const id = stream orelse return;
    var writer = begin(world, id) orelse return;
    const hostile = world.hostile();
    const frame_type = if (hostile) world.pick(u64, refused) else reserved_type(world);
    const len: usize = @intCast(world.random.below(reserved_payload_max));
    if (hostile and world.coin()) {
        h3_hostile_wire.single(&writer, frame_type, world.random.below(push_ids));
    } else {
        h3_hostile_wire.frame(&writer, frame_type, h3_hostile_wire.content[0..len]);
    }
    commit(world, id, &writer, false);
}

/// Tells the peer's `quic` of the bytes a stream held back, and ends a request stream at one
/// step in two.
fn finish(world: *World) void {
    if (world.peer_cut) |id| {
        world.peer_cut = null;
        return world.supply_peer(id, true);
    }
    const id = world.stream_id(false);
    const request = (StreamId{ .value = id }).directionality() == .bidirectional;
    // RFC 9114 §6.2.1: the end of a critical stream ends the connection, so a peer ends few.
    world.supply_peer(id, world.coin() and (request or world.one_in(limits.ending_one_in)));
}

const Ending = enum { reset_stream, stop_sending };

/// Resets the peer's side of a stream, or asks colibri to stop sending on it (RFC 9000 §3.5).
fn end_stream(world: *World, ending: Ending) void {
    const id: StreamId = .{ .value = world.stream_to_end(false) };
    const code = protocol.error_no_error + world.random.below(error_codes);
    const transport = &world.peer.connection;
    // RFC 9114 §6.2.1: the end of a critical stream ends the connection, so a peer ends few.
    if (id.directionality() == .unidirectional and !world.one_in(limits.ending_one_in)) return;
    const result = switch (ending) {
        .reset_stream => quic.Connection.reset_stream(transport, id, code),
        .stop_sending => quic.Connection.stop_sending(transport, id, code),
    };
    world.counts.peer_writes += 1;
    // The peer's `quic` refuses a stream that is not open, or whose part already ended.
    result catch {
        world.counts.peer_refused += 1;
        return;
    };
    // RFC 9000 §3.1: a stream the peer reset takes no more of its bytes.
    if (ending == .reset_stream) {
        if (world.table.find(id.value)) |entry| entry.peer.finished = true;
    }
}

/// Reads what arrived on colibri's three streams and on each request stream, which lets a
/// stream that ended close (RFC 9000 §3.2) and gives colibri credit.
fn read(world: *World) void {
    if (world.plan.shape == .deaf) return;
    const colibri: quic.stream.Initiator = if (world.plan.role == .client) .client else .server;
    for (0..protocol.critical_streams) |index| drain(world, StreamId.init(colibri, .unidirectional, index));
    // RFC 9114 §6.1: every request stream is a client's bidirectional stream.
    const opened = if (world.plan.role == .client) world.requests_opened else world.peer_opened[@intFromEnum(quic.stream.Directionality.bidirectional)];
    for (0..@min(opened, limits.streams_per_type_max)) |index| drain(world, StreamId.init(.client, .bidirectional, index));
}

fn drain(world: *World, id: StreamId) void {
    for (0..limits.reads_per_stream_max) |_| {
        const taken = quic.Connection.read(&world.peer.connection, id, world.output[0..limits.stream_len]) catch return;
        if (taken.len == 0) return;
        world.fold(tag_read, taken.len);
    }
}

fn close(world: *World) void {
    const code = protocol.error_no_error + world.random.below(error_codes);
    quic.Connection.initiate_close(&world.peer.connection, .{ .layer = .application, .error_code = code, .frame_type = null, .reason = "" });
}

/// Closes a connection that took `life_steps_max` steps, with H3_NO_ERROR (RFC 9114 §5.2).
pub fn close_honest(world: *World) void {
    quic.Connection.initiate_close(&world.peer.connection, .{ .layer = .application, .error_code = protocol.error_no_error, .frame_type = null, .reason = "" });
}

/// Opens a request stream with a whole request, ends it, and resets it (RFC 9114 §4.1.1).
fn churn(world: *World) void {
    const id = world.open_peer_stream(.bidirectional) orelse return;
    var writer = begin(world, id) orelse return;
    h3_hostile_wire.frame(&writer, protocol.frame_headers, h3_hostile_wire.requests[0]);
    commit(world, id, &writer, true);
    quic.Connection.reset_stream(&world.peer.connection, .{ .value = id }, protocol.error_request_cancelled) catch {};
}

const tag_read: u8 = 0xe0;

comptime {
    // The four stream types RFC 9114 §6.2 defines come first among the types the peer draws.
    assert(protocol.stream_qpack_decoder == protocol.critical_streams);
    assert(stream_type_draws > protocol.critical_streams + 1);
}
