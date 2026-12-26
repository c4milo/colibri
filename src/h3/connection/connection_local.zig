//! colibri's own three streams: the control stream (RFC 9114 §6.2.1) and QPACK's encoder and
//! decoder streams (RFC 9204 §4.2). Part of design §8 step 12.
//!
//! h3 writes these streams and keeps their bytes until the peer acknowledges them (decision
//! 79), each in a `SendBuffer`. Before a write that may not fit, it drops what `quic` reports
//! acknowledged (decision 78). Asking scans `quic`'s sent records, so it is asked only then.
//!
//! None of the three may close (§6.2.1, RFC 9204 §4.2). A peer that asks colibri to stop sending
//! on one has closed it all the same, which is H3_CLOSED_CRITICAL_STREAM.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const qpack = @import("qpack");
const quic = @import("quic");
const wire = @import("wire");
const constants = @import("../constants.zig");
const frame = @import("../frame.zig");
const frame_write = @import("../frame_write.zig");
const stream = @import("../stream.zig");
const send_buffer = @import("../send_buffer.zig");
const connection_module = @import("connection.zig");
const connection_qlog = @import("connection_qlog.zig");

const Reader = core.Reader;
const Writer = core.Writer;
const Connection = connection_module.Connection;
const Error = connection_module.Connection.Error;
const StreamId = quic.StreamId;
const StreamProvider = quic.StreamProvider;
const QuicConnection = quic.Connection;

/// The bytes one QPACK insert takes at most (decision 76), which is the space the encoder
/// stream's buffer is cleared for before a section is encoded.
const insert_len_max: usize = qpack.constants.limits.dynamic_table_capacity_max / qpack.constants.policy.insert_size_divisor;

pub const Local = struct {
    /// The three streams, once `start` opened them.
    control_id: ?u64,
    encoder_id: ?u64,
    decoder_id: ?u64,
    control: send_buffer.SendBuffer(constants.limits.control_buffer_len),
    encoder: send_buffer.SendBuffer(constants.limits.encoder_buffer_len),
    decoder: send_buffer.SendBuffer(constants.limits.decoder_buffer_len),

    pub fn init(local: *Local) void {
        local.control_id = null;
        local.encoder_id = null;
        local.decoder_id = null;
        local.control.init();
        local.encoder.init();
        local.decoder.init();
    }

    /// Whether `start` has opened the streams.
    pub fn started(local: *const Local) bool {
        return local.control_id != null;
    }
};

/// Opens the three streams, writes each one's type (RFC 9114 §6.2, RFC 9204 §4.2) and the
/// SETTINGS frame (§7.2.4), and tells `quic` how far each reaches.
pub fn start(connection: *Connection, transport: *QuicConnection) Error!void {
    const local = &connection.local;
    assert(!local.started());
    // The peer's transport parameters say how many streams colibri may open (RFC 9000 §4.6).
    assert(transport.peer_parameters != null);
    local.control_id = try open(connection, transport);
    local.encoder_id = try open(connection, transport);
    local.decoder_id = try open(connection, transport);
    // Each buffer is empty and far longer than a stream header and a SETTINGS frame.
    write_header(&local.control, .control);
    write_header(&local.encoder, .qpack_encoder);
    write_header(&local.decoder, .qpack_decoder);
    var writer = local.control.free();
    frame_write.write_settings(&writer, settings_of(connection)) catch unreachable;
    local.control.commit(writer.written());
    log_start(connection, writer.written());
    try supply(connection, transport, local.control_id.?, local.control.end_offset());
    try supply(connection, transport, local.encoder_id.?, local.encoder.end_offset());
    try supply(connection, transport, local.decoder_id.?, local.decoder.end_offset());
}

/// Decision 102: the three streams' types, the SETTINGS frame `settings_frame` holds, and the
/// settings in it (h3-events §3.3, §3.5, §3.1).
fn log_start(connection: *Connection, settings_frame: []const u8) void {
    if (connection.options.qlog == null) return;
    const local = &connection.local;
    connection_qlog.stream_type_set(connection, .local, local.control_id.?, .control);
    connection_qlog.stream_type_set(connection, .local, local.encoder_id.?, .qpack_encoder);
    connection_qlog.stream_type_set(connection, .local, local.decoder_id.?, .qpack_decoder);
    // The frame's header comes first, and the settings are read again from the payload after it.
    var reader = Reader.init(settings_frame);
    const header = frame.read_header(&reader) catch unreachable;
    // The frame was written whole a moment ago, so its payload is there.
    const payload = reader.take(@intCast(header.length)) catch unreachable;
    connection_qlog.frame_event(connection, .created, local.control_id.?, .{ .settings = payload });
    connection_qlog.parameters_set(connection, .local, settings_of(connection));
}

fn open(connection: *Connection, transport: *QuicConnection) Error!u64 {
    const id = quic.Connection.open_stream(transport, .unidirectional) catch
        // RFC 9114 §6.2: "the transport parameters sent by both clients and servers MUST allow
        // the peer to create at least three unidirectional streams". The QUIC table refuses one
        // too when this endpoint's own counts promise the peer every free slot (decision 189).
        return connection.fail(transport, constants.protocol.error_general_protocol);
    // The three go out before any request stream: an insert on the encoder stream then leaves
    // before the field sections that reference it, so fewer of them block (RFC 9204 §2.1.2), and
    // SETTINGS before the first request's response.
    quic.Connection.set_stream_priority(transport, id, constants.policy.local_stream_priority) catch unreachable;
    return id.value;
}

fn write_header(buffer: anytype, kind: stream.Kind) void {
    var writer = buffer.free();
    stream.write_header(&writer, kind) catch unreachable;
    buffer.commit(writer.written());
}

/// The SETTINGS colibri sends (RFC 9114 §7.2.4.1, RFC 9204 §5): the field section size it
/// accepts, its decoder's two QPACK settings where they are not the default, and one reserved
/// setting drawn from the caller's grease value.
fn settings_of(connection: *const Connection) frame.Settings {
    const qpack_settings = connection.options.qpack;
    const n = connection.options.grease % constants.protocol.grease_range;
    return .{
        .max_field_section_size = core.constants.limits.field_section_size_max,
        .qpack_max_table_capacity = if (qpack_settings.max_table_capacity == 0) null else qpack_settings.max_table_capacity,
        .qpack_blocked_streams = if (qpack_settings.blocked_streams == 0) null else qpack_settings.blocked_streams,
        // §7.2.4.1: "Endpoints SHOULD include at least one such setting", and its value "can be
        // any value the implementation selects".
        .reserved = .{ .n = n, .value = n },
    };
}

/// Tells `quic` that stream `id` now reaches `end`, which never ends it: none of the three may
/// close (RFC 9114 §6.2.1, RFC 9204 §4.2).
fn supply(connection: *Connection, transport: *QuicConnection, id: u64, end: u64) Error!void {
    quic.Connection.supply(transport, .{ .value = id }, end, false) catch |failure| switch (failure) {
        // The peer's STOP_SENDING reset it, though §6.2.1 says "the receiver MUST NOT request
        // that the sender close the control stream", and RFC 9204 §4.2 says the same of QPACK's.
        error.NotWritable => return connection.fail(transport, constants.protocol.error_closed_critical_stream),
        // A buffer never holds more than 2^62 bytes over a connection's life.
        error.OffsetTooLarge, error.NotReadable => unreachable,
    };
}

/// Drops the bytes the peer has acknowledged from `buffer` when fewer than `wanted` bytes are
/// free (decision 78).
fn make_space(connection: *Connection, transport: *QuicConnection, buffer: anytype, id: u64, wanted: usize) Error!void {
    if (buffer.free().remaining_len() >= wanted) return;
    // Null means `quic` reads none of the stream again: it was reset, which only a peer's
    // STOP_SENDING does to these three, and §6.2.1 and RFC 9204 §4.2 forbid it.
    const end = quic.Connection.acknowledged_end(transport, .{ .value = id }) orelse
        return connection.fail(transport, constants.protocol.error_closed_critical_stream);
    buffer.drop_acknowledged(end);
}

/// Writes every unsent decoder instruction of the QPACK decoder that fits (RFC 9204 §4.4).
pub fn flush_decoder(connection: *Connection, transport: *QuicConnection) Error!void {
    const local = &connection.local;
    const id = local.decoder_id orelse return;
    if (!connection.decoder.instructions_due()) return;
    const wanted = (connection.decoder.unsent_instruction_count + 1) * constants.protocol.decoder_instruction_len_max;
    try make_space(connection, transport, &local.decoder, id, wanted);
    var writer = local.decoder.free();
    connection.decoder.write_decoder_stream(&writer);
    local.decoder.commit(writer.written());
    if (writer.written().len == 0) return;
    try supply(connection, transport, id, local.decoder.end_offset());
}

/// The encoder stream's free space, cleared for one insert at its largest and cut to the stream's
/// flow-control credit (decision 81). What the QPACK encoder writes into it goes to
/// `commit_encoder`.
pub fn encoder_space(connection: *Connection, transport: *QuicConnection) Error!Writer {
    const local = &connection.local;
    // Before `start`, the encoder uses the static table alone and writes no instruction.
    const id = local.encoder_id orelse return Writer.init(&.{});
    try make_space(connection, transport, &local.encoder, id, insert_len_max);
    // RFC 9204 §2.1.3: "an encoder SHOULD NOT write an instruction unless sufficient stream and
    // connection flow-control credit is available for the entire instruction". The encoder
    // writes an instruction whole or not at all, so a writer no longer than the credit is enough.
    // Null means the peer's STOP_SENDING reset the stream, which RFC 9204 §4.2 forbids.
    const credit = quic.Connection.send_credit(transport, .{ .value = id }) orelse
        return connection.fail(transport, constants.protocol.error_closed_critical_stream);
    const free = local.encoder.free();
    return Writer.init(free.buffer[0..@intCast(@min(free.remaining_len(), credit))]);
}

/// Counts what the QPACK encoder wrote into `encoder_space`'s writer and tells `quic`.
pub fn commit_encoder(connection: *Connection, transport: *QuicConnection, written: []const u8) Error!void {
    if (written.len == 0) return;
    const local = &connection.local;
    local.encoder.commit(written);
    try supply(connection, transport, local.encoder_id.?, local.encoder.end_offset());
}

/// Writes a GOAWAY frame (RFC 9114 §5.2, §7.2.6).
pub fn write_goaway(connection: *Connection, transport: *QuicConnection) connection_module.Connection.SendError!void {
    const local = &connection.local;
    // RFC 9114 §7.2.6: "The GOAWAY frame is always sent on the control stream", which `start`
    // opens.
    const id = local.control_id orelse return error.NotStarted;
    const named = switch (connection.options.role) {
        // §5.2: "The server sends a client-initiated bidirectional stream ID", the first one it
        // has not taken, and refuses every later one.
        .server => StreamId.init(.client, .bidirectional, connection.requests.next_index).value,
        // §5.2: "the client sends a push ID". colibri allowed none (decision 17), so none is
        // processed.
        .client => 0,
    };
    // §5.2: an identifier "MUST NOT be greater than the identifier in any previous frame".
    const value = if (connection.goaway_sent) |previous| @min(previous, named) else named;
    try make_space(connection, transport, &local.control, id, constants.protocol.frame_header_len_max);
    var writer = local.control.free();
    try frame_write.write_single(&writer, constants.protocol.frame_goaway, value);
    local.control.commit(writer.written());
    connection.goaway_sent = value;
    connection_qlog.frame_event(connection, .created, id, .{ .goaway = .{ .id = value, .payload_len = wire.varint.encoded_len_minimal(value) } });
    try supply(connection, transport, id, local.control.end_offset());
}

/// Whether the peer acknowledged the GOAWAY: every byte the control stream holds, the frame
/// among them. RFC 9114 §5.2 has a server send one so that the client learns which requests it
/// did not take, which a close that overtakes the frame would leave unsaid.
pub fn goaway_acknowledged(connection: *const Connection, transport: *QuicConnection) bool {
    if (connection.goaway_sent == null) return false;
    const id = connection.local.control_id orelse return false;
    const control = switch (transport.streams.lookup(.{ .value = id })) {
        .live => |live| live,
        // RFC 9114 §6.2.1: the control stream stays open for the life of the connection.
        .closed, .unopened => return false,
    };
    return control.outgoing.acknowledged_len == control.outgoing.supplied_end;
}

/// The provider `quic`'s send path reads through (decision 79).
pub fn provider(connection: *Connection) StreamProvider {
    return .{ .context = connection, .vtable = &vtable };
}

const vtable: quic.StreamProvider.VTable = .{ .read = read };

fn read(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
    const connection: *Connection = @ptrCast(@alignCast(context));
    const local = &connection.local;
    if (is(local.control_id, stream_id)) return local.control.read(offset, output);
    if (is(local.encoder_id, stream_id)) return local.encoder.read(offset, output);
    if (is(local.decoder_id, stream_id)) return local.decoder.read(offset, output);
    const caller = connection.caller_provider;
    return caller.vtable.read(caller.context, stream_id, offset, output);
}

fn is(held: ?u64, stream_id: u64) bool {
    const id = held orelse return false;
    return id == stream_id;
}
