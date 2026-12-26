//! One h2 connection: the caller's bytes in, at most one event per frame out, and the frames
//! colibri has to send written back into the caller's buffer (decision 39, design §4.1).
//!
//! `receive` consumes at most one whole frame and returns how many bytes it took and at most one
//! event. A count of 0 means one of two things, and `has_pending` tells them apart: the slice
//! holds no whole frame yet, or the replies must be written before more frames are read. The
//! caller loops over `receive` until it returns 0, writes what is pending, and reads more bytes.
//!
//! `write_pending` writes, in order: the client connection preface at a client (RFC 9113 §3.4),
//! colibri's own SETTINGS frame, then the replies `connection_reply.zig` holds, among them the
//! RST_STREAM frames the caller asked for, which the stream table's records hold unsent
//! (decision 113). This file writes nothing else: the response a server sends is the caller's,
//! through the send path.
//!
//! A frame the peer sends that breaks the protocol ends the connection: `receive` returns
//! `error.ConnectionFailed`, a GOAWAY carrying the code is queued, and `failure` holds that code
//! (§5.4.1). A frame that breaks one stream queues a RST_STREAM and returns an event, because the
//! connection goes on (§5.4.2). The two are never confused (invariant 27).
//!
//! The connection places every piece it needs: the settings of both endpoints, the HPACK decoder
//! and encoder, the stream table, the field-block slot, both connection flow-control windows and
//! the reply queues. The caller owns the struct and colibri allocates nothing (decision 35).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const hpack = @import("hpack");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const settings = @import("../settings.zig");
const window = @import("../window.zig");
const message = @import("../message/message.zig");
const streams_table = @import("../stream/streams.zig");
const field_block = @import("../field_block/field_block.zig");
const connection_receive = @import("connection_receive.zig");
const connection_send = @import("connection_send.zig");
const connection_send_window = @import("connection_send_window.zig");
const connection_request = @import("connection_request.zig");
const connection_tls = @import("connection_tls.zig");
const reply = @import("connection_reply.zig");
const connection_altsvc = @import("connection_altsvc.zig");
const connection_event = @import("connection_event.zig");
const connection_send_data = @import("connection_send_data.zig");
const connection_data_release = @import("connection_data_release.zig");
const connection_round_trip = @import("connection_round_trip.zig");
const internal = @import("connection_internal.zig");

const Role = @import("../role.zig").Role;
const Writer = core.Writer;

pub const ShortBy = connection_send.ShortBy;

/// The limit that ended a connection: a peer used a feature more than colibri or its provider
/// allows. Each one ends the connection with ENHANCE_YOUR_CALM (RFC 9113 §10.5), except
/// `key_updates`.
pub const Limit = enum {
    /// More CONTINUATION frames in one field block than `continuation_count_max` (§6.10).
    continuation_frames,
    /// More records in a row that carried no data than `records_without_data_max`.
    records_without_data,
    /// More streams refused with RST_STREAM in one period than `resets_sent_max`.
    resets_sent,
    /// More streams the peer opened and reset in one period than `peer_resets_max`: Rapid Reset,
    /// CVE-2023-44487.
    peer_resets,
    /// More KeyUpdates in a row than the provider reads. The provider's alert ends the connection,
    /// and no GOAWAY follows it (RFC 9846 §6).
    key_updates,
};

pub const PseudoIndexing = connection_request.PseudoIndexing;

/// The events `receive` returns, in `connection_event.zig`.
pub const Trailers = connection_event.Trailers;
pub const PeerGoaway = connection_event.PeerGoaway;
pub const Event = connection_event.Event;

/// One connection, in storage the caller places (decision 35).
pub const Connection = struct {
    /// Which endpoint colibri is (RFC 9113 §5.1.1, §8.3).
    role: Role,
    /// The settings colibri advertised, in force from the start for everything but the peer's
    /// view of them.
    local: settings.Values,
    /// The settings the peer advertised, applied as its SETTINGS frames arrive (§6.5.3).
    peer: settings.Values,
    /// The SETTINGS frames colibri sent and has not seen acknowledged (§6.5.3).
    pending: settings.Pending,
    /// Bytes of the client connection preface colibri has read, at a server (§3.4).
    preface_read_len: u32,
    /// Whether the client connection preface has been written, at a client (§3.4).
    preface_written: bool,
    /// Whether colibri's own SETTINGS frame has been written (§3.4).
    settings_written: bool,
    /// Whether a frame has been read from the peer. The first one must be SETTINGS (§3.4).
    first_frame_read: bool,
    /// The code of the GOAWAY colibri queued once the peer broke the protocol, or null (§5.4.1).
    failure: ?u32,
    /// The limit that ended the connection: with ENHANCE_YOUR_CALM in `failure` (§10.5), or with
    /// the provider's alert for `key_updates`.
    failure_limit: ?Limit,
    /// The decoder of the field blocks the peer sends, with colibri's own table limit (§4.3).
    decoder: hpack.Decoder,
    /// The encoder of the field blocks colibri sends, under the peer's table limit (§4.3).
    encoder: hpack.Encoder,
    /// The streams of this connection (§5.1, decision 14).
    streams: streams_table.Streams,
    /// The one field block being reassembled (invariant 14, decision 40).
    block: field_block.FieldBlock,
    /// The space the peer gave colibri for DATA on the connection (§6.9.1).
    send_window: window.Window,
    /// The space colibri gave the peer for DATA on the connection (§6.9.1).
    receive_window: window.Receiver,
    /// The connection's round trip, which the growth of its receive windows reads (decision 179).
    round_trip: connection_round_trip.RoundTrip,
    /// The frames colibri has to send to the peer (`connection_reply.zig`).
    replies: reply.Replies,
    /// Whether a stream that holds its credit keeps a WINDOW_UPDATE back, because the reply queue
    /// had no space when the caller released it (`connection_data_release.zig`).
    stream_credit_waiting: bool,
    /// Whether the section of the field block in progress is dropped once it is decoded: the
    /// stream it belongs to was refused, reset or never opened (`connection_headers.zig`).
    block_discarded: bool,
    /// The TLS provider this connection runs over, or null for the cleartext prior-knowledge
    /// endpoint of §3.3 (decision 44, `connection_tls.zig`).
    provider: ?tls_provider.Provider,
    /// Records in a row that carried no application data, counted by `connection_tls.zig`. A
    /// peer chooses how many it sends, so the run is bounded (`records_without_data_max`).
    records_without_data: u32,
    /// Whether the provider may have the alert of a failure to send (RFC 9846 §6), which `encrypt`
    /// asks `handshake_write` for once. Only a failure sets it, so `encrypt` calls the vtable once
    /// for the common record. The answer to a KeyUpdate is the provider's (RFC 9846 §4.7.3).
    alert_unsent: bool,
    /// Whether the record layer failed: a record did not open or seal, or an error alert arrived
    /// (RFC 9846 §6). No record is read and no frame goes out after it, and `encrypt` writes only
    /// the alert the provider has to send (`connection_tls.zig`).
    tls_failed: bool,
    /// Most RST_STREAM frames colibri sends in one `rst_stream_rate_period_ns`, after which the
    /// connection ends with ENHANCE_YOUR_CALM (§10.5). `init` sets `rst_stream_rate_max`, and a
    /// server sets its own after `init` (decision 110 as amended).
    resets_sent_max: u32,
    /// Most streams the peer opens and then resets in one `peer_reset_rate_period_ns`, after
    /// which the connection ends with ENHANCE_YOUR_CALM (§10.5). `init` sets
    /// `peer_reset_rate_max`, and a server sets its own after `init` (decision 110 as amended).
    peer_resets_max: u32,
    /// RST_STREAM frames colibri has sent since `rst_stream_period_start_ns` (§10.5).
    rst_stream_sent: u32,
    /// The instant the current RST_STREAM rate period began.
    rst_stream_period_start_ns: u64,
    /// Streams the peer opened and then reset since `peer_reset_period_start_ns` (§10.5,
    /// decision 110).
    peer_resets: u32,
    /// The instant the current period of the peer's resets began.
    peer_reset_period_start_ns: u64,
    /// The shortest DATA frame colibri sends when a window, not the payload, decides its length,
    /// or 0 for none: below it the frame waits (§10.5, decision 110). A server sets it after
    /// `init`.
    data_frame_len_min: u32,
    /// Whether the peer has sent a WINDOW_UPDATE whose increment is below `data_frame_len_min`,
    /// from which on the floor applies (decision 110 as amended).
    tiny_update_read: bool,

    // The types of the connection's calls, each in the file that holds its call (decision 158
    // rulings 6 and 8). The events `receive` returns are in `connection_event.zig`.
    pub const AltSvc = connection_event.AltSvc;
    pub const Data = connection_event.Data;
    /// What `write_data` sent and wrote (`connection_send.zig`).
    pub const DataWritten = connection_send.DataWritten;
    pub const Request = connection_event.Request;
    /// Why a request the caller asked for did not go out (`connection_request.zig`).
    pub const RequestError = connection_request.Error;
    pub const RequestIndexing = connection_request.Indexing;
    /// The pseudo-header fields of a request a client sends, which `write_request` writes
    /// (`connection_request.zig`, decision 158 ruling 7).
    pub const RequestHead = connection_request.Request;
    pub const Response = connection_event.Response;
    /// Why a send the caller asked for did not happen (`connection_send.zig`).
    pub const SendError = connection_send.Error;
    /// What `write_request` opened and wrote (`connection_request.zig`).
    pub const Sent = connection_request.Sent;
    pub const StreamReset = connection_event.StreamReset;
    /// Why `receive` stopped. The peer broke the protocol, the connection is closing, and
    /// `failure` names the code of the GOAWAY now queued (RFC 9113 §5.4.1). The caller writes
    /// what is pending and closes the transport.
    pub const Error = error{ConnectionFailed};
    pub const Received = connection_event.Received;

    // The calls of a connection over TLS, which `connection_tls.zig` holds (decision 158 ruling
    // 8).
    pub const AttachError = connection_tls.AttachError;
    pub const RecordError = connection_tls.RecordError;
    pub const close_notify = connection_tls.close_notify;
    pub const decrypt = connection_tls.decrypt;
    pub const encrypt = connection_tls.encrypt;
    pub const encrypt_parts = connection_tls.encrypt_parts;
    pub const writable_len = connection_tls.writable_len;

    /// What a connection is built from, as h11's and h3's `Options` hold it (decision 158 ruling
    /// 10). Every value is the caller's.
    pub const Options = struct {
        /// The end of the connection this side is: the two roles differ in preface, stream
        /// parity and settings (RFC 9113 §3.4, §5.1.1, §6.5.2). A server is the default
        /// (decision 158 ruling 16).
        role: Role = .server,
    };

    /// Makes a connection for an endpoint in `options.role`, with nothing read and nothing
    /// written. The caller writes the preface with `write_pending` before it reads the peer's.
    pub fn init(connection: *Connection, options: Options) void {
        const role = options.role;
        connection.role = role;
        connection.local = settings.advertised(role);
        connection.peer = settings.initial;
        connection.pending.init();
        connection.preface_read_len = 0;
        connection.preface_written = false;
        connection.settings_written = false;
        connection.first_frame_read = false;
        connection.failure = null;
        connection.failure_limit = null;
        connection.decoder.init(connection.local.header_table_size);
        connection.encoder.init(connection.peer.header_table_size, .when_shorter);
        connection.streams.init(role);
        connection.block.init();
        // RFC 9113 §6.9.2: the connection's flow-control window starts at the initial value and
        // SETTINGS_INITIAL_WINDOW_SIZE never changes it; only stream windows move with it.
        connection.send_window = window.Window.init(constants.protocol.initial_window_size_initial);
        connection.receive_window = window.Receiver.init(constants.protocol.initial_window_size_initial);
        connection.round_trip = .{};
        connection.replies.init();
        // RFC 9113 §6.9.2: SETTINGS do not change the connection window, so a WINDOW_UPDATE that
        // `write_pending` writes after colibri's SETTINGS opens it (decision 179 as amended).
        connection.replies.add_connection_increment(connection.receive_window.widen(constants.policy.window_connection_opened));
        connection.stream_credit_waiting = false;
        connection.block_discarded = false;
        connection.provider = null;
        connection.records_without_data = 0;
        connection.alert_unsent = false;
        connection.tls_failed = false;
        connection.resets_sent_max = constants.policy.rst_stream_rate_max;
        connection.peer_resets_max = constants.policy.peer_reset_rate_max;
        connection.rst_stream_sent = 0;
        connection.rst_stream_period_start_ns = 0;
        connection.peer_resets = 0;
        connection.peer_reset_period_start_ns = 0;
        connection.data_frame_len_min = 0;
        connection.tiny_update_read = false;
        assert(!connection.has_failed());
        assert(connection.streams.len() == 0);
    }

    /// Consumes at most one whole frame of `input` and returns what it meant. See the header for
    /// what a count of 0 means.
    pub fn receive(connection: *Connection, input: []const u8, now_ns: u64) Error!Received {
        return connection_receive.receive(connection, input, now_ns);
    }

    /// Writes the response for `stream_id` into `output`: see `connection_send.zig`.
    pub fn write_response(
        connection: *Connection,
        output: []u8,
        stream_id: u32,
        status: u16,
        fields: []const hpack.Field,
        end_stream: bool,
    ) SendError!usize {
        connection.assert_preface_written();
        return connection_send.write_response(connection, output, stream_id, status, fields, end_stream);
    }

    /// Attaches the TLS provider h2 runs over, after checking everything RFC 9113 §3.2 and §9.2
    /// require of the connection (decision 44).
    pub fn attach_tls(connection: *Connection, provider: tls_provider.Provider) AttachError!void {
        return connection_tls.attach(connection, provider);
    }

    /// Opens a stream and writes `request` on it as HEADERS and the CONTINUATION frames its field
    /// section needs (RFC 9113 §8.1, §8.3.1). A client's call. The head passes by pointer, because
    /// it holds four slices (decision 158 ruling 1).
    pub fn write_request(
        connection: *Connection,
        output: []u8,
        request: *const RequestHead,
        fields: []const hpack.Field,
        indexing: []const connection_request.Indexing,
        end_stream: bool,
    ) connection_request.Error!Sent {
        connection.assert_preface_written();
        return connection_request.write_request(connection, output, request.*, fields, indexing, end_stream);
    }

    /// Writes as much of `payload` as the windows and the space allow: see `connection_send.zig`.
    pub fn write_data(
        connection: *Connection,
        output: []u8,
        stream_id: u32,
        payload: []const u8,
        end_stream: bool,
    ) SendError!connection_send.DataWritten {
        connection.assert_preface_written();
        return connection_send.write_data(connection, output, stream_id, payload, end_stream);
    }

    /// Writes into `header` the header of the DATA frame that carries the next `consumed` bytes
    /// of a payload `payload_len` long, which the caller sends after it from its own memory
    /// (decision 138): see `connection_send_data.zig`.
    pub fn write_data_header(
        connection: *Connection,
        header: *[constants.protocol.frame_header_len]u8,
        space_len: usize,
        stream_id: u32,
        payload_len: usize,
        end_stream: bool,
    ) SendError!DataWritten {
        connection.assert_preface_written();
        return connection_send_data.write_data_header(connection, header, space_len, stream_id, payload_len, end_stream);
    }

    /// The bytes of `payload_len` that `write_data` sends now on `stream_id` into a buffer of
    /// `space_len` bytes: what both flow-control windows (RFC 9113 §6.9.1), the largest frame
    /// (§4.2) and the floor of decision 110 allow. 0 for a stream that takes no DATA frame now.
    /// A server's endpoint asks it to say when a response takes more (decision 119).
    pub fn sendable_len(connection: *Connection, stream_id: u32, space_len: usize, payload_len: usize) usize {
        return connection_send_window.sendable_len(connection, stream_id, space_len, payload_len);
    }

    /// Writes a trailer section on `stream_id`, which ends colibri's side of the stream (RFC 9113
    /// §8.1): see `connection_send.zig`.
    pub fn write_trailers(connection: *Connection, output: []u8, stream_id: u32, fields: []const hpack.Field) SendError!usize {
        connection.assert_preface_written();
        return connection_send.write_trailers(connection, output, stream_id, fields);
    }

    /// Writes an ALTSVC frame advertising `value` for the origin of `stream_id`'s request (RFC
    /// 7838 §4): see `connection_altsvc.zig`. A server's call.
    pub fn write_alt_svc(connection: *Connection, output: []u8, stream_id: u32, value: []const u8) SendError!usize {
        connection.assert_preface_written();
        return connection_altsvc.write_alt_svc(connection, output, stream_id, value);
    }

    /// RFC 9113 §3.4: the preface is the first thing an endpoint sends, and the server's SETTINGS
    /// "MUST be the first frame the server sends", so the caller has `write_pending` write it
    /// before it writes any frame of its own. A connection whose record layer failed writes
    /// nothing, so the call that follows fails without writing.
    fn assert_preface_written(connection: *const Connection) void {
        assert(connection.preface_done() or connection.tls_failed);
    }

    /// Lowers the streams the peer may have open at once to `max`, which colibri's SETTINGS
    /// advertise as SETTINGS_MAX_CONCURRENT_STREAMS (RFC 9113 §6.5.2) and which it enforces from
    /// the first stream (§5.1.2). A server's call, before the preface is written.
    pub fn limit_peer_streams(connection: *Connection, max: u32) void {
        assert(connection.role == .server and !connection.settings_written);
        assert(max > 0 and max <= constants.limits.concurrent_streams_max);
        connection.local.max_concurrent_streams = max;
        connection.streams.peer_active_max = max;
    }

    /// Gives back `len` bytes of the receive credit of a stream opened with `hold_credit`, once
    /// the caller has used them (RFC 9113 §6.9.1): see `connection_data_release.zig`. It does
    /// nothing on a closed stream (§5.1).
    pub fn release_stream(connection: *Connection, stream_id: u32, len: u32) void {
        connection_data_release.release_stream(connection, stream_id, len);
    }

    /// Widens the receive window of `stream_id` to `len` bytes, up to `window_grown_max` and to the
    /// stream's content-length, so the peer sends that much of the stream at once (decision 179 as
    /// amended): see `connection_data_release.zig`. It does nothing on a stream the peer can send no
    /// more on.
    pub fn widen_stream_window(connection: *Connection, stream_id: u32, len: u64) void {
        connection_data_release.widen_stream(connection, stream_id, len);
    }

    /// Queues a RST_STREAM for `stream_id` (RFC 9113 §6.4), which `write_pending` writes:
    /// see `connection_send.zig`. It needs no space, so a caller may reset every stream it holds
    /// between two writes.
    pub fn reset_stream(connection: *Connection, stream_id: u32, error_code: u32) SendError!void {
        return connection_send.reset(connection, stream_id, error_code);
    }

    /// Queues the GOAWAY of a graceful shutdown (RFC 9113 §6.8): see `connection_send.zig`.
    pub fn shutdown(connection: *Connection, error_code: u32) void {
        connection_send.shutdown(connection, error_code);
    }

    /// Writes the preface colibri has to send and the frames it has queued into `output`, and
    /// returns the bytes written. Frames that do not fit stay queued for the next call.
    pub fn write_pending(connection: *Connection, output: []u8, now_ns: u64) usize {
        // RFC 9846 §6: after the record layer failed, no frame goes out.
        if (connection.tls_failed) return 0;
        var writer = Writer.init(output);
        internal.write_preface(connection, &writer, now_ns);
        const preface_len = writer.written().len;
        return preface_len + connection.write_replies(output[preface_len..]);
    }

    /// Writes the frames colibri has queued into `output` once its preface is out, and returns the
    /// bytes written. A caller writes them before a frame of its own, so a full queue, which
    /// stops the reading, empties whenever the caller writes (decision 39 as amended).
    pub fn write_replies(connection: *Connection, output: []u8) usize {
        // RFC 9113 §3.4: no frame goes ahead of the preface. RFC 9846 §6: after the record layer
        // failed, no frame goes out.
        if (!connection.preface_done() or connection.tls_failed) return 0;
        const written = connection.replies.write(&connection.streams, output);
        if (!connection.stream_credit_waiting) return written;
        // The first write made space for the credit a full queue kept back.
        connection_data_release.queue_waiting(connection);
        return written + connection.replies.write(&connection.streams, output[written..]);
    }

    /// Whether anything is waiting to be written. Nothing is once the record layer failed.
    pub fn has_pending(connection: *const Connection) bool {
        if (connection.tls_failed) return false;
        return !connection.preface_done() or !connection.replies.is_empty() or
            connection.streams.unsent_reset_count > 0 or connection.stream_credit_waiting;
    }

    /// Whether a WINDOW_UPDATE is due that colibri has not written (RFC 9113 §6.9).
    pub fn window_update_due(connection: *const Connection) bool {
        return connection.replies.window_update_due() or connection.stream_credit_waiting;
    }

    /// Whether the peer broke the protocol and the connection is closing (RFC 9113 §5.4.1), or
    /// its record layer failed (RFC 9846 §6).
    pub fn has_failed(connection: *const Connection) bool {
        return connection.failure != null or connection.tls_failed;
    }

    /// The field section of the latest `request`, `response` or `trailers` event, valid until the
    /// next call to `receive`.
    pub fn field_section(connection: *const Connection) *const http.FieldSection {
        return &connection.block.section;
    }

    /// Ends the connection with `code`: queues the GOAWAY of RFC 9113 §6.8, drops a field block in
    /// progress, and gives `receive` its error. The first failure stands.
    pub fn fail(connection: *Connection, code: u32) Error {
        if (connection.failure == null) {
            connection.failure = code;
            const last_stream_id = connection.streams.last_peer_stream_id();
            connection.streams.record_goaway_sent(last_stream_id);
            connection.replies.set_goaway(.{ .last_stream_id = last_stream_id, .error_code = code });
            if (connection.block.is_in_progress()) connection.block.abandon();
        }
        assert(connection.has_failed());
        // RFC 9113 §5.4.1: a connection error ends the connection, after the GOAWAY says why.
        return error.ConnectionFailed;
    }

    /// The instant the peer's acknowledgment of colibri's oldest SETTINGS frame it has not
    /// acknowledged is overdue, or null (RFC 9113 §6.5.3). colibri reads no clock, so the caller
    /// ends the connection with SETTINGS_TIMEOUT once its instant has passed it.
    pub fn settings_deadline_ns(connection: *const Connection) ?u64 {
        return connection.pending.deadline_ns();
    }

    /// Whether colibri has written its preface: the client's 24 bytes and the SETTINGS frame of
    /// RFC 9113 §3.4.
    pub fn preface_done(connection: *const Connection) bool {
        return connection.settings_written and (connection.role == .server or connection.preface_written);
    }
};

test "decision 115: the connection's public functions are the calls a caller outside the module makes" {
    try core.public_names.expect(Connection, &.{
        // Design §8 step 21b.4 adds `sendable_len` (decision 119), step 17c adds
        // `write_data_header` (decision 138), and step 39 adds `release_stream` (decision 153).
        // Decision 158 folds the namespaces `connection` and `connection_tls` into the type, and
        // its ruling 10 adds `Options`. Decision 179 as amended adds `widen_stream_window`.
        "AltSvc",        "Data",                 "DataWritten",    "Request",             "RequestError", "RequestIndexing",
        "RequestHead",   "Response",             "SendError",      "Sent",                "StreamReset",  "Error",
        "Received",      "AttachError",          "RecordError",    "close_notify",        "decrypt",      "encrypt",
        "encrypt_parts", "writable_len",         "Options",        "init",                "receive",      "write_response",
        "attach_tls",    "write_request",        "write_data",     "write_data_header",   "sendable_len", "write_trailers",
        "write_alt_svc", "limit_peer_streams",   "release_stream", "widen_stream_window", "reset_stream", "shutdown",
        "write_pending", "write_replies",        "has_pending",    "window_update_due",   "has_failed",   "field_section",
        "fail",          "settings_deadline_ns", "preface_done",
    });
}

test "decision 158 ruling 16: a connection's options name the server role by default" {
    const options: Connection.Options = .{};
    try std.testing.expectEqual(Role.server, options.role);
}

test {
    _ = @import("connection_test.zig");
    _ = @import("connection_internal.zig");
    _ = @import("connection_send_data.zig");
    _ = connection_data_release;
}
