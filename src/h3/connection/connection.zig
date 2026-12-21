//! One h3 connection over one QUIC connection (RFC 9114). Part of design §8 step 12.
//!
//! The caller owns both connections and every buffer (decision 35). It gives `quic` each datagram
//! as it always does, then calls `receive` until it returns null. Each call returns at most one
//! event, as h2's does (decision 39): a request or a response with its field section, content, a
//! trailer section, the end of a message, a stream the peer reset or colibri refused, the peer's
//! SETTINGS, or a GOAWAY.
//!
//! Who keeps which bytes is decision 79:
//! - The control stream and QPACK's encoder and decoder streams are h3's. It keeps each in a
//!   `SendBuffer` until the peer acknowledges it (decision 78).
//! - A request stream's bytes are the caller's. `write_request`, `write_response`,
//!   `write_trailers` and `write_data_header` write frames into the caller's buffer, and the caller
//!   keeps them with the content it sends and tells `quic` how far the stream reaches.
//! - `provider` wraps the caller's stream provider, so `quic` reads h3's three streams from h3 and
//!   every other stream from the caller.
//!
//! A frame read from the peer is copied out of `quic`'s receive pool and taken only once it is
//! used (decision 80). A field section blocked on the QPACK dynamic table stays in the pool.
//!
//! A peer that breaks a rule of the whole connection ends it: `receive` returns
//! `error.ConnectionFailed`, `failure` holds the code, and `quic` has to send the peer a
//! CONNECTION_CLOSE carrying it (RFC 9114 §8). A rule broken on one stream refuses that stream only
//! (§4.1.2).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const qpack = @import("qpack");
const quic = @import("quic");
const constants = @import("../constants.zig");
const frame = @import("../frame.zig");
const stream = @import("../stream.zig");
const message = @import("../message/message.zig");
const connection_local = @import("connection_local.zig");
const connection_peer = @import("connection_peer.zig");
const connection_request = @import("connection_request.zig");
const connection_request_data = @import("connection_request_data.zig");
const connection_request_deadline = @import("connection_request_deadline.zig");
const connection_send = @import("connection_send.zig");
const connection_qlog = @import("connection_qlog.zig");

const Writer = core.Writer;
const FieldSection = http.FieldSection;
const StreamProvider = quic.StreamProvider;
const QuicConnection = quic.Connection;

pub const Role = stream.Role;

pub const Connection = struct {
    options: Options,
    /// The peer's SETTINGS once they arrived. Until then every setting has its default (RFC 9114
    /// §7.2.4.2).
    peer_settings: ?frame.Settings,
    encoder: qpack.Encoder,
    decoder: qpack.Decoder,
    /// colibri's three streams and their bytes (decision 79).
    local: connection_local.Local,
    /// The peer's unidirectional streams and its control stream's state.
    peer: connection_peer.Peer,
    /// The request streams and what each has read.
    requests: connection_request.Requests,
    /// The GOAWAY identifiers sent and received, each only ever lower than the last (§5.2).
    goaway_sent: ?u64,
    goaway_received: ?u64,
    /// The largest push ID a client allowed, at a server (§7.2.7). colibri never pushes.
    max_push_id: ?u64,
    /// The code the connection closed with, once it failed.
    failure: ?u64,
    /// How many errors the connection has sent in place of H3_NO_ERROR, which decides when one is
    /// a reserved code (§8.1).
    no_error_count: u64,
    /// The caller's stream provider, which `provider` wraps.
    caller_provider: StreamProvider,
    /// Where a frame is copied out of `quic` before it is read (decision 80), and where a field
    /// section is encoded before its frame header goes in front of it.
    scratch: [constants.limits.scratch_len]u8,
    /// The strings a decoded field section's Huffman coded lines decode into.
    strings: [core.constants.limits.field_section_size_max]u8,
    /// The last field section `receive` decoded.
    section: FieldSection,
    /// The instant of the call in progress, which each call that writes or reads a frame takes
    /// (decision 102 as amended). Only the qlog events it writes read it.
    now_ns: u64,

    pub const Data = struct {
        stream_id: u64,
        octets: []const u8,
    };

    pub const Ended = struct {
        stream_id: u64,
        error_code: u64,
    };

    /// Why `receive` stopped: the peer broke a rule of the whole connection, `failure` names the
    /// code, and `quic` has to send the peer a CONNECTION_CLOSE carrying it (RFC 9114 §8).
    pub const Error = error{ConnectionFailed};

    /// What the peer sent, one at a time.
    pub const Event = union(enum) {
        /// The peer's SETTINGS frame arrived (RFC 9114 §7.2.4). `peer_settings` holds it.
        settings,
        /// A request's header section, at a server (RFC 9114 §4.1). `field_section` holds its lines
        /// until the next call.
        request: Request,
        /// A response's header section, at a client: an interim one, or the final one (§4.1).
        response: Response,
        /// Content (§4.1, §7.2.1), written to the front of the buffer `receive` was given.
        data: Data,
        /// Content of a stream opened with `hold_data`: `len` bytes arrived and are unread in
        /// `quic`, and none was copied. `peek_data` copies them into the caller's memory. The
        /// stream reports nothing more, and the peer gets no credit for them (RFC 9000 §4.1), until
        /// `release_data` takes them.
        data_available: struct { stream_id: u64, len: u64 },
        /// A trailer section (§4.1). `field_section` holds its lines until the next call.
        trailers: u64,
        /// The peer ended the stream after a whole message (§4.1).
        end: u64,
        /// The peer reset the stream (RFC 9000 §19.4), which cancels its message (§4.1.1).
        reset: Ended,
        /// colibri found the message malformed or incomplete and refused the stream: it reset its
        /// side and asked the peer to stop sending (§4.1.1, §4.1.2).
        refused: Ended,
        /// The peer's GOAWAY: the stream or push ID from which nothing is processed (§5.2).
        goaway: u64,
    };

    /// A request stream that waits for its head, and since when
    /// (`connection_request_deadline.zig`).
    pub const HeadWait = connection_request_deadline.HeadWait;

    /// What a connection is built from. Every value is the caller's.
    pub const Options = struct {
        /// The end of the connection this side is. A server is the default (decision 158 ruling
        /// 16).
        role: Role = .server,
        /// The settings colibri's QPACK decoder advertises (RFC 9204 §5), both zero by default,
        /// which keeps the peer's encoder to the static table.
        qpack: qpack.Decoder.Settings = .{},
        /// When colibri's QPACK encoder Huffman codes a string (RFC 9204 §4.1.2).
        huffman: qpack.Encoder.HuffmanUse = .when_shorter,
        /// The value RFC 9114 §7.2.4.1's reserved setting and §8.1's reserved error codes are drawn
        /// from. colibri reads no randomness (invariant 5), so the caller supplies it, and a seed
        /// replays (design §6.5).
        grease: u64 = 0,
        /// The log the connection writes its HTTP/3 events into (decision 102), whose header names
        /// the HTTP/3 event schema. Passing the log the QUIC connection writes keeps both in one
        /// trace (h3-events §1.1). Null, the default, logs nothing.
        qlog: ?*connection_qlog.Log = null,
    };

    pub const Request = struct {
        stream_id: u64,
        request: message.Request,
        /// The stream ended with the head (§4.1), so no `end` event follows for it, and the request
        /// is whole: it has no content and no trailer section.
        end: bool,
    };

    pub const Response = struct {
        stream_id: u64,
        response: message.Response,
    };

    pub const SendError = connection_send.Error;

    /// The request that `write_request` writes (decision 158 ruling 9), as h2's `RequestHead`
    /// holds its choices.
    pub const RequestHead = connection_send.RequestHead;

    pub fn init(connection: *Connection, options: Options) void {
        connection.options = options;
        connection.peer_settings = null;
        connection.encoder.init(options.huffman);
        connection.decoder.init(options.qpack);
        connection.local.init();
        connection.peer.init();
        connection.requests.init();
        connection.goaway_sent = null;
        connection.goaway_received = null;
        connection.max_push_id = null;
        connection.failure = null;
        connection.no_error_count = 0;
        connection.caller_provider = StreamProvider.none();
        connection.section.init();
        connection.now_ns = 0;
    }

    /// Opens colibri's control stream and QPACK streams and writes the SETTINGS frame (RFC 9114
    /// §6.2.1, §7.2.4.2, RFC 9204 §4.2). The caller calls it once, as soon as `quic` may open
    /// streams: §7.2.4.2 says settings "MUST be sent as soon as the transport is ready".
    pub fn start(connection: *Connection, transport: *QuicConnection, now_ns: u64) Error!void {
        connection.now_ns = now_ns;
        return connection_local.start(connection, transport);
    }

    /// The stream provider to hand `quic`'s send path: h3's three streams come from h3, and every
    /// other stream from `caller` (decision 79).
    pub fn provider(connection: *Connection, caller: StreamProvider) StreamProvider {
        connection.caller_provider = caller;
        return connection_local.provider(connection);
    }

    /// Reads what the peer sent and returns at most one event, or null when nothing more can be
    /// read now. Content goes into the front of `body`. Before it returns null it writes the
    /// unsent QPACK decoder instructions.
    pub fn receive(connection: *Connection, transport: *QuicConnection, body: []u8, now_ns: u64) Error!?Event {
        // RFC 9000 §10.2: a connection that is closing reads nothing more from its peer.
        if (connection.failure != null) return error.ConnectionFailed;
        assert(body.len > 0);
        connection.now_ns = now_ns;
        try connection_peer.accept(connection, transport);
        if (try connection_peer.step(connection, transport)) |event| return event;
        try connection_request.accept(connection, transport);
        if (try connection_request.step(connection, transport, body)) |event| return event;
        try connection_local.flush_decoder(connection, transport);
        return null;
    }

    /// The field section of the last `request`, `response` or `trailers` event.
    pub fn field_section(connection: *const Connection) *const FieldSection {
        return &connection.section;
    }

    /// Opens a request stream and writes a HEADERS frame carrying `head.section` into `output`,
    /// at a client (RFC 9114 §4.1). The caller keeps the bytes as the stream's first, and returns
    /// the stream's ID to `quic`'s `supply`.
    pub fn write_request(
        connection: *Connection,
        transport: *QuicConnection,
        head: *const RequestHead,
        output: *Writer,
        now_ns: u64,
    ) SendError!u64 {
        connection.now_ns = now_ns;
        return connection_send.write_request(connection, transport, head, output);
    }

    /// Writes a HEADERS frame carrying a response on `stream_id` into `output`, at a server
    /// (RFC 9114 §4.1): an interim one, or the final one.
    pub fn write_response(
        connection: *Connection,
        transport: *QuicConnection,
        stream_id: u64,
        section: *const FieldSection,
        indexing: []const qpack.Encoder.Indexing,
        output: *Writer,
        now_ns: u64,
    ) SendError!void {
        connection.now_ns = now_ns;
        return connection_send.write_response(connection, transport, stream_id, section, indexing, output);
    }

    /// Writes a HEADERS frame carrying a trailer section on `stream_id` into `output` (§4.1).
    pub fn write_trailers(
        connection: *Connection,
        transport: *QuicConnection,
        stream_id: u64,
        section: *const FieldSection,
        output: *Writer,
        now_ns: u64,
    ) SendError!void {
        connection.now_ns = now_ns;
        return connection_send.write_trailers(connection, transport, stream_id, section, output);
    }

    /// Writes the header of a DATA frame of `len` bytes on `stream_id` into `output` (RFC 9114
    /// §7.2.1). The caller writes the content after it.
    pub fn write_data_header(connection: *Connection, stream_id: u64, len: u64, output: *Writer, now_ns: u64) SendError!void {
        connection.now_ns = now_ns;
        return connection_send.write_data_header(connection, stream_id, len, output);
    }

    /// Copies the content the last `data_available` event on `stream_id` reported into `output`,
    /// as much as it holds, and returns the bytes copied: the one copy of a held stream's content
    /// (decision 153 ruling 12). The bytes stay in `quic` until `release_data`. It copies none on
    /// a stream reset, refused or closed since the event.
    pub fn peek_data(connection: *Connection, transport: *QuicConnection, stream_id: u64, output: []u8) usize {
        return connection_request_data.peek_data(connection, transport, stream_id, output);
    }

    /// Takes the first `len` bytes of the content the last `data_available` event on `stream_id`
    /// reported, at most all of them, which gives the peer credit for them (RFC 9000 §4.1). The
    /// stream then reads on. It does nothing on a stream reset, refused or closed since the event.
    pub fn release_data(connection: *Connection, transport: *QuicConnection, stream_id: u64, len: u64) void {
        connection_request_data.release_data(connection, transport, stream_id, len);
    }

    /// Cancels the message on `stream_id` (§4.1.1): resets colibri's side and asks the peer to
    /// stop sending, both with `error_code`.
    pub fn cancel(connection: *Connection, transport: *QuicConnection, stream_id: u64, error_code: u64) void {
        connection_request.cancel(connection, transport, stream_id, error_code);
    }

    /// The request stream that has waited longest for its head, at a server, and since when, or
    /// null when none waits (decision 110 as amended).
    pub fn oldest_head_wait(connection: *Connection) ?connection_request_deadline.HeadWait {
        return connection_request_deadline.oldest_head_wait(connection);
    }

    /// Moves each head's wait past the span from `from_ns` to `to_ns`, in which the server held
    /// credit its client needed, so the span counts against no head (decision 110 as amended).
    pub fn delay_head_waits(connection: *Connection, from_ns: u64, to_ns: u64) void {
        connection_request_deadline.delay_head_waits(connection, from_ns, to_ns);
    }

    /// Reads no more of the request on `stream_id` and asks the peer to stop sending it, with
    /// `error_code`, leaving colibri's side of the stream open for a response (§4.1).
    pub fn stop_reading(connection: *Connection, transport: *QuicConnection, stream_id: u64, error_code: u64) void {
        connection_request_deadline.stop_reading(connection, transport, stream_id, error_code);
    }

    /// Starts a graceful shutdown with a GOAWAY frame (§5.2). A server names the first request
    /// stream it has not taken, and refuses every later one; a client names push ID 0, having
    /// allowed none.
    pub fn shutdown(connection: *Connection, transport: *QuicConnection, now_ns: u64) SendError!void {
        connection.now_ns = now_ns;
        return connection_local.write_goaway(connection, transport);
    }

    /// Whether the peer acknowledged colibri's GOAWAY, with every byte of the control stream
    /// before it. False until a GOAWAY went out.
    pub fn goaway_acknowledged(connection: *const Connection, transport: *QuicConnection) bool {
        return connection_local.goaway_acknowledged(connection, transport);
    }

    /// Ends the connection with `code` (RFC 9114 §8): `quic` has to send the peer an application
    /// CONNECTION_CLOSE, and every later `receive` fails.
    pub fn fail(connection: *Connection, transport: *QuicConnection, code: u64) Error {
        if (connection.failure == null) connection.failure = code;
        quic.Connection.initiate_close(transport, .{ .layer = .application, .error_code = code, .frame_type = null, .reason = "" });
        // RFC 9114 §8: a connection error closes the connection, with `code` as its reason.
        return error.ConnectionFailed;
    }

    /// The code to send where RFC 9114 would have H3_NO_ERROR: every `grease_error_one_in`th time
    /// a reserved code instead (§8.1).
    pub fn no_error_code(connection: *Connection) u64 {
        connection.no_error_count += 1;
        if (connection.no_error_count % constants.policy.grease_error_one_in != 0) return constants.protocol.error_no_error;
        const n = (connection.options.grease +% connection.no_error_count) % constants.protocol.grease_range;
        const code = constants.protocol.reserved_base + constants.protocol.reserved_step * n;
        assert(constants.protocol.is_reserved(code));
        return code;
    }
};

/// The QUIC role that matches colibri's.
pub fn initiator(connection: *const Connection) quic.stream.Initiator {
    return switch (connection.options.role) {
        .client => .client,
        .server => .server,
    };
}

test "decision 115: the connection's public functions are the calls a caller outside the module makes" {
    try core.public_names.expect(Connection, &.{
        // Design §8 step 39 adds `peek_data` and `release_data` (decision 153). Decision 158 folds
        // the namespace `connection` into the type, and 45j adds `RequestHead`.
        "Data",          "Ended",               "Error",            "Event",             "HeadWait",
        "Options",       "Request",             "Response",         "SendError",         "RequestHead",
        "init",          "start",               "provider",         "receive",           "field_section",
        "write_request", "write_response",      "write_trailers",   "write_data_header", "peek_data",
        "release_data",  "cancel",              "oldest_head_wait", "delay_head_waits",  "stop_reading",
        "shutdown",      "goaway_acknowledged", "fail",             "no_error_code",
    });
}

test "decision 158 ruling 16: a connection's options name the server role by default" {
    const options: Connection.Options = .{};
    try std.testing.expectEqual(Role.server, options.role);
}

test {
    _ = connection_local;
    _ = connection_peer;
    _ = connection_request;
    _ = connection_request_deadline;
    _ = connection_send;
    _ = connection_qlog;
    _ = @import("connection_test.zig");
}
