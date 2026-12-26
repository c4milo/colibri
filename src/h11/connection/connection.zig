//! One h11 connection (design §8 step 15b): the caller's bytes in, at most one event per call
//! out, and the heads and bodies the caller sends written into the caller's buffer (design §4.1).
//!
//! `receive` consumes the bytes of at most one event: a head, a run of body data, or the end of
//! a body. A count of 0 with no event means the connection needs more bytes, or, at a server,
//! that the current request's final response must be written before the next request is read
//! (decision 92). The caller loops over `receive` until it returns 0 with no event.
//!
//! A server reads a request, the application answers with `write_response`, `write_body` and
//! `write_end`, and the connection then reads the next request or, when either side asked for it,
//! closes (RFC 9112 §9.3, §9.6). A malformed request ends the connection: `receive` returns
//! `error.ConnectionFailed`, `failure` names why, and `write_pending` writes the error response
//! colibri has to send (decision 92).
//!
//! A client writes requests with `write_request`, keeps them in order, and gives each response to
//! the oldest one (RFC 9112 §9.2). It pipelines as decision 88 rules: never after a request whose
//! method is not idempotent until that request has its final response, and not at all on a
//! connection opened to retry until the first response arrives.
//!
//! Over TLS, the caller attaches the provider once the handshake completes (`attach_tls`), and
//! passes every record through `connection_tls.zig`'s `decrypt` and `encrypt`.
//!
//! The caller owns the struct, which holds the head's and the trailers' field sections, and
//! colibri allocates nothing (decision 35).
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");
const message = @import("../message/message.zig");
const coding = @import("../coding.zig");
const connection_body = @import("connection_body.zig");
const connection_server = @import("connection_server.zig");
const connection_client = @import("connection_client.zig");
const connection_tls = @import("connection_tls.zig");

pub const Role = enum { server, client };

/// What a server's program does with the rest of a request's body after the final response head
/// that it writes while that body is open (RFC 9110 §10.1.1).
pub const RequestBody = enum {
    /// The program reads no more of it. The connection reads and discards a rest whose known
    /// length fits `Options.discard_len_max`, and else the head carries `Connection: close`.
    discard,
    /// The program keeps reading it, so the head says nothing on account of the body.
    keep_reading,
};

/// A response head a client read. Its field lines are in `Connection.section` until the next call.
pub const Response = struct {
    line: message.StatusLine,
    body: message.Body,
};

/// Where the reading of the connection stands.
pub const Phase = enum {
    /// Before a head.
    head,
    /// Inside a body.
    body,
    /// A server that read a whole request and has not written its final response.
    waiting,
    /// A server that wrote its final response before it read the request's body whole, and reads
    /// the rest of the body to discard it, so the connection serves the next request (RFC 9112
    /// §9.3, decision 160).
    discard,
    /// A tunnel: every byte is the application's.
    tunnel,
    /// Nothing more is read or written.
    closed,
};

/// What a request asked, which decides what its response's body can be (RFC 9112 §6.3).
pub const Outstanding = struct {
    asked: message.Asked,
    /// RFC 9110 §9.2.2: a method whose repeat has the same effect as one request.
    idempotent: bool,
};

pub const Connection = struct {
    role: Role,
    phase: Phase,
    scanner: message.Scanner,
    reader: connection_body.Reader,
    writer: connection_body.Writer,
    /// The field lines of the last head read.
    section: http.FieldSection,
    /// The trailer fields of the last chunked body read.
    trailers: http.FieldSection,
    /// The body read last ended, and the connection has not reported the `end` event.
    end_unreported: bool,
    /// The connection closes after the current exchange (RFC 9112 §9.3, §9.6).
    close_after: bool,
    /// A server: `Options.discard_len_max`, and the bytes of the current request's body it may
    /// still read in the `discard` phase (decision 160).
    discard_len_max: u64,
    discard_left: u64,
    /// A server: what its program does with the rest of the current request's body after the
    /// final response head (decision 160 ruling 5 as amended). The program sets `.keep_reading`
    /// before `write_response`, and each request starts at `.discard`. A `.discard` set after
    /// that head closes the connection after the response, unless the rest is known to fit.
    request_body: RequestBody,
    /// Why the connection failed, once it has.
    failure: ?Failure,
    /// The status of the error response a server has to send, until `write_pending` writes it.
    reply_status: ?u16,
    /// A server: what the current request asked, and whether its final response head is written
    /// and its body finished.
    asked: message.Asked,
    answered: bool,
    responded: bool,
    /// A client: the requests sent with no final response, oldest first, in a ring.
    outstanding: [constants.limits.pipeline_depth_max]Outstanding,
    outstanding_first: u32,
    outstanding_len: u32,
    retrying: bool,
    /// A client sent `Connection: close`, and sends nothing more (RFC 9112 §9.6).
    close_sent: bool,
    /// The TLS provider the connection runs over, or null in cleartext.
    provider: ?tls_provider.Provider,
    /// Records in a row that carried no application data. The peer chooses how many it sends, so
    /// the run is bounded (`core.constants.limits.records_without_data_max`).
    records_without_data: u32,
    /// Whether the provider may have the alert of a failure to send (RFC 9846 §6), which
    /// `connection_tls.encrypt` writes once. The answer to a KeyUpdate is the provider's (RFC 9846
    /// §4.7.3).
    alert_unsent: bool,
    /// Whether the peer's `close_notify` arrived (RFC 9846 §6.1). Over TLS it alone ends a body
    /// that runs until the close (RFC 9112 §9.8).
    close_notify_received: bool,
    /// Whether the record layer failed: a record did not open or seal, or an error alert arrived
    /// (RFC 9846 §6). The connection is closed, and `connection_tls.encrypt` writes only the alert
    /// the provider has to send.
    tls_failed: bool,
    /// `Options.decoders`.
    decoders: ?coding.Storage,
    /// `Options.cpu_features`.
    cpu_features: coding.CpuFeatures,
    /// The decoding of the body being read, when it carries `gzip` or `deflate`.
    decoding: coding.Decoding,

    /// What a connection is built from, as h2's and h3's `Options` hold it (decision 158 ruling
    /// 10). Every value is the caller's.
    pub const Options = struct {
        /// The end of the connection this side is: each role reads and writes other messages
        /// (RFC 9112 §3, §4). A server is the default (decision 158 ruling 16).
        role: Role = .server,
        /// A client connection opened to retry requests an earlier one left unanswered: it sends
        /// one request and waits for its response before pipelining (RFC 9112 §9.3.2).
        retrying: bool = false,
        /// The decoders of the `gzip` and `deflate` transfer codings, in a pool the caller places
        /// and may share among connections (decision 91). With none, a server answers such a
        /// request 501 and a client offers neither coding, so it refuses a response in one (RFC
        /// 9112 §7.4).
        decoders: ?coding.Storage = null,
        /// The CPU features each decoder the connection takes runs on (decision 169): the
        /// program's, from `coding.CpuFeatures.detect()`, which it calls once. colibri never asks
        /// the CPU itself, and the field has no default, so no program keeps the build target's
        /// features by mistake.
        cpu_features: coding.CpuFeatures,
        /// A server: the most bytes of a request body it reads and discards after its final
        /// response, so the connection serves the next request (RFC 9112 §9.3, decision 160). A
        /// body whose rest has a known length past them, or is chunked, closes the connection
        /// after the response, whose head says so, unless the program set `request_body` to
        /// `.keep_reading`. A body that such a program left unread closes the connection when it
        /// does not end within them. Each body does at 0.
        discard_len_max: u64 = 0,
    };

    /// The connection failed: the peer sent what h11 refuses. `failure` names why, `write_pending`
    /// writes the error response a server has to send, and the caller then closes the transport.
    pub const Error = error{ConnectionFailed};

    /// Why the connection failed, as `failure` holds it and `fail` takes it (decision 158 ruling
    /// 11).
    pub const Failure = message.Error || connection_body.ReadError || coding.Error || connection_tls.Failure || error{
        /// A body carries a coding the connection does not decode (RFC 9112 §6.1, §7.4).
        CodingUndecoded,
        /// Bytes other than CRLF arrived at a client with no request outstanding (RFC 9112 §9.2).
        ResponseUnexpected,
        /// A 101 (Switching Protocols) that answers no websocket upgrade (decision 191).
        UpgradeUnsupported,
        /// The record layer failed: a record did not open or seal, or an error alert arrived (RFC
        /// 9846 §6).
        TlsFailed,
        /// A server's deadline passed before the whole request arrived (decision 110).
        RequestTimeout,
        /// A server's deadline passed before the peer took the response (decision 110).
        SendTimeout,
    };

    pub const Event = union(enum) {
        /// A request head, at a server.
        request: Request,
        /// An interim response (1xx) to the oldest outstanding request, at a client (RFC 9112
        /// §9.2).
        interim: message.StatusLine,
        /// A final response to the oldest outstanding request, at a client.
        response: Response,
        /// Body bytes: a slice of the caller's input valid until the next call, or, for a body
        /// carrying `gzip` or `deflate`, a slice of the `decoded` buffer passed to `receive`.
        data: []const u8,
        /// The body ended. A chunked body's trailer fields are in `Connection.trailers`.
        end,
        /// Bytes of a tunnel, a slice of the input: after a 2xx to CONNECT (RFC 9112 §6.3 rule
        /// 2), and after the 101 of a websocket upgrade (RFC 9110 §15.2.2, decision 191).
        tunnel: []const u8,
    };

    /// A request head a server read. Its field lines are in `Connection.section` until the next
    /// call.
    pub const Request = struct {
        line: message.RequestLine,
        form: message.Form,
        body: message.Body,
        /// The request asks the websocket upgrade (RFC 6455 §4.1), so `write_response` takes a
        /// 101 that names it (decision 191). The caller judges the handshake's other fields.
        websocket: bool,
    };

    /// What `receive` returns: the bytes of `input` it read, and the event they made, if any.
    pub const Received = struct {
        consumed: usize,
        event: ?Event,
    };

    /// What the transport's close meant (RFC 9112 §8), which `transport_closed` returns.
    pub const Closed = struct {
        /// A body that runs until the close ended with it (RFC 9112 §6.3 rule 8).
        ended_body: bool,
        /// A message was cut short: its head or body had not all arrived (RFC 9112 §8).
        incomplete: bool,
        /// Requests a client sent that have no final response, in order from the oldest.
        unanswered: u32,
    };

    pub const SendError = message.WriteError || connection_body.WriteError || error{
        /// The connection has failed or closed, or the last request carried `Connection: close`.
        ConnectionClosed,
        /// A server has no request to answer, or has already answered it.
        NoRequest,
        /// A body is being written, and the next head follows it (RFC 9112 §9.3.2).
        BodyInProgress,
        /// No body is being written.
        NoBody,
        /// `pipeline_depth_max` requests are outstanding.
        PipelineFull,
        /// Decision 88 forbids pipelining this request now.
        PipelineBlocked,
        /// An upgrade other than `websocket` on a GET with no content: a server's 101 to another
        /// request, or a client's request that names another protocol (decision 191).
        UpgradeUnsupported,
        /// More field lines than `field_count_max`, with the one colibri adds.
        TooManyFields,
    };

    // The record calls of a connection over TLS, which `connection_tls.zig` holds (decision 158
    // ruling 8). `attach_tls` returns `AttachError` (decision 158 ruling 16).
    pub const AttachError = connection_tls.AttachError;
    pub const RecordError = connection_tls.RecordError;
    pub const decrypt = connection_tls.decrypt;
    pub const encrypt = connection_tls.encrypt;
    pub const close_notify = connection_tls.close_notify;

    pub fn init(connection: *Connection, options: Options) void {
        connection.role = options.role;
        connection.phase = .head;
        connection.scanner = .{};
        connection.reader = .{};
        connection.writer = .{};
        connection.section.init();
        connection.trailers.init();
        connection.end_unreported = false;
        connection.close_after = false;
        connection.discard_len_max = options.discard_len_max;
        connection.discard_left = 0;
        connection.request_body = .discard;
        connection.failure = null;
        connection.reply_status = null;
        connection.asked = .other;
        connection.answered = false;
        connection.responded = false;
        connection.outstanding_first = 0;
        connection.outstanding_len = 0;
        connection.retrying = options.retrying;
        connection.close_sent = false;
        connection.provider = null;
        connection.records_without_data = 0;
        connection.alert_unsent = false;
        connection.close_notify_received = false;
        connection.tls_failed = false;
        connection.decoders = options.decoders;
        connection.cpu_features = options.cpu_features;
        connection.decoding = .{};
        assert(connection.phase == .head and connection.failure == null);
        assert(options.role == .client or !options.retrying);
    }

    /// Attaches the TLS provider h11 runs over, after checking the finished handshake
    /// (`connection_tls.zig`). Called once, before any byte of HTTP moves.
    pub fn attach_tls(connection: *Connection, provider: tls_provider.Provider) AttachError!void {
        return connection_tls.attach(connection, provider);
    }

    /// Consumes the bytes of at most one event from the start of `input`. The bytes of a body
    /// carrying `gzip` or `deflate` are decoded into `decoded`, which a caller that placed no
    /// decoder pool passes empty (decision 98). A coded body's bytes wait while the
    /// `decoded` buffer is empty.
    pub fn receive(connection: *Connection, input: []const u8, decoded: []u8) Error!Received {
        if (connection.end_unreported) {
            connection.end_unreported = false;
            return .{ .consumed = 0, .event = .end };
        }
        return switch (connection.role) {
            .server => connection_server.receive(connection, input, decoded),
            .client => connection_client.receive(connection, input, decoded),
        };
    }

    /// Writes a request head (a client's call). See `connection_client.zig`.
    pub fn write_request(connection: *Connection, output: []u8, method: []const u8, target: []const u8, fields: []const http.Field) SendError!usize {
        assert(connection.role == .client);
        return connection_client.write_request(connection, output, method, target, fields);
    }

    /// Writes a response head for the current request (a server's call). See
    /// `connection_server.zig`.
    pub fn write_response(connection: *Connection, output: []u8, status: u16, reason: []const u8, fields: []const http.Field) SendError!usize {
        assert(connection.role == .server);
        return connection_server.write_response(connection, output, status, reason, fields);
    }

    /// Writes body bytes, framed as the head the caller wrote declared.
    pub fn write_body(connection: *Connection, output: []u8, data: []const u8) SendError!usize {
        const closed = connection.phase == .closed and connection.role == .server;
        // RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
        if (closed) return error.ConnectionClosed;
        // RFC 9112 §6: a message has a body only where its head declared one.
        if (!connection.writer.open()) return error.NoBody;
        return connection_body.write(&connection.writer, output, data);
    }

    /// Counts `len` body bytes the caller sends from its own buffer, in place of `write_body`'s
    /// copy, and writes nothing (decision 95). The caller sends them next, before any other byte
    /// of this connection. In a chunked body they are the data of the chunk whose head
    /// `write_chunk_head` wrote.
    pub fn count_body(connection: *Connection, len: u64) SendError!void {
        const closed = connection.phase == .closed and connection.role == .server;
        // RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
        if (closed) return error.ConnectionClosed;
        // RFC 9112 §6: a message has a body only where its head declared one.
        if (!connection.writer.open()) return error.NoBody;
        return connection_body.count(&connection.writer, len);
    }

    /// Writes the head of a chunk of `len` bytes into `output`, after the CRLF that ends the chunk
    /// before (RFC 9112 §7.1). The caller sends the chunk's data next from its own buffer and
    /// counts it with `count_body`, so no byte of it is copied (decision 139). `write_end` writes
    /// the last chunk. Returns the bytes written.
    pub fn write_chunk_head(connection: *Connection, output: []u8, len: u64) SendError!usize {
        const closed = connection.phase == .closed and connection.role == .server;
        // RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
        if (closed) return error.ConnectionClosed;
        // RFC 9112 §6: a message has a body only where its head declared one.
        if (!connection.writer.open()) return error.NoBody;
        return connection_body.write_chunk_head(&connection.writer, output, len);
    }

    /// Ends the body the caller is writing, with `trailers` for a chunked one.
    pub fn write_end(connection: *Connection, output: []u8, trailers: []const http.Field) SendError!usize {
        // RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
        if (connection.phase == .closed and connection.role == .server) return error.ConnectionClosed;
        // RFC 9112 §6: a message has a body only where its head declared one.
        if (!connection.writer.open()) return error.NoBody;
        const written = try connection_body.end(&connection.writer, output, trailers);
        if (connection.role == .server) connection_server.finish_response(connection);
        return written;
    }

    /// Whether colibri has unsent bytes that `write_pending` writes.
    pub fn has_pending(connection: *const Connection) bool {
        return connection.reply_status != null;
    }

    /// Writes the error response a server has to send (decision 92). Returns the bytes written.
    pub fn write_pending(connection: *Connection, output: []u8) message.WriteError!usize {
        const status = connection.reply_status orelse return 0;
        const written = try connection_server.write_error_response(output, status);
        connection.reply_status = null;
        return written;
    }

    /// Whether the caller should close the transport once `write_pending` has nothing left.
    pub fn should_close(connection: *const Connection) bool {
        return connection.phase == .closed and !connection.has_pending();
    }

    /// The transport closed: the peer closed it, or it failed.
    pub fn transport_closed(connection: *Connection) Closed {
        const close_delimited = connection.phase == .body and connection.reader.kind == .close_delimited;
        // RFC 9112 §9.8: over TLS, a response with neither chunked nor Content-Length is complete
        // only if a valid closure alert has been received.
        const secure_close = connection.provider == null or connection.close_notify_received;
        // Decision 91: a coded body that runs until the close is whole only if its stream ended.
        const stream_whole = !connection.decoding.active() or connection.decoding.stream_ended;
        const ended = close_delimited and secure_close and stream_whole;
        release_decoding(connection);
        const mid_message = !ended and (connection.phase == .body or connection.scanner.scanned > 0);
        const unanswered = if (ended) connection.outstanding_len - 1 else connection.outstanding_len;
        connection.phase = .closed;
        connection.reader = .{};
        // No transport is left to write the error response on, so the server does not send it.
        connection.reply_status = null;
        return .{ .ended_body = ended, .incomplete = mid_message, .unanswered = if (connection.role == .client) unanswered else 0 };
    }

    /// Ends the connection on `failure`: nothing more is read, and a server has `status` to send
    /// when it has not written a response to the current request.
    pub fn fail(connection: *Connection, failure: Failure, status: ?http.Status) Error {
        connection.failure = failure;
        connection.phase = .closed;
        connection.writer = .{};
        release_decoding(connection);
        if (connection.role == .server and !connection.answered) connection.reply_status = if (status) |code| @intFromEnum(code) else null;
        // RFC 9112 §2.2 and §9.6: a peer that breaks the message framing leaves no next message to
        // read, so the connection closes.
        return error.ConnectionFailed;
    }
};

/// Takes a decoder when the body of the head just read carries `gzip` or `deflate`
/// (decision 91). With no pool, a server does not decode the coding and a client did not offer
/// it.
pub fn begin_decoding(connection: *Connection, body: message.Body) (coding.Error || error{CodingUndecoded})!void {
    if (body.coding == .none) return;
    // RFC 9112 §6.1: a server answers a coding it does not decode 501, and RFC 9112 §7.4: a
    // client that sent no TE accepts chunked alone.
    const storage = connection.decoders orelse return error.CodingUndecoded;
    try connection.decoding.start(storage, body.coding, connection.cpu_features);
}

/// Reads body bytes from `input`, decoding them into `decoded` when the body carries a
/// compression coding (decision 98).
pub fn read_body(connection: *Connection, role: message.Role, input: []const u8, decoded: []u8) (connection_body.ReadError || coding.Error)!connection_body.Read {
    if (!connection.decoding.active()) {
        return connection_body.read(&connection.reader, role, input, &connection.trailers);
    }
    // Decision 98: a caller that placed a decoder pool passes space for what it decodes. With an
    // empty `decoded` buffer the read takes nothing, and the caller passes the bytes again.
    if (decoded.len == 0) return .{ .consumed = 0, .data = &.{}, .ended = false };
    return connection_body.read_coded(&connection.reader, &connection.decoding, connection.decoders.?, role, input, &connection.trailers, decoded, connection.cpu_features);
}

/// Gives back the decoder of a body that will not be read to its end.
pub fn release_decoding(connection: *Connection) void {
    connection.decoding.release(connection.decoders);
}

/// Whether a Connection field line of `section` carries the "close" option (RFC 9110 §7.6.1).
/// A head colibri writes has `message.Checked.close` instead.
pub fn section_asks_close(section: *const http.FieldSection) bool {
    for (0..section.len()) |index| {
        const line = section.get(@intCast(index));
        if (message.line_asks_close(line)) return true;
    }
    return false;
}

/// What a request's method asks of its response's body (RFC 9112 §6.3 rules 1 and 2).
pub fn asked_of(method: []const u8) message.Asked {
    return switch (http.method.standard(method) orelse return .other) {
        .head => .head,
        .connect => .connect,
        else => .other,
    };
}

/// RFC 9110 §9.2.2: GET, HEAD, OPTIONS, TRACE, PUT and DELETE are idempotent.
pub fn is_idempotent(method: []const u8) bool {
    return switch (http.method.standard(method) orelse return false) {
        .get, .head, .options, .trace, .put, .delete => true,
        .post, .connect => false,
    };
}

test "decision 115: the connection's public functions are the calls a caller outside the module makes" {
    // Decision 158 ruling 8 folds the namespaces `connection` and `connection_tls` into the type.
    try @import("core").public_names.expect(Connection, &.{
        "Options",      "Error",            "Failure",          "Event",       "Request",       "Received",
        "Closed",       "SendError",        "AttachError",      "RecordError", "decrypt",       "encrypt",
        "close_notify", "init",             "attach_tls",       "receive",     "write_request", "write_response",
        "write_body",   "count_body",       "write_chunk_head", "write_end",   "has_pending",   "write_pending",
        "should_close", "transport_closed", "fail",
    });
}

test "decision 158 ruling 16: a connection's options name the server role by default" {
    const options: Connection.Options = .{ .cpu_features = .none() };
    try std.testing.expectEqual(Role.server, options.role);
}
