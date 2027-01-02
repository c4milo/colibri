//! One connection of the client over TCP (decision 100, design §8 step 17c). The caller places a
//! request and its response, and hands them to `request`, which returns their id. `send` writes the
//! requests as the protocol, the space and the peer allow, and the bytes the caller read go in
//! through `receive`, which returns at most one event a call. Every exchange ends in one outcome,
//! reported by its `finished` event, in h11 and h2 alike.
//!
//! Over TLS, `receive` runs the handshake through `tls.record.Client`, and the protocol ALPN
//! selected serves the connection: h2 for "h2" (RFC 9113 §3.2), and h11 for "http/1.1". A
//! handshake that selected no protocol runs h11 while `Config.versions` allows it (decision 88).
//! With h11 off the connection closes, since h2 over TLS runs only where ALPN selected it (RFC
//! 9113 §3.3), and each exchange it holds ends `refused`. In cleartext, the connection speaks h11
//! when `Config.versions` allows it, and h2 with prior knowledge when it does not (RFC 9113 §3.3,
//! decision 117).
//!
//! The caller loops over `receive` until it returns nothing consumed and no event, calls `send`
//! whenever the transport can take bytes, and closes the transport once `should_close` says so.
//! After each `send` it loops over `receive` again, even with no new bytes: while the output was
//! full, h2 read no frame past the replies it had to send (RFC 9113 §6.5.3), and those frames are
//! read then. A connection that fails reports it as its exchanges' outcomes and a `closed` event.
//! The caller owns the struct and every request and response, and colibri allocates nothing
//! (decision 35).
const std = @import("std");
const assert = std.debug.assert;
const h11 = @import("h11");
const h2 = @import("h2");
const tls = @import("tls");
const http = @import("http");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const event_internal = @import("../event_internal.zig");
const slots_module = @import("../slots.zig");
const coding = @import("../coding.zig");
const coding_pool = @import("../coding_pool.zig");
const unreported_events_module = @import("../unreported_events.zig");
const connection_h11 = @import("connection_h11.zig");
const connection_h2 = @import("connection_h2.zig");
const connection_h11_streamed = @import("connection_h11_streamed.zig");
const connection_h2_streamed = @import("connection_h2_streamed.zig");
const connection_tls = @import("connection_tls.zig");
const connection_body = @import("connection_body.zig");
const connection_deadlines = @import("connection_deadlines.zig");
const connection_request = @import("connection_request.zig");
const internal = @import("connection_internal.zig");
const alt_svc = @import("../alt_svc.zig");
const protocols_module = @import("../protocols.zig");

pub const RequestId = event.RequestId;
pub const Protocol = event.Protocol;
pub const Event = event.Event;
pub const ReceiveResult = event.ReceiveResult;
pub const Request = event.Request;
pub const Response = event.Response;
pub const Header = event.Header;
const Slot = slots_module.Slot;

/// What the connections to one origin borrow. The caller keeps it alive while one holds it.
pub const Config = struct {
    /// The TLS configuration, or null for cleartext. Its ALPN list names what the client offers,
    /// most preferred first (RFC 7301 §3.1). A pool builds it from its one TLS value, and its
    /// list names `h2` before `http/1.1`, each while `versions` allows it (decision 120).
    tls: ?*const tls.record.ClientConfig = null,
    /// The versions the client speaks (decision 117). A connection in cleartext speaks h11 when it
    /// allows h11, and h2 with prior knowledge when it does not (RFC 9113 §3.3). Over TLS, ALPN
    /// chooses, and a handshake that selected no protocol runs h11 only while `versions` allows h11
    /// (decision 88).
    protocols: protocols_module.Protocols = .{},
    /// The authority every request names: `:authority` in h2 (RFC 9113 §8.3.1) and Host in h11
    /// (RFC 9112 §3.2).
    authority: []const u8,
    /// The content codings the client offers in each request's Accept-Encoding, in its order of
    /// preference, and the pools of decoders it removes them with, which connections may share
    /// (decision 101 as amended): `decoders` for `gzip` and `deflate`, `zstd_decoders` and
    /// `br_decoders`. Each coding is named once at most and has its pool, and each pool given
    /// serves a coding named.
    codings: []const http.content_coding.Coding = &.{},
    decoders: ?h11.coding.Storage = null,
    zstd_decoders: ?coding_pool.ZstdDecoders = null,
    br_decoders: ?coding_pool.BrotliDecoders = null,
    /// The CPU features each decoder of the pools above runs on (decision 169).
    cpu_features: coding_pool.CpuFeatures,
    /// h11: how long the connection reads and drops a response the caller no longer reads, or null
    /// for no limit (decision 146).
    drop_ns: ?u64 = constants.policy.drop_timeout_ns,
    /// How long the TLS handshake may take, or null for no limit (decision 204).
    handshake_ns: ?u64 = constants.policy.handshake_timeout_ns,
    /// The read timeout: how long the server may send nothing, or null for no limit (decision 206).
    read_ns: ?u64 = constants.policy.read_timeout_ns,
};

/// What one connection starts with beside the configuration it shares with the others.
pub const Start = struct {
    /// The connection carries requests a failed connection left unanswered. Over h11 it writes the
    /// first of them alone, and pipelines only once its final response arrived (RFC 9112 §9.3.2).
    retrying: bool = false,
};

pub const StartError = error{
    /// chapulin refused the TLS configuration or the ticket (`tls.record.Error.Refused`).
    TlsRefused,
    /// `Config.versions` allows neither h11 nor h2, which leaves a TCP connection nothing to speak
    /// (RFC 9114 §3.1, decision 117).
    NoVersion,
};

pub const CheckError = connection_request.CheckError;
pub const WriteBodyError = connection_request.WriteBodyError;
pub const RequestError = connection_request.RequestError;
pub const check_request = connection_request.check_request;

const Phase = enum {
    /// The TLS handshake has not completed.
    handshake,
    /// The protocol serves the connection.
    open,
    /// Nothing more is read or written.
    closed,
};

pub const Session = union(enum) {
    /// No protocol serves the connection: its TLS handshake has not completed, or it failed.
    none,
    h11: h11.Connection,
    h2: h2.Connection,
};

pub const Connection = struct {
    config: *const Config,
    phase: Phase,
    /// The protocol: from the start in cleartext, and over TLS once the handshake completes.
    session: Session,
    tls_client: tls.record.Client,
    /// When the TLS handshake runs out (decision 204). Null until its first call, and for no limit.
    handshake_until_ns: ?u64,
    /// The alert that ended the TLS handshake (RFC 9846 §6.2), or null.
    handshake_alert: ?event.AlertReport,
    /// When the wait for the server's next byte began (decision 206), or null while the server has no next step.
    read_from_ns: ?u64,
    /// The bytes the last `receive` left with the caller, which gives them again.
    input_left: usize,
    /// The protocol's bytes opened from records and not yet read.
    plain_in: [constants.limits.plaintext_in_len]u8,
    plain_in_len: usize,
    /// h11: the bytes of the last call's input that h11 did not consume, such as half a head or
    /// half a chunk-size line. h11 needs them again at the start of the next call's input, so a
    /// call with no bytes, as the pool makes to read the events the connection has not reported,
    /// reads nothing from h11 while any remain.
    unread_len: usize,
    /// The rest of a run of a streamed response's content that did not fit `Response.body`, which
    /// waits at the front of the next call's bytes (decision 153).
    tail: connection_body.Tail,
    /// What the connection wrote that `send` has not taken: the TLS flight's records first,
    /// `records_len` bytes of them, then the protocol's bytes, which `send` seals over TLS.
    output: [constants.limits.output_len]u8,
    output_len: usize,
    records_len: usize,
    /// The peer's `close_notify` ended its data (RFC 9846 §6.1).
    peer_closed: bool,
    /// This side's `close_notify` is sealed.
    close_sent: bool,
    /// The connection failed or finished: it reads nothing, and writes only what it has to send.
    stopped: bool,
    /// The connection takes no new request.
    draining: bool,
    /// The connection ended on a failure, or its transport closed before it was over, rather
    /// than after its last exchange.
    failed: bool,
    /// `Start.retrying`, which h11 takes once a protocol serves the connection.
    retrying: bool,
    /// What the latest final response's Alt-Svc said of h3 on the origin's host (RFC 7838 §3),
    /// until `take_alt_svc` hands it over.
    alt_svc: ?alt_svc.Advert,
    /// The exchanges the connection holds.
    slots: slots_module.Slots,
    /// The unreported events, which the connection reports before it reads anything more.
    unreported_events: unreported_events_module.UnreportedEvents,
    /// The latest ticket the server issued, until `take_ticket` hands it over.
    ticket: ?tls.Ticket,

    /// Prepares a connection the caller is opening, with nothing read or written. Over TLS, every
    /// draw the handshake makes comes from the random source of the TLS configuration's context
    /// (decision 175), `now_seconds` is the instant a Web PKI chain is judged at, `resumption`
    /// offers a ticket an earlier connection took, and `start` says what this connection carries.
    /// `slots` holds the exchanges the connection has at once, one slot each (decision 186): the
    /// caller keeps that memory in place while the connection runs.
    pub fn init(connection: *Connection, config: *const Config, slots: []Slot, now_seconds: u64, resumption: ?tls.Resumption, start: Start) StartError!void {
        assert(coding.codings_valid(config.codings, .init(config)));
        assert(config.authority.len > 0);
        // RFC 9114 §3.1: a TCP connection speaks h11 or h2, never h3, so `versions` allows one.
        const cleartext = protocols_module.cleartext(config.protocols) orelse return error.NoVersion;
        connection.config = config;
        connection.session = .none;
        connection.handshake_until_ns = null;
        connection.handshake_alert = null;
        connection.read_from_ns = null;
        connection.input_left = 0;
        connection.plain_in_len = 0;
        connection.unread_len = 0;
        connection.tail = .{};
        connection.output_len = 0;
        connection.records_len = 0;
        connection.peer_closed = false;
        connection.close_sent = false;
        connection.stopped = false;
        connection.draining = false;
        connection.failed = false;
        connection.retrying = start.retrying;
        connection.alt_svc = null;
        connection.slots.init(slots);
        connection.unreported_events = .{};
        connection.ticket = null;
        if (config.tls) |tls_config| {
            connection.phase = .handshake;
            // RFC 9846 §4.7.1: chapulin refuses values it cannot run and a ticket too old.
            connection.tls_client.start(tls_config, now_seconds, resumption) catch return error.TlsRefused;
        } else {
            internal.open_session(connection, cleartext);
        }
        assert(connection.output_len == 0 and connection.plain_in_len == 0);
    }

    /// Takes the request `message`, which `send` writes when the protocol, the space and the peer
    /// allow, and the `response` it gets, and returns the exchange's id. The caller keeps both in
    /// place until the exchange's `finished` event.
    pub fn request(connection: *Connection, message: *const Request, response: *Response) RequestError!RequestId {
        // RFC 9113 §5.4.1 and RFC 9112 §9.6: a connection that failed or closed carries no request.
        if (connection.phase == .closed or connection.stopped) return error.ConnectionClosed;
        // RFC 9113 §6.8 and §5.1.1, RFC 9112 §9.6: a connection that received GOAWAY, spent its
        // identifiers or said it closes opens no new request.
        if (connection.draining) return error.Draining;
        try check_request(message);
        // The pool takes a request that asks the websocket upgrade only while it speaks h11
        // alone, so no h2 connection holds one (decision 191).
        assert(!message.websocket or connection.session != .h2);
        event_internal.clear(response);
        const id = connection.slots.take(message, response) orelse return error.Full;
        assert(connection.slots.of_id(id).?.stage == .queued);
        return id;
    }

    /// Hands exchange `id`'s streamed request its next `piece`, the last one when `end` is set
    /// (decision 153). `send` writes it from the caller's memory, and the `body_taken` event says
    /// when the caller may reuse it.
    pub fn write_body(connection: *Connection, id: RequestId, piece: []const u8, end: bool) error{BodyStopped}!void {
        // The pool hands a piece only to an exchange the connection holds.
        const slot = connection.slots.of_id(id).?;
        // RFC 9113 §5.4.1 and RFC 9112 §9.6: a connection that failed or closed sends nothing more.
        if (connection.stopped) return error.BodyStopped;
        try slots_module.hand(slot, piece, end);
    }

    /// Gives back the piece of exchange `id`'s streamed response that its `Response.body` holds,
    /// which a `body` event reported (decision 153 ruling 7). Over h2 the stream's credit for it
    /// goes back (RFC 9113 §6.9), and the next `receive` reads on.
    pub fn release_body(connection: *Connection, id: RequestId) void {
        connection_body.release(connection, id);
    }

    /// Ends exchange `id` before its response is whole, and reports nothing for it. The client
    /// reads and writes nothing of the request or the response after the call, so their memory is
    /// the caller's again, a piece of each body it held included (decision 153 ruling 7). One not
    /// yet written is dropped. A written one: h2 resets its stream with CANCEL (RFC 9113 §6.4),
    /// and h11 reads its response and drops it, or, while its content is going out, ends the
    /// connection.
    /// `now_ns` starts the time of h11's drop (decision 146).
    pub fn cancel(connection: *Connection, id: RequestId, now_ns: u64) void {
        const slot = connection.slots.of_id(id) orelse return;
        defer connection_deadlines.note(connection, 0, now_ns);
        switch (slot.stage) {
            .queued, .ended => connection.slots.release(slot),
            .dropping => slot.report_after_drop = false,
            .sent => switch (connection.session) {
                .h2 => connection_h2.cancel(connection, slot),
                .h11 => connection_h11.cancel(connection, slot, now_ns),
                // An exchange is written only once a protocol serves the connection.
                .none => unreachable,
            },
            .free => unreachable,
        }
    }

    /// Reports the connection's unreported events first, then reads at most one event from `input`,
    /// the bytes the transport read. Over TLS it runs the handshake first, and `input` is records,
    /// which chapulin may open in place.
    pub fn receive(connection: *Connection, input: []u8, now_ns: u64) ReceiveResult {
        if (connection.next_unreported_event()) |unreported| return .{ .consumed = 0, .event = unreported };
        const consumed = switch (connection.phase) {
            .closed => 0,
            .handshake => connection_tls.handshake(connection, input, now_ns),
            .open => if (connection.config.tls == null)
                internal.read_protocol(connection, input, now_ns)
            else
                connection_tls.read(connection, input, now_ns),
        };
        connection_deadlines.note_input(connection, input.len, consumed, now_ns);
        return .{ .consumed = consumed, .event = connection.next_unreported_event() };
    }

    /// Writes the requests waiting and what the protocol has to send into `output`, sealed over
    /// TLS, and returns the bytes written. What does not fit waits for the next call. h11 and h2
    /// write a request's content from the caller's memory, with no copy into the connection's
    /// output (https://github.com/c4milo/colibri/issues/105).
    pub fn send(connection: *Connection, output: []u8, now_ns: u64) usize {
        var written: usize = 0;
        var content_len: usize = 0;
        defer connection_deadlines.note(connection, content_len, now_ns);
        // Bounded: each pass after the first follows a pass that wrote some content, and each
        // exchange's content ends once.
        for (0..connection.slots.slots.len + 1) |_| {
            if (connection.phase == .open) connection.write_protocol(now_ns);
            written += connection.send_output(output[written..], now_ns);
            if (connection.output_len > 0) return written;
            const content = connection.send_content(output[written..], now_ns);
            if (content == 0) return written;
            content_len += content;
            written += content;
        }
        return written;
    }

    /// Writes the content of the requests going out from the caller's memory into `output`, once
    /// the connection's own output is empty. Returns the bytes written.
    fn send_content(connection: *Connection, output: []u8, now_ns: u64) usize {
        return switch (connection.session) {
            .h11 => connection_h11_streamed.send_content(connection, output, now_ns),
            .h2 => connection_h2_streamed.send_content(connection, output, now_ns),
            // No protocol runs before the handshake completes.
            .none => 0,
        };
    }

    /// Writes what the connection's output holds into `output`, sealed over TLS.
    fn send_output(connection: *Connection, output: []u8, now_ns: u64) usize {
        if (connection.config.tls != null) return connection_tls.send(connection, output, now_ns);
        const written = @min(output.len, connection.output_len);
        @memcpy(output[0..written], connection.output[0..written]);
        internal.take_output(connection, written);
        return written;
    }

    /// Whether `send` may write a byte now (decision 125), which a pool's `send` event reports.
    /// It writes nothing, so it can say yes when `send` then writes nothing: when a request waits
    /// for the peer or for space.
    pub fn should_send(connection: *const Connection) bool {
        if (connection.records_len > 0 or connection.output_len > 0) return true;
        return switch (connection.phase) {
            // A `receive`, with no bytes too, stages each flight of the handshake in the records,
            // and the pool reads its connection so before it asks for a `send`.
            .handshake, .closed => false,
            .open => internal.should_send_when_open(connection),
        };
    }

    /// Ends the connection once the exchanges it holds have finished: no new request is taken, h2
    /// sends GOAWAY (RFC 9113 §6.8), and both close.
    pub fn shutdown(connection: *Connection) void {
        internal.start_draining(connection);
    }

    /// Whether the caller closes the transport now: the connection reported `closed`, and `send`
    /// has written everything it has to send. That is the bytes its output holds, among them the
    /// alert of a handshake it refused (RFC 9846 §6.2), and what the protocol queued: h2's GOAWAY
    /// (RFC 9113 §6.8). Over TLS it is also the `close_notify` (RFC 9846 §6.1), or the alert of a
    /// record that failed in place of it.
    pub fn should_close(connection: *const Connection) bool {
        if (connection.output_len > 0 or !connection.unreported_events.closed_reported) return false;
        return switch (connection.phase) {
            .handshake => false,
            .closed => true,
            // RFC 9113 §6.8: an endpoint "SHOULD always send a GOAWAY frame before closing a
            // connection", and h2 holds the frame until a `send` writes it into the output. Over
            // TLS, `send` seals the `close_notify` only once the protocol has nothing to send.
            .open => (connection.config.tls == null and !internal.protocol_pending(connection)) or
                connection.close_sent or connection.failure_sent(),
        };
    }

    pub const deadline_ns = connection_deadlines.next;
    pub const on_instant = connection_deadlines.on_instant;

    /// The transport closed: the peer closed it, the caller closed it once `should_close` said so,
    /// or it failed. Every exchange still held ends, nothing more is read or written, and over TLS
    /// the session's secrets are wiped. A second call changes nothing.
    pub fn transport_closed(connection: *Connection) void {
        if (!connection.unreported_events.closed_reported) connection.failed = true;
        if (connection.phase == .open and connection.session == .h11) connection_h11.transport_closed(connection);
        // RFC 9112 §9.3.1 and RFC 9113 §8.7: what was never written may go on another connection.
        connection.slots.end_all(.refused, .closed);
        connection.phase = .closed;
        connection.stopped = true;
        connection.output_len = 0;
        connection.records_len = 0;
        // chapulin's close wipes every secret, and is safe on a session that closed or failed.
        if (connection.config.tls != null) connection.tls_client.close();
        internal.wipe_ticket(connection);
    }

    /// The protocol serving the connection, or null during the TLS handshake or after it failed.
    pub fn protocol(connection: *const Connection) ?Protocol {
        return switch (connection.session) {
            .none => null,
            .h11 => .h11,
            .h2 => .h2,
        };
    }

    /// The resumption ticket the `ticket` event announced, which the call hands over and clears.
    /// The caller offers it to a later connection's `init`, and wipes it when it drops it.
    pub fn take_ticket(connection: *Connection) ?tls.Ticket {
        const ticket = connection.ticket orelse return null;
        internal.wipe_ticket(connection);
        return ticket;
    }

    /// What a response said of h3 in Alt-Svc since the last call, or null.
    pub fn take_alt_svc(connection: *Connection) ?alt_svc.Advert {
        defer connection.alt_svc = null;
        return connection.alt_svc;
    }

    /// The first event the connection has not reported to the caller, in the order
    /// `unreported_events.zig` gives them.
    fn next_unreported_event(connection: *Connection) ?Event {
        return connection.unreported_events.next(&connection.slots, connection.protocol(), connection.over());
    }

    /// Whether the connection carries nothing more and every exchange it held has finished: it
    /// failed, its transport closed, or it was draining and its last exchange ended.
    fn over(connection: *Connection) bool {
        if (!connection.slots.idle() or connection.slots.count(.ended) > 0) return false;
        if (connection.phase == .closed or connection.stopped) return true;
        if (!connection.draining or connection.phase != .open) return false;
        // What the protocol has to send, such as h2's GOAWAY, goes out first.
        connection.finish_draining();
        return true;
    }

    /// The last exchange of a draining connection ended: h2 says GOAWAY (RFC 9113 §6.8), and
    /// nothing more is read.
    fn finish_draining(connection: *Connection) void {
        assert(connection.draining and connection.slots.idle());
        switch (connection.session) {
            .h2 => connection.session.h2.shutdown(h2.constants.protocol.error_no_error),
            .h11 => {},
            .none => unreachable,
        }
        connection.stopped = true;
    }

    /// Writes what the protocol has to send, then the requests and their content, after what
    /// `output` holds.
    fn write_protocol(connection: *Connection, now_ns: u64) void {
        _ = internal.write_pending(connection, now_ns);
        if (connection.stopped) return;
        switch (connection.session) {
            .h2 => connection_h2.write_requests(connection),
            .h11 => connection_h11.write_requests(connection),
            .none => unreachable,
        }
        _ = internal.write_pending(connection, now_ns);
    }

    /// Whether the record layer failed and `send` has written the alert the provider had to send.
    fn failure_sent(connection: *const Connection) bool {
        // RFC 9846 §5.2 and §6.2: the connection ends with the alert, so it closes once the alert
        // is out.
        return internal.tls_failed(connection) and !internal.has_unsent_alert(connection);
    }
};

test "design §8 step 17f: the connection's public functions are the calls the module's other files make" {
    // What the connection's own files call on it lives in `connection_internal.zig`. The root does
    // not export the connection (decision 121), so a function added here is one the pool's files
    // may call.
    const public_names = @import("core").public_names;
    try public_names.expect(Connection, &.{
        "init",         "request",    "write_body",       "release_body", "cancel",
        "receive",      "send",       "should_send",      "shutdown",     "should_close",
        "deadline_ns",  "on_instant", "transport_closed", "protocol",     "take_ticket",
        "take_alt_svc",
    });
}

test {
    _ = @import("connection_request_test.zig");
    _ = @import("connection_coding_test.zig");
    _ = @import("connection_coding_zstd_br_test.zig");
    _ = @import("connection_h2_test.zig");
    _ = @import("connection_h2_flow_test.zig");
    _ = @import("connection_h11_test.zig");
    _ = @import("connection_h11_drop_test.zig");
    _ = @import("connection_deadlines_test.zig");
    _ = @import("connection_status_test.zig");
    _ = @import("connection_tls_test.zig");
    _ = @import("connection_records_test.zig");
    _ = @import("connection_streamed_test.zig");
    _ = @import("connection_body_test.zig");
    _ = @import("connection_body_close_test.zig");
    _ = @import("connection_trailers_test.zig");
    _ = @import("connection_tunnel_test.zig");
}
