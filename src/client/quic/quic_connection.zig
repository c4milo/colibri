//! One connection of the client over QUIC (decision 100, design §8 step 17d): h3 (RFC 9114) over
//! `quic`, with the TLS handshake run through `tls.quic.Client`, carrying the same exchanges and
//! reporting the same events as the TCP `Connection`.
//!
//! The caller opens a UDP flow to the server, passes each datagram it reads to `receive`, sends
//! each datagram `send` writes, and calls `on_instant` once the instant `deadline_ns` names has
//! come. colibri makes no system call and reads no clock (non-negotiable 3). It does the duties of
//! a QUIC caller itself (decisions 57 and 62): it hands the provider the transport parameters,
//! derives the Initial keys, and supplies each request stream's bytes, the HEADERS frame and DATA
//! frame header it keeps (decision 79), then the request's content. The pool draws the
//! connection IDs and h3's grease value from the source its caller gives `start_quic` (decision
//! 120, invariant 5). The receive pool is the caller's (decision 61), and its capacity sets every
//! window the client advertises.
//!
//! The caller loops over `receive` as it does for the TCP connection, until it returns nothing
//! consumed and no event; a datagram is consumed whole. After each `send` and `on_instant` it loops
//! again with no datagram, which reports what they changed. An exchange's `finished` event waits
//! until its stream reads nothing more of the request (RFC 9000 §3.1), so the caller may reuse the
//! memory of the request and the response once the event arrives.
//!
//! `QuicConnection`'s public functions are the calls that the module's other files make: the
//! pool's files and the tests. What only the connection's own files call is in
//! `quic_connection_internal.zig` (design §8 step 17f). The module's root exports neither file
//! (decision 121).
const std = @import("std");
const assert = std.debug.assert;
const quic = @import("quic");
const h3 = @import("h3");
const h11 = @import("h11");
const http = @import("http");
const tls = @import("tls");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const event_internal = @import("../event_internal.zig");
const slots_module = @import("../slots.zig");
const coding = @import("../coding.zig");
const coding_pool = @import("../coding_pool.zig");
const unreported_events_module = @import("../unreported_events.zig");
const connection_module = @import("../connection/connection.zig");
const quic_h3 = @import("quic_connection_h3.zig");
const quic_streamed = @import("quic_connection_streamed.zig");
const internal = @import("quic_connection_internal.zig");

pub const RequestId = event.RequestId;
pub const Event = event.Event;
pub const ReceiveResult = event.ReceiveResult;
pub const Request = event.Request;
pub const Response = event.Response;
pub const RequestError = connection_module.RequestError;
pub const PeerAddress = quic.PeerAddress;
/// Where a QUIC connection's received bytes wait until h3 reads them (decision 61): the storage
/// of a `quic.ReceivePool` the caller places.
pub const ReceiveStorage = quic.ReceiveStorage;

/// What every QUIC connection to one origin borrows. The caller keeps it alive while any
/// connection holds it.
pub const Config = struct {
    /// The TLS configuration, whose ALPN list names "h3" (RFC 9114 §3.1).
    tls: *const tls.quic.ClientConfig,
    /// The authority every request names in `:authority` (RFC 9114 §4.3.1).
    authority: []const u8,
    /// The server's address as the caller names it (decision 72), which each datagram `send`
    /// writes goes to. Empty when the caller names none, and every datagram takes the one path.
    server_address: PeerAddress = .{},
    /// Decision 68: whether the caller reads each datagram's ECN codepoint and sets the one `send`
    /// names.
    ecn: bool = false,
    /// The congestion controller the connection runs (decisions 136 and 143), BBRv3 by default.
    congestion_controller: quic.CongestionController = .bbr,
    /// Where the program keeps RFC 9959's saved sets (decision 149), or null for none, and the
    /// bounds on a connection that resumes from one.
    resumes: ?quic.ResumeProvider = null,
    resume_bounds: quic.ResumeBounds = .{},
    /// The idle timeout the client advertises (RFC 9000 §10.1), in milliseconds.
    idle_timeout_ms: u64 = constants.policy.quic_idle_timeout_ms_default,
    /// The content codings the client offers in each request's Accept-Encoding, in its order of
    /// preference, and the pools of decoders it removes them with, which connections may share
    /// (decision 101 as amended): `decoders` for `gzip` and `deflate`, `zstd_decoders` and
    /// `br_decoders`. Each coding is named once at most and has its pool, and each pool given serves
    /// a coding named.
    codings: []const http.content_coding.Coding = &.{},
    decoders: ?h11.coding.Storage = null,
    zstd_decoders: ?coding_pool.ZstdDecoders = null,
    br_decoders: ?coding_pool.BrotliDecoders = null,
    /// The CPU features each decoder of the pools above runs on (decision 169).
    cpu_features: coding_pool.CpuFeatures,
};

/// The unpredictable values one connection starts from, which the pool draws in `start_quic`
/// (decision 120, invariant 5).
pub const Start = struct {
    /// The client's Source Connection ID, and the Destination Connection ID of its first Initial,
    /// which the Initial keys derive from (RFC 9000 §7.2, RFC 9001 §5.2).
    source_id: [constants.policy.quic_id_len]u8,
    original_destination_id: [constants.policy.quic_id_len]u8,
    /// The value h3's reserved setting and error codes are drawn from (RFC 9114 §7.2.4.1, §8.1).
    grease: u64,
};

pub const StartError = error{
    /// chapulin refused the TLS configuration or the ticket, or would not take the transport
    /// parameters or the Initial keys.
    TlsRefused,
};

/// A datagram `send` wrote, the ECN codepoint for its IP header (decision 68), and the address it
/// goes to (decision 72).
pub const Sent = struct {
    bytes: []const u8,
    ecn: quic.Ecn,
    to: PeerAddress,
};

pub const QuicConnection = struct {
    config: *const Config,
    transport: quic.Connection,
    session: tls.quic.Client,
    send_scratch: quic.Connection.SendScratch(.{}),
    scratch: quic.Connection.ReceiveScratch,
    h3: h3.Connection,
    /// Where a request's field section is built, and where h3 copies a response's content.
    section: h3.http.FieldSection,
    body: [constants.limits.quic_read_len]u8,
    /// Each slot's request stream frames, at the slot's index, in the memory `init` took.
    streams: []quic_streamed.RequestStream,
    slots: slots_module.Slots,
    unreported_events: unreported_events_module.UnreportedEvents,
    start_values: Start,
    /// Whether h3 runs: the handshake completed and ALPN selected h3.
    started: bool,
    /// The connection takes no new request.
    draining: bool,
    /// The connection failed or is ending, so it writes no request and ends every exchange.
    stopped: bool,
    /// The caller's transport closed, so nothing more is read or written.
    closed: bool,
    /// The connection ended on a failure, or its transport closed before it was over, rather
    /// than after its last exchange.
    failed: bool,
    /// The latest ticket the server issued, until `take_ticket` hands it over.
    ticket: ?tls.Ticket,
    /// The idle deadline the connection last acted on (RFC 9114 §5.1), so one deadline is acted
    /// on once: a keep-alive whose packet has not moved the deadline yet asks for no second one.
    idle_acted_ns: ?u64,
    /// The connection sat idle until near its idle timeout with no exchange, so it takes no new
    /// one and closes (RFC 9114 §5.1).
    retired: bool,
    /// The caller released a piece of a streamed response, so h3 reads that stream on at the next
    /// `receive`, with no datagram too (decision 153).
    read_on_next_receive: bool,

    /// Prepares a connection whose first datagram `send` writes. `receive_pool` holds the server's
    /// bytes until h3 reads them (decision 61), and no other connection uses it while this one
    /// runs. `memory` holds a slot and a request stream for each exchange (decision 186). Every
    /// draw comes from the random source of the TLS configuration's context (decision 175).
    /// `now_seconds` is the instant a Web PKI chain is judged at, `now_ns` the instant the
    /// connection begins, and `resumption` offers a ticket an earlier one took.
    pub fn init(connection: *QuicConnection, config: *const Config, receive_pool: ReceiveStorage, memory: quic_streamed.Memory, start: Start, now_seconds: u64, now_ns: u64, resumption: ?tls.Resumption) StartError!void {
        assert(memory.streams.len == memory.slots.len);
        assert(config.authority.len > 0);
        assert(receive_pool.capacity > 0 and receive_pool.blocks.len > 0);
        assert(coding.codings_valid(config.codings, .init(config)));
        connection.config = config;
        connection.start_values = start;
        connection.slots.init(memory.slots);
        connection.streams = memory.streams;
        connection.unreported_events = .{};
        connection.started = false;
        connection.draining = false;
        connection.stopped = false;
        connection.closed = false;
        connection.failed = false;
        connection.ticket = null;
        connection.idle_acted_ns = null;
        connection.retired = false;
        connection.read_on_next_receive = false;
        // RFC 9846 §4.7.1: chapulin refuses values it cannot run and a ticket too old. The session
        // chooses the original version, a ticket's when one is offered (decision 111), and the
        // transport starts in it.
        connection.session.start(config.tls, now_seconds, resumption) catch return error.TlsRefused;
        // The program's source, which the TLS configuration keeps for its sessions.
        const random = config.tls.crypto.random;
        connection.transport.init(.{
            .role = .client,
            .version = connection.session.original_version(),
            .local_parameters = internal.parameters(config, receive_pool.capacity),
            .now_ns = now_ns,
            .identity = .{ .local_initial_source = &connection.start_values.source_id, .original_destination = &connection.start_values.original_destination_id },
            // RFC 9000 §21.4: the intervals between skipped packet numbers come from the
            // program's source (invariant 5).
            .packet_number_skips = random.int(u64),
            // Decision 136: BBRv3's probe waits come from the program's source too. CUBIC draws
            // nothing, so a connection under it draws what it drew before.
            .congestion_controller = config.congestion_controller,
            .bandwidth_probe_waits = if (config.congestion_controller == .bbr) random.int(u64) else 0,
            .receive = receive_pool,
            .ecn_reads = config.ecn,
            .ecn_marks = config.ecn,
            .peer_address = config.server_address,
        });
        connection.send_scratch = .{};
        connection.h3.init(.{ .role = .client, .grease = start.grease });
        try connection.hand_over_parameters();
        const suite = connection.session.suite();
        // RFC 9001 §5.2: the Initial keys derive from the client's first Destination Connection ID.
        suite.vtable.install_initial_keys(suite.context, .client, &connection.start_values.original_destination_id) catch
            return error.TlsRefused;
        // RFC 9959 §3.2: the set the program saved for this server, claimed for this connection.
        // It is taken once nothing can fail, so every set taken comes back through `put`.
        const resumes = config.resumes orelse return;
        const taken = resumes.take(config.server_address, now_ns);
        connection.transport.recovery.careful_resume.init(taken, config.resume_bounds, now_ns);
    }

    /// RFC 9001 §8.2: the transport parameters travel in the handshake. `transport.init` wrote the
    /// connection IDs into them (RFC 9000 §7.3).
    fn hand_over_parameters(connection: *QuicConnection) StartError!void {
        var body: [constants.limits.transport_parameters_len_max]u8 = undefined;
        var writer = quic.core.Writer.init(&body);
        // RFC 9000 §18: the parameters are encoded before the handshake carries them.
        quic.transport_parameters.write(&writer, &connection.transport.local_parameters, .client) catch return error.TlsRefused;
        // RFC 9001 §8.2: chapulin carries them in its quic_transport_parameters extension.
        connection.session.provider().set_transport_params(writer.written()) catch return error.TlsRefused;
    }

    /// Takes the request `message`, which goes out on a stream of its own once h3 runs and the
    /// server's stream limit allows (RFC 9000 §4.6), and the `response` it gets, and returns the
    /// exchange's id.
    pub fn request(connection: *QuicConnection, message: *const Request, response: *Response) RequestError!RequestId {
        // RFC 9000 §10 and RFC 9114 §8: a connection that closed or failed carries no request.
        if (connection.closed or connection.stopped) return error.ConnectionClosed;
        // RFC 9114 §5.2: a connection that received GOAWAY, or is shutting down, opens no request.
        if (connection.draining) return error.Draining;
        try connection_module.check_request(message);
        event_internal.clear(response);
        return connection.slots.take(message, response) orelse error.Full;
    }

    /// Hands exchange `id`'s streamed request its next `piece`, the last one when `end` is set
    /// (decision 153). `send` supplies it to QUIC, and the `body_taken` event comes once the server
    /// acknowledged its last byte, since QUIC reads a lost byte again (RFC 9000 §13.3).
    pub fn write_body(connection: *QuicConnection, id: RequestId, piece: []const u8, end: bool) error{BodyStopped}!void {
        // The pool hands a piece only to an exchange the connection holds.
        const slot = connection.slots.of_id(id).?;
        // RFC 9000 §10.2: a connection that is closing sends no more stream data.
        if (connection.stopped) return error.BodyStopped;
        if (quic_streamed.sending_stopped(connection, slot)) slot.content_stopped = true;
        try slots_module.hand(slot, piece, end);
    }

    /// Gives back the piece of exchange `id`'s streamed response that its `Response.body` holds,
    /// which a `body` event reported (decision 153 ruling 7). QUIC gives the server credit for it
    /// (RFC 9000 §4.1), and the next `receive` reads the stream on.
    pub fn release_body(connection: *QuicConnection, id: RequestId) void {
        quic_h3.release_body(connection, id);
    }

    /// Ends exchange `id` and reports nothing for it. Its stream is reset with
    /// H3_REQUEST_CANCELLED (RFC 9114 §4.1.1), after which nothing reads the request or writes the
    /// response, so their memory is the caller's again.
    pub fn cancel(connection: *QuicConnection, id: RequestId) void {
        const slot = connection.slots.of_id(id) orelse return;
        // RFC 9114 §4.1.1: every direction still open is reset. The stream is live while it holds
        // the request's bytes, which QUIC reads until they are acknowledged (RFC 9000 §3.1),
        // after the response ended too.
        if (slot.holds_octets) quic_h3.cancel_stream(connection, slot.stream_id);
        connection.slots.release(slot);
    }

    /// Reports the connection's unreported events first, then takes `datagram`, which the server
    /// sent and which the suite opens in place, and reads every event h3 has for the exchanges.
    pub fn receive(connection: *QuicConnection, datagram: []u8, ecn: quic.connection_receive.Datagram.Ecn, from: PeerAddress, now_ns: u64) ReceiveResult {
        quic_streamed.note_taken(connection);
        if (connection.next_unreported_event()) |unreported| return .{ .consumed = 0, .event = unreported };
        if (connection.read_on_next_receive and !connection.closed) {
            connection.read_on_next_receive = false;
            connection.after_change(now_ns);
        }
        if (datagram.len == 0 or connection.closed) return .{ .consumed = 0, .event = connection.next_unreported_event() };
        const received = quic.Connection.receive(
            &connection.transport,
            connection.session.suite(),
            connection.session.provider(),
            .{ .octets = datagram, .now_ns = now_ns, .ecn = ecn, .from = from },
            &connection.scratch,
        ) catch {
            // RFC 9000 §10.2: the connection closes, and QUIC has its CONNECTION_CLOSE to send.
            internal.fail(connection);
            return .{ .consumed = datagram.len, .event = connection.next_unreported_event() };
        };
        _ = received;
        connection.after_change(now_ns);
        return .{ .consumed = datagram.len, .event = connection.next_unreported_event() };
    }

    /// Writes the requests waiting, then the next datagram the connection has to send into
    /// `output`, or null when it has none to send.
    pub fn send(connection: *QuicConnection, output: []u8, now_ns: u64) ?Sent {
        if (connection.closed) return null;
        if (connection.started and !connection.stopped) {
            quic_h3.write_requests(connection, now_ns);
            quic_streamed.supply_pieces(connection, now_ns);
        }
        const sent = quic.Connection.send(
            &connection.transport,
            connection.session.suite(),
            connection.session.provider(),
            quic_streamed.provider(connection),
            .{},
            &connection.send_scratch,
            output,
            now_ns,
        ) catch {
            internal.fail(connection);
            return null;
        } orelse return null;
        assert(sent.len <= output.len);
        return .{ .bytes = output[0..sent.len], .ecn = sent.ecn, .to = sent.to };
    }

    /// The instant the connection next wants `on_instant` at (design §4.2), or null for none:
    /// QUIC's next deadline, or the instant the idle rules of RFC 9114 §5.1 act at.
    pub fn deadline_ns(connection: *QuicConnection) ?u64 {
        if (connection.closed) return null;
        const idle_at = connection.idle_action_at_ns();
        const deadline = quic.Connection.deadline(&connection.transport) orelse return idle_at;
        return @min(deadline.at_ns, idle_at orelse deadline.at_ns);
    }

    /// Fires whichever deadlines `now_ns` has reached: the idle rules of RFC 9114 §5.1, a loss,
    /// the idle timeout, the end of the closing period (RFC 9002 §6.2, RFC 9000 §10).
    pub fn on_instant(connection: *QuicConnection, now_ns: u64) void {
        const at_ns = connection.deadline_ns() orelse return;
        if (now_ns < at_ns) return;
        connection.act_on_idle(now_ns);
        _ = quic.Connection.on_instant(&connection.transport, connection.session.suite(), &connection.scratch.recovery, now_ns) catch {
            internal.fail(connection);
            return;
        };
        connection.after_change(now_ns);
    }

    /// The instant RFC 9114 §5.1's rules act at: the idle deadline less the margin, once for each
    /// deadline. Null before h3 runs, once the connection ends, and once it acted on the deadline
    /// that stands.
    fn idle_action_at_ns(connection: *const QuicConnection) ?u64 {
        if (!connection.started or connection.stopped or connection.closed) return null;
        const transport = &connection.transport;
        const deadline = quic.Connection.idle_deadline_ns(transport) orelse return null;
        if (connection.idle_acted_ns == deadline) return null;
        const timeout = quic.Connection.idle_timeout_ns(transport).?;
        return deadline - internal.idle_margin_ns(transport, timeout);
    }

    /// Acts on an idle deadline `now_ns` is within the margin of. RFC 9114 §5.1: a client keeps a
    /// connection open while responses are outstanding, which a PING does (RFC 9000 §10.1.2), and
    /// opens a new connection for new requests "if approaching the idle timeout", so one holding no
    /// exchange takes no new one and closes.
    fn act_on_idle(connection: *QuicConnection, now_ns: u64) void {
        const at_ns = connection.idle_action_at_ns() orelse return;
        if (now_ns < at_ns) return;
        connection.idle_acted_ns = quic.Connection.idle_deadline_ns(&connection.transport);
        if (!connection.slots.idle()) return quic.Connection.queue_keep_alive(&connection.transport);
        // A connection already draining closes after its last exchange anyway.
        if (connection.draining) return;
        connection.retired = true;
        internal.start_draining(connection);
    }

    /// Ends the connection once the exchanges it holds have finished: no new request is taken, and
    /// QUIC then closes with H3_NO_ERROR (RFC 9114 §5.2, RFC 9000 §10.2).
    pub fn shutdown(connection: *QuicConnection) void {
        internal.start_draining(connection);
    }

    /// Whether the caller closes the flow now: the connection is over, its CONNECTION_CLOSE is out
    /// and its closing period ran (RFC 9000 §10.2), or its transport already closed.
    pub fn should_close(connection: *const QuicConnection) bool {
        if (!connection.unreported_events.closed_reported) return false;
        return connection.closed or connection.transport.termination.state == .closed;
    }

    /// The caller's flow closed or failed. Every exchange still held ends, nothing more is read or
    /// written, and the session's secrets are wiped. A second call changes nothing.
    pub fn transport_closed(connection: *QuicConnection) void {
        if (connection.closed) return;
        if (!connection.unreported_events.closed_reported) connection.failed = true;
        connection.closed = true;
        connection.stopped = true;
        connection.close_resume();
        for (connection.slots.used()) |*slot| slot.holds_octets = false;
        quic_h3.note_heads(connection);
        connection.slots.end_all(.refused, .closed);
        connection.session.close();
        connection.wipe_ticket();
    }

    /// h3 once the handshake completed with it, or null.
    fn protocol(connection: *const QuicConnection) ?event.Protocol {
        return if (connection.started) .h3 else null;
    }

    /// The resumption ticket the `ticket` event announced, which the call hands over and clears.
    pub fn take_ticket(connection: *QuicConnection) ?tls.Ticket {
        const ticket = connection.ticket orelse return null;
        connection.wipe_ticket();
        return ticket;
    }

    fn wipe_ticket(connection: *QuicConnection) void {
        if (connection.ticket) |*held| held.wipe();
        connection.ticket = null;
        connection.unreported_events.ticket = false;
    }

    /// What a datagram or a deadline at `now_ns` may have changed: the handshake completed, a
    /// ticket arrived, h3 has events, a stream closed, or the connection ended.
    fn after_change(connection: *QuicConnection, now_ns: u64) void {
        connection.collect_ticket();
        if (!connection.started) connection.start_h3(now_ns);
        if (connection.started and !connection.stopped) quic_h3.read_events(connection, now_ns);
        quic_streamed.note_taken(connection);
        quic_streamed.release_closed(connection);
        // RFC 9000 §10: once the connection stops being active, nothing more comes on its streams.
        if (connection.transport.termination.state != .active and !connection.stopped) internal.fail(connection);
    }

    /// Starts h3 once the handshake completed with ALPN's "h3" (RFC 9114 §3.1), and says which
    /// version the connection speaks. A handshake that chose another protocol ends the connection.
    fn start_h3(connection: *QuicConnection, now_ns: u64) void {
        if (!connection.transport.handshake_complete) return;
        const selected = connection.session.provider().negotiated_alpn() orelse "";
        // RFC 9114 §3.1: an h3 connection is one whose handshake selected the "h3" token.
        if (!std.mem.eql(u8, selected, h3_alpn)) {
            internal.close_quic(connection, h3.constants.protocol.error_version_fallback);
            internal.fail(connection);
            return;
        }
        connection.h3.start(&connection.transport, now_ns) catch {
            internal.fail(connection);
            return;
        };
        connection.started = true;
        connection.unreported_events.connected = true;
    }

    fn collect_ticket(connection: *QuicConnection) void {
        const issued = connection.session.take_ticket() orelse return;
        connection.wipe_ticket();
        connection.ticket = issued;
        connection.unreported_events.ticket = true;
    }

    fn next_unreported_event(connection: *QuicConnection) ?Event {
        return connection.unreported_events.next(&connection.slots, connection.protocol(), connection.over());
    }

    /// Whether the connection carries nothing more and every exchange it held has finished.
    fn over(connection: *QuicConnection) bool {
        if (!connection.slots.idle() or connection.slots.count(.ended) > 0) return false;
        if (connection.closed or connection.stopped) return true;
        if (!connection.draining or !connection.started) return false;
        connection.finish_draining();
        return true;
    }

    /// RFC 9959 §3.1 and §3.5: what the connection observed goes to the program's provider, after
    /// the deletion a retreat asks for. The flow closing carries no instant, so the set is
    /// stamped with the latest instant the connection's controller was given.
    fn close_resume(connection: *QuicConnection) void {
        const resumes = connection.config.resumes orelse return;
        const transport = &connection.transport;
        const peer = connection.config.server_address;
        const now_ns = transport.recovery.congestion.latest_ns;
        if (transport.recovery.careful_resume.retreated) resumes.drop(peer);
        resumes.put(peer, quic.Connection.resume_state(transport, now_ns), now_ns);
    }

    /// The last exchange of a draining connection ended, so QUIC closes with H3_NO_ERROR. RFC
    /// 9114 §5.2: once "all accepted requests ... have been processed", an endpoint "MAY initiate
    /// an immediate closure", and "SHOULD use the H3_NO_ERROR error code". A client's GOAWAY would
    /// limit only server push, which colibri never allows, so none goes out.
    fn finish_draining(connection: *QuicConnection) void {
        assert(connection.draining and connection.slots.idle());
        if (connection.transport.termination.state == .active) internal.close_quic(connection, connection.h3.no_error_code());
        connection.stopped = true;
    }
};

/// RFC 9114 §3.1: the ALPN token of h3.
const h3_alpn = "h3";

test "design §8 step 17f: the QUIC connection's public functions are the calls the module's other files make" {
    const public_names = @import("core").public_names;
    try public_names.expect(QuicConnection, &.{
        "init",         "request",          "write_body",  "release_body", "cancel",
        "receive",      "send",             "deadline_ns", "on_instant",   "shutdown",
        "should_close", "transport_closed", "take_ticket",
    });
}
