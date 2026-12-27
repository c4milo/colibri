//! The QUIC server of the pool secure hostile check (`pool_secure_hostile_check.zig`): colibri's
//! own `quic.Connection` and `h3.Connection` in the server's role, behind `tls.quic.Server`
//! over the test identity. A server cannot seal a packet under keys it does not hold, so an
//! honest stack writes each packet, and the hostility lies in what the server does with it and
//! in what the program does with each datagram.
//!
//! The server reads the pool's requests with h3 and answers them
//! (`pool_secure_hostile_quic_reply.zig`). It also stalls its handshake, selects no protocol
//! of the pool, grants small flow limits, reads no datagram, writes none, sends GOAWAY, resets
//! and stops streams, and closes the connection at any point. The program passes each datagram
//! the server wrote whole, cut, padded, changed, twice, out of order, from another address, or
//! not at all.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const quic = @import("quic");
const h3 = @import("h3");
const tls = @import("tls");
const identity = @import("client_trace_identity.zig");
const pool_hostile_ledger = @import("pool_hostile_ledger.zig");
const pool_hostile_peer = @import("pool_hostile_peer.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");
const pool_hostile_program_request = @import("pool_hostile_program_request.zig");
const pool_secure_hostile_tcp = @import("pool_secure_hostile_tcp.zig");
const pool_secure_hostile_quic_reply = @import("pool_secure_hostile_quic_reply.zig");

const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;
const World = pool_secure_hostile_world.World;
const Violation = pool_secure_hostile_world.Violation;
pub const Reply = pool_secure_hostile_quic_reply.Reply;

/// What one step of the server did.
pub const Kind = enum(u8) { idle, connect, refuse, serve, deliver, close, harm };

const tag_peer: u8 = 0xd8;
const tag_delivered: u8 = 0xd9;

const Action = enum { serve, deliver, close, harm };
const actions = [_]Action{ .serve, .serve, .serve, .deliver, .deliver, .deliver, .deliver, .close, .harm };

const server_id: [secure.id_len]u8 = @splat(server_id_byte);
const server_id_byte: u8 = 0x5e;
const ticket_key: [tls.constants.protocol.server_key_len]u8 = @splat(ticket_key_byte);
const ticket_key_byte: u8 = 0x3c;
/// The lists the server selects its protocol from: h3 with a ticket key, h3 without, and a
/// protocol no pool offers (RFC 9114 §3.1).
const config_sets: usize = 3;
const config_issuing: usize = 0;
const config_plain: usize = 1;
const config_other: usize = 2;
const alpn_h3 = [_][]const u8{"h3"};
const alpn_other = [_][]const u8{"hq-interop"};
/// RFC 9000 §20.1: PROTOCOL_VIOLATION, which a server closes with here.
const error_protocol_violation: u64 = 0x0a;

/// One datagram the server wrote that the program has not passed to the pool.
const Queued = struct {
    bytes: [secure.datagram_len]u8,
    len: usize,
};

/// How much of what the pool writes the server reads.
const Hearing = enum {
    all,
    /// No datagram, so its handshake never starts (RFC 9000 §7).
    none,
    /// None once the handshake completed, so the server acknowledges nothing after it.
    handshake,
};

pub const QuicServer = struct {
    socket: pool_hostile_ledger.Server.Socket,
    handle: client.ConnectionHandle,
    /// The address the `open` event named, which each datagram comes from.
    to: client.Address,
    connected: bool,
    config_set: usize,
    hearing: Hearing,
    /// The server writes no datagram.
    silent: bool,
    /// The server grants small flow limits (RFC 9000 §4).
    small: bool,
    started: bool,
    h3_started: bool,
    /// h3 or QUIC failed at the server, which then reads no more.
    failed: bool,
    /// The connection asked for more responses than the server holds, so the life ends.
    spent: bool,
    replies: [secure.quic_replies_max]Reply,
    replies_len: usize,
    queue: [secure.queue_max]Queued,
    queue_len: usize,
    original_id: [secure.id_len]u8,
    peer_id: [secure.id_len]u8,
    /// Each is written whole by its `init` or `start` before a step reads it.
    configs: [config_sets]tls.quic.ServerConfig,
    connection: quic.Connection,
    session: tls.quic.Server,
    send_scratch: quic.Connection.SendScratch(.{}),
    scratch: quic.Connection.ReceiveScratch,
    pool: quic.ReceivePool(.{}),
    h3: h3.Connection,
    section: h3.http.FieldSection,
    body: [secure.h3_body_len]u8,

    /// Builds the TLS configuration of each list, whose sessions draw from the run's TLS stream
    /// (decision 175).
    pub fn configure(server: *QuicServer, world: *World) Violation!void {
        for (&server.queue) |*queued| queued.* = .{ .bytes = @splat(0), .len = 0 };
        for (&server.replies) |*reply| reply.clear();
        server.body = @splat(0);
        for (&server.configs, 0..) |*config, index| {
            config.init(.{
                .identities = &identity.identities,
                .cookie_key = &identity.cookie_key,
                .ticket_key = if (index == config_issuing) &ticket_key else null,
                .alpn = if (index == config_other) &alpn_other else &alpn_h3,
                .crypto = identity.crypto(world.tls_source()),
            }) catch return error.PoolRefused;
        }
    }

    pub fn reset(server: *QuicServer) void {
        server.socket = .none;
        server.handle = .{ .slot = 0, .generation = 0 };
        server.to = .{};
        server.connected = false;
        server.config_set = config_issuing;
        server.hearing = .all;
        server.silent = false;
        server.small = false;
        server.started = false;
        server.h3_started = false;
        server.failed = false;
        server.spent = false;
        server.replies_len = 0;
        server.queue_len = 0;
        server.original_id = @splat(0);
        server.peer_id = @splat(0);
    }

    /// The pool asked for the UDP flow: the seed draws what its server is.
    pub fn opened(server: *QuicServer, world: *World, open: *const client.Open) void {
        server.reset();
        server.socket = .asked;
        server.handle = open.connection;
        server.to = open.to;
        const other = world.one_in(secure.alpn_false_one_in);
        const plain = world.one_in(secure.ticket_none_one_in);
        const deaf = world.one_in(secure.deaf_one_in);
        const deaf_whole = world.coin();
        const silent = world.one_in(secure.silent_one_in);
        const small = world.one_in(secure.small_one_in);
        server.config_set = if (plain) config_plain else config_issuing;
        if (world.honest()) return;
        if (other) server.config_set = config_other;
        if (deaf) server.hearing = if (deaf_whole) .none else .handshake;
        server.silent = silent;
        server.small = small;
        world.counts.handshakes_stalled += @intFromBool(server.hearing == .none or silent);
    }

    /// Whether the server's handshake selected h3 and issues a ticket.
    pub fn issues_tickets(server: *const QuicServer) bool {
        return server.config_set == config_issuing;
    }

    fn active(server: *const QuicServer) bool {
        return server.started and server.connection.termination.state == .active;
    }

    /// Takes one datagram the pool wrote. The first starts the connection (RFC 9000 §7.2).
    pub fn take(server: *QuicServer, world: *World, bytes: []u8) void {
        if (server.hearing == .none) return;
        if (server.hearing == .handshake and server.started and server.connection.handshake_complete) return;
        if (!server.started) server.start(world, bytes) catch return;
        _ = quic.Connection.receive(&server.connection, server.session.suite(), server.session.provider(), .{ .octets = bytes, .now_ns = world.now_ns, .ecn = .not_ect }, &server.scratch) catch return;
    }

    fn start(server: *QuicServer, world: *World, first: []const u8) !void {
        const parsed = try quic.packet.header.read(first, secure.id_len);
        if (parsed != .long) return error.NotInitial;
        const long = parsed.long;
        if (long.dcid.len != secure.id_len or long.scid.len != secure.id_len) return error.NotInitial;
        @memcpy(&server.original_id, long.dcid);
        @memcpy(&server.peer_id, long.scid);
        server.connection.init(.{
            .role = .server,
            .local_parameters = server.parameters(world),
            .now_ns = world.now_ns,
            .identity = .{ .local_initial_source = &server_id, .original_destination = &server.original_id, .peer_initial_source = &server.peer_id },
            .receive = server.pool.storage(),
        });
        server.session.start(&server.configs[server.config_set], world.now_seconds(), .v1);
        server.send_scratch = .{};
        server.h3.init(.{ .role = .server });
        var encoded: [secure.parameters_len]u8 = undefined;
        var writer = quic.core.Writer.init(&encoded);
        try quic.transport_parameters.write(&writer, &server.connection.local_parameters, .server);
        try server.session.provider().set_transport_params(writer.written());
        const suite = server.session.suite();
        try suite.vtable.install_initial_keys(suite.context, .server, &server.original_id);
        server.started = true;
    }

    /// What the server grants the pool (RFC 9000 §18.2): windows that hold each request, or, for
    /// a server that grants little, a drawn few bytes and streams.
    fn parameters(server: *const QuicServer, world: *World) quic.transport_parameters.Parameters {
        var held = quic.transport_parameters.Parameters.initial();
        const data = world.pick(u64, &secure.windows_small);
        const stream = world.pick(u64, &secure.windows_small);
        const streams = world.pick(u64, &secure.streams_small);
        held.initial_max_data = if (server.small) data else secure.window;
        held.initial_max_stream_data_bidi_remote = if (server.small) stream else secure.stream_window;
        held.initial_max_stream_data_bidi_local = secure.stream_window;
        held.initial_max_stream_data_uni = secure.stream_window;
        held.initial_max_streams_bidi = if (server.small) streams else secure.quic_replies_max;
        held.initial_max_streams_uni = h3.constants.limits.uni_streams_max;
        held.max_idle_timeout_ms = secure.idle_timeout_ms;
        return held;
    }

    /// Fires the server's deadline once the instant reached it.
    fn tick(server: *QuicServer, now_ns: u64) void {
        if (!server.started) return;
        const deadline = quic.Connection.deadline(&server.connection) orelse return;
        if (deadline.at_ns > now_ns) return;
        _ = quic.Connection.on_instant(&server.connection, server.session.suite(), &server.scratch.recovery, now_ns) catch {};
    }

    /// Starts h3 once the handshake completed, and reads each event h3 has: a request's head and
    /// its end.
    fn read(server: *QuicServer, world: *World) void {
        if (!server.active() or server.failed or !server.connection.handshake_complete) return;
        if (!server.h3_started) {
            server.h3.start(&server.connection, world.now_ns) catch {
                server.failed = true;
                return;
            };
            server.h3_started = true;
            world.counts.quic_handshakes += 1;
        }
        // Bounded: each event reads bytes the connection holds or ends a stream.
        for (0..secure.h3_events_max) |_| {
            const read_event = server.h3.receive(&server.connection, &server.body, world.now_ns) catch {
                server.failed = true;
                return;
            };
            switch (read_event orelse return) {
                .request => |held| server.note(held.stream_id, held.end),
                .end => |id| if (server.reply_of(id)) |reply| {
                    reply.ended = true;
                },
                else => {},
            }
        }
    }

    fn note(server: *QuicServer, stream_id: u64, ended: bool) void {
        if (server.replies_len == server.replies.len) {
            server.spent = true;
            return;
        }
        const reply = &server.replies[server.replies_len];
        reply.clear();
        reply.stream_id = stream_id;
        reply.ended = ended;
        server.replies_len += 1;
    }

    pub fn reply_of(server: *QuicServer, stream_id: u64) ?*Reply {
        for (server.replies[0..server.replies_len]) |*reply| {
            if (reply.stream_id == stream_id) return reply;
        }
        return null;
    }

    /// Writes the datagrams the server has to send into its queue, at most `datagrams_step_max`.
    fn flush(server: *QuicServer, now_ns: u64) void {
        if (!server.started or server.silent) return;
        const provider = server.h3.provider(.{ .context = server, .vtable = &pool_secure_hostile_quic_reply.vtable });
        for (0..secure.datagrams_step_max) |_| {
            if (server.queue_len == server.queue.len) return;
            const queued = &server.queue[server.queue_len];
            const sent = quic.Connection.send(&server.connection, server.session.suite(), server.session.provider(), provider, .{}, &server.send_scratch, &queued.bytes, now_ns) catch return;
            const held = sent orelse return;
            queued.len = held.len;
            server.queue_len += 1;
        }
    }

    fn pop(server: *QuicServer, index: usize) void {
        assert(index < server.queue_len);
        for (index..server.queue_len - 1) |at| server.queue[at] = server.queue[at + 1];
        server.queue_len -= 1;
    }
};

pub fn step(world: *World) Violation!Kind {
    const kind = switch (world.quic.socket) {
        .none => Kind.idle,
        .asked => try connect(world),
        .open => try act(world),
    };
    world.fold(tag_peer, @intFromEnum(kind));
    return kind;
}

/// The program opened the UDP flow and starts the connection, with a ticket or without, or it
/// could not open the flow and says so (`Event.open`).
fn connect(world: *World) Violation!Kind {
    const server = &world.quic;
    const refuses = world.one_in(limits.refuse_one_in);
    const waits = world.one_in(limits.wait_one_in);
    if (!world.honest() and refuses) {
        world.pool.transport_failed(server.handle);
        world.drop_quic();
        world.counts.connects_refused += 1;
        return .refuse;
    }
    if (!world.honest() and waits) return .idle;
    const offer = pool_secure_hostile_tcp.offered_ticket(world, .quic);
    world.pool.start_quic(world.now_seconds(), world.now_ns, offer) catch |refusal| {
        // `StartError.TlsRefused`: chapulin refused the ticket. It refuses no start without one.
        if (refusal != error.TlsRefused or offer == null) return error.ResultWrong;
        world.counts.starts_refused += 1;
        world.drop_quic();
        return .refuse;
    };
    server.socket = .open;
    return .connect;
}

fn act(world: *World) Violation!Kind {
    const server = &world.quic;
    server.tick(world.now_ns);
    switch (world.pick(Action, &actions)) {
        .serve => {
            server.read(world);
            pool_secure_hostile_quic_reply.answer(world, server);
            server.flush(world.now_ns);
            return .serve;
        },
        .deliver => return deliver(world),
        .close => {
            if (world.honest() or !world.one_in(limits.close_one_in)) return .idle;
            // The program closed its UDP flow, or it failed, and says so.
            pool_hostile_program_request.end_transport(world, server.handle);
            world.drop_quic();
            return .close;
        },
        .harm => return harm(world),
    }
}

/// What the program does with the datagram it read.
const Fate = enum {
    whole,
    /// Passes none of it.
    drop,
    /// Passes it and keeps it, so it passes it again.
    twice,
    /// Passes the last datagram the server wrote before the first.
    late,
    /// Passes its first bytes alone, and none of its bytes.
    cut,
    empty,
    /// Passes it with one bit changed, and with bytes after it.
    changed,
    padded,
    /// Says another address sent it (RFC 9000 §9).
    stranger,
};

/// Passes the pool one datagram the server wrote. A seed that is not honest draws another fate
/// than `whole` once in `datagram_fate_one_in`.
fn deliver(world: *World) Violation!Kind {
    const server = &world.quic;
    if (server.queue_len == 0) return .idle;
    const drawn = world.pick(Fate, std.enums.values(Fate));
    const false_fate = world.one_in(secure.datagram_fate_one_in) and !world.honest();
    const fate: Fate = if (false_fate) drawn else .whole;
    const index = if (fate == .late) server.queue_len - 1 else 0;
    var bytes: [secure.datagram_len + secure.garbage_len]u8 = @splat(0);
    var len = server.queue[index].len;
    @memcpy(bytes[0..len], server.queue[index].bytes[0..len]);
    if (fate != .twice) server.pop(index);
    world.counts.datagrams_false += @intFromBool(fate != .whole);
    switch (fate) {
        .drop => return .deliver,
        .cut => len = world.random.below(len),
        .empty => len = 0,
        .changed => pool_hostile_peer.falsify(world, bytes[0..len]),
        .padded => len += secure.garbage_len,
        .whole, .twice, .late, .stranger => {},
    }
    var from = server.to;
    if (fate == .stranger) from.port +%= 1;
    try pass(world, bytes[0..len], from);
    return .deliver;
}

fn pass(world: *World, bytes: []u8, from: client.Address) Violation!void {
    _ = try world.receive(.{ .datagram = .{ .bytes = bytes, .from = from } });
    world.counts.datagrams_in += 1;
    world.fold(tag_delivered, bytes.len);
}

/// What a server does that no honest one does.
const Harm = enum {
    /// Sends GOAWAY (RFC 9114 §5.2).
    goaway,
    /// Closes the connection with a transport error and with an application error (RFC 9000
    /// §10.2).
    close_transport,
    close_application,
    /// Resets a request stream and asks the pool to stop it (RFC 9114 §4.1.1), or asks only
    /// that the pool stop sending.
    reset,
    stop,
    /// Writes a datagram that is no packet.
    garbage,
    /// Reads no more datagrams, and writes no more.
    deaf,
    silent,
};

fn harm(world: *World) Violation!Kind {
    const server = &world.quic;
    const drawn = world.pick(Harm, std.enums.values(Harm));
    const reply_index = world.random.below(secure.quic_replies_max);
    if (world.honest() or !world.one_in(secure.harm_one_in)) return .idle;
    switch (drawn) {
        .goaway => if (server.active() and server.h3_started and !server.failed) {
            server.h3.shutdown(&server.connection, world.now_ns) catch {};
            world.counts.goaways += 1;
        },
        .close_transport, .close_application => close(world, drawn == .close_transport),
        .reset, .stop => pool_secure_hostile_quic_reply.refuse(world, server, reply_index, drawn == .reset),
        .garbage => garbage(world),
        .deaf => server.hearing = .none,
        .silent => server.silent = true,
    }
    return .harm;
}

fn close(world: *World, transport: bool) void {
    const server = &world.quic;
    if (!server.active()) return;
    if (transport) {
        quic.Connection.initiate_close(&server.connection, .{ .layer = .transport, .error_code = error_protocol_violation, .frame_type = 0, .reason = "" });
    } else {
        quic.Connection.initiate_close(&server.connection, .{ .layer = .application, .error_code = h3.constants.protocol.error_internal, .frame_type = null, .reason = "" });
    }
    world.counts.quic_closes += 1;
}

fn garbage(world: *World) void {
    const server = &world.quic;
    if (server.queue_len == server.queue.len) return;
    const queued = &server.queue[server.queue_len];
    queued.len = world.random.between(1, secure.datagram_len);
    for (queued.bytes[0..queued.len]) |*byte| byte.* = @truncate(world.random.next());
    server.queue_len += 1;
    world.counts.datagrams_false += 1;
}
