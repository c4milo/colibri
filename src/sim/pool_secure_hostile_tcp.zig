//! The TCP servers of the pool secure hostile check (`pool_secure_hostile_check.zig`): one for
//! each TCP slot of the pool, each behind a TLS session of its own (`tls.record.Server`) over
//! the test identity.
//!
//! A server writes the h11 and h2 messages of the pool hostile check's servers
//! (`pool_hostile_peer_h11.zig`, `pool_hostile_peer_h2.zig`) as plaintext, seals them into
//! records of any length, and the program passes the pool the records in pieces cut at any
//! byte. The handshake selects the protocol by ALPN (RFC 7301 §3.2, RFC 9113 §3.2). Beside
//! what a cleartext server does, a server here stalls its handshake, selects from a list that
//! holds no protocol of the pool or from no list, sends close_notify or a fatal alert at any
//! point and bytes after either, and changes or adds bytes after the seal.
//!
//! A server issues a ticket when its handshake completes and at no other time: chapulin's
//! server has no call that sends one later.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const tls = @import("tls");
const identity = @import("client_trace_identity.zig");
const pool_hostile_peer = @import("pool_hostile_peer.zig");
const pool_hostile_peer_h11 = @import("pool_hostile_peer_h11.zig");
const pool_hostile_peer_h2 = @import("pool_hostile_peer_h2.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");
const pool_hostile_program_request = @import("pool_hostile_program_request.zig");

const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;
const record_header_len: usize = sim.tls_provider.constants.protocol.record_header_len;
const World = pool_secure_hostile_world.World;
const Violation = pool_secure_hostile_world.Violation;
const Server = pool_secure_hostile_world.Server;
const Connection = pool_secure_hostile_world.Connection;

/// What one step of a server did.
pub const Kind = enum(u8) { idle, connect, refuse, write, deliver, close, harm };

const tag_peer: u8 = 0xd0;
const tag_delivered: u8 = 0xd1;
const tag_handshake: u8 = 0xd2;

const Action = enum { write, deliver, close, harm };
const actions = [_]Action{ .write, .write, .write, .deliver, .deliver, .deliver, .deliver, .close, .harm };

/// The lists a server selects its protocol from, by `alpn_set_*`.
const alpn_lists = [secure.alpn_sets][]const []const u8{ &.{ "h2", "http/1.1" }, &.{ "http/1.1", "h2" }, &.{"h2"}, &.{"spdy/3"}, &.{} };
/// The key each server seals its tickets under.
const ticket_key: [tls.constants.protocol.server_key_len]u8 = @splat(ticket_key_byte);
const ticket_key_byte: u8 = 0x2b;
/// A fatal handshake_failure alert in a record with no protection (RFC 9846 §5.1, §6.2).
const alert_plain = "\x15\x03\x03\x00\x02\x02\x28";
const alerts = [_]sim.tls_provider.Alert{ .unexpected_message, .bad_record_mac, .handshake_failure, .decode_error };

/// The TLS side of one TCP server: its session, the records the pool wrote that it has not
/// opened, and the records it wrote that the pool has not consumed.
pub const TlsServer = struct {
    /// Written whole by `tls.record.Server.start` before a step reads it.
    session: tls.record.Server,
    stage: Stage,
    /// The server opens the pool's records. It stops at the first one it refuses, and at an
    /// alert.
    opens: bool,
    /// The server never answers the handshake.
    stalls: bool,
    alpn_set: usize,
    tickets: bool,
    /// The protocol the server writes, and whether its handshake selected it by ALPN.
    protocol: client.Protocol,
    selected: bool,
    input: [secure.input_len]u8,
    input_len: usize,
    cipher: [secure.cipher_len]u8,
    cipher_len: usize,
    offered_len: usize,

    pub const Stage = enum {
        handshake,
        /// The handshake completed, and the server seals what it writes.
        open,
        /// The handshake failed, or the server sent close_notify or an alert: it seals no more.
        ended,
    };

    /// Sets every field but the session, for a run that reads nothing of the run before it.
    pub fn clear(server: *TlsServer) void {
        server.input = @splat(0);
        server.cipher = @splat(0);
        server.reset();
    }

    pub fn reset(server: *TlsServer) void {
        server.stage = .handshake;
        server.opens = true;
        server.stalls = false;
        server.alpn_set = 0;
        server.tickets = true;
        server.protocol = .h11;
        server.selected = false;
        server.input_len = 0;
        server.cipher_len = 0;
        server.offered_len = 0;
    }

    /// The space for the bytes the pool writes next.
    pub fn input_free(server: *TlsServer) usize {
        return server.input.len - server.input_len;
    }

    /// Takes the bytes the program read from the pool for this server.
    pub fn take(server: *TlsServer, bytes: []const u8) void {
        assert(bytes.len <= server.input_free());
        @memcpy(server.input[server.input_len..][0..bytes.len], bytes);
        server.input_len += bytes.len;
    }

    fn consume_input(server: *TlsServer, len: usize) void {
        assert(len <= server.input_len);
        const rest = server.input_len - len;
        @memmove(server.input[0..rest], server.input[len..server.input_len]);
        server.input_len = rest;
    }

    /// Adds bytes the server's socket holds for the pool, whole or not at all.
    fn append(server: *TlsServer, bytes: []const u8) bool {
        if (bytes.len > server.cipher.len - server.cipher_len) return false;
        @memcpy(server.cipher[server.cipher_len..][0..bytes.len], bytes);
        server.cipher_len += bytes.len;
        return true;
    }

    fn consume(server: *TlsServer, len: usize) void {
        assert(len <= server.cipher_len);
        const rest = server.cipher_len - len;
        @memmove(server.cipher[0..rest], server.cipher[len..server.cipher_len]);
        server.cipher_len = rest;
        server.offered_len -|= len;
    }
};

/// Builds the TLS configuration of each list, with a ticket key and without. Each session draws
/// from the run's TLS stream (decision 175).
pub fn configure(world: *World) Violation!void {
    for (&world.server_configs, &world.server_configs_plain, alpn_lists) |*issuing, *plain, list| {
        var values: tls.Server = .{ .identities = &identity.identities, .cookie_key = &identity.cookie_key, .ticket_key = &ticket_key, .alpn = list, .crypto = identity.crypto(world.tls_source()) };
        issuing.init(values) catch return error.PoolRefused;
        values.ticket_key = null;
        plain.init(values) catch return error.PoolRefused;
    }
}

/// The pool asked for the socket of `server`: the seed draws what its TLS server is.
pub fn opened(world: *World, server: *Server) void {
    const session = world.session_of(server);
    session.reset();
    const false_list = world.one_in(secure.alpn_false_one_in) and !world.honest();
    const drawn = world.random.below(secure.alpn_sets_honest);
    const drawn_false = world.random.between(secure.alpn_sets_honest, secure.alpn_sets - 1);
    session.alpn_set = if (false_list) drawn_false else drawn;
    session.tickets = !world.one_in(secure.ticket_none_one_in);
    session.stalls = world.one_in(secure.stall_one_in) and !world.honest();
    world.counts.handshakes_stalled += @intFromBool(session.stalls);
}

pub fn step(world: *World) Violation!Kind {
    const index = drawn_server(world);
    const server = &world.servers[index];
    const kind = switch (server.socket) {
        .none => Kind.idle,
        .asked => try connect(world, server),
        .open => try act(world, server, &world.pool.tcp[index]),
    };
    world.fold(tag_peer, @intFromEnum(kind));
    return kind;
}

/// The index of a server the seed draws among those with a socket, or of any server with none.
fn drawn_server(world: *World) usize {
    const drawn = world.random.below(world.config.tcp_connections);
    var holding: usize = 0;
    for (&world.servers) |*server| holding += @intFromBool(server.socket != .none);
    if (holding == 0) return drawn;
    var skip = drawn % holding;
    for (&world.servers, 0..) |*server, index| {
        if (server.socket == .none) continue;
        if (skip == 0) return index;
        skip -= 1;
    }
    unreachable;
}

/// The program's connect ends: the socket opens and the program starts the connection, with a
/// ticket or without, or the server refuses and the program reports the transport closed
/// (`Event.open`).
fn connect(world: *World, server: *Server) Violation!Kind {
    const refuses = world.one_in(limits.refuse_one_in);
    const waits = world.one_in(limits.wait_one_in);
    if (!world.honest() and refuses) {
        world.pool.transport_closed(server.handle);
        world.drop_server(server);
        world.counts.connects_refused += 1;
        return .refuse;
    }
    if (!world.honest() and waits) return .idle;
    const session = world.session_of(server);
    const config = if (session.tickets) &world.server_configs[session.alpn_set] else &world.server_configs_plain[session.alpn_set];
    session.session.start(config, world.now_seconds()) catch return error.PoolRefused;
    const offer = offered_ticket(world, .tcp);
    world.pool.start_tcp(server.handle, world.now_seconds(), offer) catch |refusal| {
        // `StartError.TlsRefused`: chapulin refused the ticket. It refuses no start without one.
        if (refusal != error.TlsRefused or offer == null) return error.ResultWrong;
        world.counts.starts_refused += 1;
        world.drop_server(server);
        return .refuse;
    };
    server.socket = .open;
    return .connect;
}

/// The ticket the program offers a new connection of `transport`: none, the last one a
/// connection of that transport gave, or, in a seed that is not honest, the other transport's
/// or one with an age past a ticket's seven days (RFC 9846 §4.7.1), which the start refuses or
/// the server declines.
pub fn offered_ticket(world: *World, transport: client.Transport) ?tls.Resumption {
    const offers = world.one_in(secure.resume_one_in);
    const falsely = world.one_in(secure.resume_false_one_in) and !world.honest();
    const other = world.coin();
    if (!offers) return null;
    const own = @intFromEnum(transport);
    const kept = &world.kept[if (falsely and other) World.transports - 1 - own else own];
    if (!kept.held) return null;
    const age_ms = (world.now_ns - kept.taken_ns) / limits.millisecond_ns;
    world.counts.resumes_offered += 1;
    return .{ .ticket = &kept.ticket, .age_ms = if (falsely and !other) secure.age_false_ms else age_ms };
}

fn act(world: *World, server: *Server, connection: *Connection) Violation!Kind {
    const session = world.session_of(server);
    try pump(world, session, server.connected);
    switch (world.pick(Action, &actions)) {
        .write => {
            write(world, server, session, connection);
            seal(world, server, session);
            return .write;
        },
        .deliver => return deliver(world, server, session),
        .close => {
            if (world.honest() or !world.one_in(limits.close_one_in)) return .idle;
            // The server closed its socket: the program read the end or an error, and says so.
            pool_hostile_program_request.end_transport(world, server.handle);
            world.drop_server(server);
            return .close;
        },
        .harm => return harm(world, server, session),
    }
}

/// Reads what the pool wrote: the handshake's flights, then records.
fn pump(world: *World, session: *TlsServer, connected: bool) Violation!void {
    if (session.stalls) return;
    if (session.stage == .handshake) return handshake(world, session, connected);
    try open_records(world, session);
}

fn handshake(world: *World, session: *TlsServer, connected: bool) Violation!void {
    if (session.input_len == 0) return;
    const progress = session.session.handshake(session.input[0..session.input_len], &world.scratch) catch {
        // RFC 9846 §6.2: the alert that says why goes out before the server stops.
        _ = session.append(world.scratch[0..session.session.failure_written()]);
        session.stage = .ended;
        session.opens = false;
        world.counts.handshakes_failed += 1;
        world.fold(tag_handshake, 0);
        // An honest server holds a protocol of the pool, and the program changes no byte. A
        // pool that was shut down may end a handshake.
        if (world.honest() and !world.shut_down) return error.HonestHandshakeFailed;
        return;
    };
    session.consume_input(progress.consumed);
    if (!session.append(world.scratch[0..progress.written])) return error.PoolRefused;
    if (!progress.complete) return;
    session.stage = .open;
    try select(session, connected);
    world.counts.handshakes += 1;
    world.counts.resumed += @intFromBool(session.session.resumed());
    world.fold(tag_handshake, 1 + @as(u64, @intFromBool(session.session.resumed())));
}

/// The server's handshake completed: it writes the protocol ALPN selected (RFC 7301 §3.2). A
/// pool that reported `connected` before named the same one. With no protocol selected, the
/// server writes the one the pool named, or h11.
fn select(session: *TlsServer, connected: bool) Violation!void {
    const name = session.session.provider().negotiated_alpn() orelse return;
    const protocol: client.Protocol = if (std.mem.eql(u8, name, "h2")) .h2 else .h11;
    if (connected and session.protocol != protocol) return error.ConnectedWrong;
    session.protocol = protocol;
    session.selected = true;
}

/// Opens each whole record the pool wrote, and drops its plaintext: a server learns the
/// requests from the pool's own fields (`pool_hostile_peer.next_request`).
fn open_records(world: *World, session: *TlsServer) Violation!void {
    if (!session.opens) {
        session.input_len = 0;
        return;
    }
    const provider = session.session.provider();
    // Bounded: each pass opens a record, or stops.
    for (0..secure.opens_max) |_| {
        const record = provider.decrypt_record(session.input[0..session.input_len], &world.scratch) catch {
            session.opens = false;
            world.counts.records_refused += 1;
            if (world.honest()) return error.HonestRecordRefused;
            return;
        };
        if (record.content == .incomplete) return;
        session.consume_input(record.consumed);
        world.counts.records_opened += 1;
        if (record.content == .alert) {
            session.opens = false;
            return;
        }
    }
}

/// Writes plaintext of the protocol the handshake selected.
fn write(world: *World, server: *Server, session: *TlsServer, connection: *Connection) void {
    if (session.stage != .open) return;
    world.protocol = session.protocol;
    if (session.protocol == .h11) pool_hostile_peer_h11.write(world, server, connection) else pool_hostile_peer_h2.write(world, server, connection);
}

/// Seals plaintext the server wrote into records of drawn lengths, at most `seals_max` of them.
fn seal(world: *World, server: *Server, session: *TlsServer) void {
    if (session.stage != .open) return;
    const provider = session.session.provider();
    for (0..secure.seals_max) |_| {
        if (server.wire_len == 0) return;
        const drawn = world.pick(usize, &secure.seal_lens);
        const space = @min(session.cipher.len - session.cipher_len, world.scratch.len);
        const chunk = @min(@min(drawn, server.wire_len), provider.writable_len(space));
        if (chunk == 0) return;
        if (!seal_one(world, session, server.wire[0..chunk])) return;
        server.consume(chunk);
    }
}

/// Seals one record over `plaintext`, where it lies after the record's header (decision 182).
fn seal_one(world: *World, session: *TlsServer, plaintext: []const u8) bool {
    const provider = session.session.provider();
    @memcpy(world.scratch[record_header_len..][0..plaintext.len], plaintext);
    const written = provider.encrypt_record(&world.scratch, plaintext.len) catch return false;
    assert(session.append(world.scratch[0..written]));
    world.counts.records_sealed += 1;
    return true;
}

/// The program read bytes from its socket and passes them to the pool: all the socket held, or
/// a part cut at any byte. It offers again each byte it offered before that the pool did not
/// consume (`ConnectionPool.release_body`).
fn deliver(world: *World, server: *Server, session: *TlsServer) Violation!Kind {
    if (session.cipher_len == 0) return .idle;
    const part = world.one_in(limits.deliver_part_one_in);
    const none = world.one_in(limits.deliver_none_one_in);
    if (none and !world.honest()) return .idle;
    const len = if (part) world.random.between(@max(session.offered_len, 1), session.cipher_len) else session.cipher_len;
    const handle = server.handle;
    const consumed = try world.receive(.{ .stream = .{ .connection = handle, .bytes = session.cipher[0..len] } });
    world.fold(tag_delivered, len);
    // The call's event may be this connection's `close`, after which the program holds none of
    // its bytes.
    if (server.socket == .none or server.handle != handle) return .deliver;
    session.offered_len = len;
    session.consume(consumed);
    return .deliver;
}

/// What a server does that no honest one does.
const Harm = enum {
    /// Changes one bit of a record the pool has not consumed.
    damage,
    /// Writes bytes that are no record.
    garbage,
    /// Sends close_notify (RFC 9846 §6.1). The server may write more bytes after it.
    notify,
    /// Sends a fatal alert under the session's keys, and one with no protection.
    fail,
    alert_plain,
    /// Seals a record of application data with no byte (RFC 9846 §5.4).
    empty,
    /// Reads no more of what the pool writes.
    deaf,
};

fn harm(world: *World, server: *Server, session: *TlsServer) Violation!Kind {
    const drawn = world.pick(Harm, std.enums.values(Harm));
    const alert = world.pick(sim.tls_provider.Alert, &alerts);
    if (world.honest() or !world.one_in(secure.harm_one_in)) return .idle;
    switch (drawn) {
        .damage => {
            if (session.cipher_len == 0) return .idle;
            pool_hostile_peer.falsify(world, session.cipher[0..session.cipher_len]);
            world.counts.wire_damaged += 1;
        },
        .garbage => {
            var bytes: [secure.garbage_len]u8 = undefined;
            for (&bytes) |*byte| byte.* = @truncate(world.random.next());
            world.counts.wire_damaged += @intFromBool(session.append(&bytes));
        },
        .notify => try close_notify(world, session),
        .fail => try fail(world, session, alert),
        .alert_plain => world.counts.alerts += @intFromBool(session.append(alert_plain)),
        .empty => {
            if (session.stage != .open) return .idle;
            _ = seal_one(world, session, "");
        },
        .deaf => server.reads = false,
    }
    return .harm;
}

fn close_notify(world: *World, session: *TlsServer) Violation!void {
    if (session.stage != .open) return;
    const written = session.session.provider().send_close_notify(&world.scratch) catch return;
    _ = session.append(world.scratch[0..written]);
    session.stage = .ended;
    world.counts.close_notifies += 1;
}

fn fail(world: *World, session: *TlsServer, alert: sim.tls_provider.Alert) Violation!void {
    if (session.stage != .open) return;
    const written = session.session.fail(alert, &world.scratch) catch return;
    _ = session.append(world.scratch[0..written]);
    session.stage = .ended;
    session.opens = false;
    world.counts.alerts += 1;
}
