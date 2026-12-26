//! The state of one run of the engine secure hostile check (`engine_secure_hostile_check.zig`):
//! the driver of the engine hostile check (`engine_hostile_world.zig`), and what TLS and QUIC
//! add to it. One `server.Engine` holds TCP slots, which serve h11 and h2 over TLS, and QUIC
//! slots, which serve h3.
//!
//! The engine runs chapulin, so each peer runs chapulin too: a TCP peer holds a
//! `tls.record.Client` (`engine_secure_hostile_session.zig`), and a QUIC peer holds a
//! `quic.Connection` with a `tls.quic.Client` (`engine_secure_hostile_datagram.zig`). Each
//! session draws from a stream of the seed (decision 175), so one seed replays.
//!
//! A program learns of a QUIC connection from the events that name it. So the driver keeps the
//! handle of each QUIC connection an event named, until its `ended`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const server = @import("server");
const tls = @import("tls");
const identity = @import("client_trace_identity.zig");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_secure_hostile_session = @import("engine_secure_hostile_session.zig");
const engine_secure_hostile_datagram = @import("engine_secure_hostile_datagram.zig");

const Random = sim.Random;
const base = sim.constants.engine_hostile;
const limits = sim.constants.engine_secure_hostile;

pub const World = engine_hostile_world.World;
pub const Peer = engine_hostile_world.Peer;
pub const Plan = engine_hostile_world.Plan;
pub const ConnectionHandle = engine_hostile_world.ConnectionHandle;
pub const Session = engine_secure_hostile_session.Session;
pub const Endpoint = engine_secure_hostile_datagram.Endpoint;

/// Prints each step's kind as it ends, and what each QUIC peer did to a stream, for a person
/// who reads the order of calls before a halt.
pub const trace = false;

pub const Violation = engine_hostile_world.Violation || error{
    /// In an honest seed a peer's TLS session or QUIC connection failed: the engine wrote what
    /// chapulin or colibri's own QUIC refuses.
    PeerSessionFailed,
    /// A peer's session read a record or a datagram that the program did not take from the
    /// engine for it.
    OutputMisplaced,
    /// The bytes `output_stream` returned changed before their `sent_stream` (decision 176).
    OutputNotKept,
    /// `send_datagram` wrote past its space, or returned bytes outside it.
    DatagramPastBuffer,
    /// `send_datagram` named an address that no peer sent from.
    DatagramToNoPeer,
    /// `receive` did not take a datagram whole.
    DatagramNotTaken,
    /// A TCP call by the handle of a QUIC connection was taken.
    DatagramCallTaken,
};

/// What a run did that the engine hostile check's counts do not hold.
pub const Counts = struct {
    /// TCP connections over TLS and in cleartext, the handshakes that completed, those a ticket
    /// authenticated (RFC 9846 §2.2), and the sessions that failed.
    sessions: u64 = 0,
    cleartext: u64 = 0,
    handshakes: u64 = 0,
    resumed: u64 = 0,
    sessions_failed: u64 = 0,
    /// Records the peers sealed, and what the peers read of the engine's: records of data, records
    /// without data, tickets, the engine's close_notify and its other alerts.
    records_sealed: u64 = 0,
    records_read: u64 = 0,
    records_without_data: u64 = 0,
    tickets: u64 = 0,
    close_notifies_read: u64 = 0,
    alerts_read: u64 = 0,
    /// QUIC connections the peers started, their handshakes that completed, those that closed
    /// or failed, and those the engine reported.
    connections: u64 = 0,
    connections_complete: u64 = 0,
    connections_closed: u64 = 0,
    connections_reported: u64 = 0,
    connections_ended: u64 = 0,
    /// Datagrams the engine took, those among them that no peer's QUIC wrote, the datagrams the
    /// engine wrote, and those among them of no connection: Version Negotiation and Retry.
    datagrams_in: u64 = 0,
    datagrams_false: u64 = 0,
    datagrams_out: u64 = 0,
    datagrams_stateless: u64 = 0,
    /// The peers' Retry packets taken (RFC 9000 §8.1.2).
    retries: u64 = 0,
    /// Request streams the peers opened, streams they reset or stopped, and bytes they read.
    streams: u64 = 0,
    streams_cut: u64 = 0,
    stream_bytes_read: u64 = 0,
    /// Responses a peer's h3 refused as malformed (RFC 9114 §4.1.2).
    responses_refused: u64 = 0,
    /// The program's calls that QUIC alone has.
    datagram_calls: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// The protocols a peer's ClientHello offers (RFC 7301 §3.1): one of them, both, or none.
pub const Offer = enum(u8) { h11, h2, both, none };

const alpn_h11 = [_][]const u8{sim.tls_provider.constants.protocol.alpn_http_1_1};
const alpn_h2 = [_][]const u8{&sim.tls_provider.constants.protocol.alpn_h2};
const alpn_both = [_][]const u8{ &sim.tls_provider.constants.protocol.alpn_h2, sim.tls_provider.constants.protocol.alpn_http_1_1 };

fn alpn_of(offer: Offer) []const []const u8 {
    return switch (offer) {
        .h11 => &alpn_h11,
        .h2 => &alpn_h2,
        .both => &alpn_both,
        .none => &.{},
    };
}

const offers = std.meta.fields(Offer).len;

/// The key the engine seals its tickets under, and the key of its Retry tokens (decision 55).
const ticket_key: [tls.constants.protocol.server_key_len]u8 = @splat(ticket_key_octet);
const ticket_key_octet: u8 = 0x29;
const token_key: [tls.quic.token_key_len]u8 = @splat(token_key_octet);
const token_key_octet: u8 = 0x31;

pub const Secure = struct {
    world: World,
    /// The engine's TLS sessions of its TCP slots (decision 167).
    tls_buffer: [server.Config.tls_buffer_len(base.slots)]u8,
    retry: tls.quic.Retry,
    /// The streams the engine's sessions and the peers' draw from (decision 175).
    server_random: Random,
    client_random: Random,
    client_configs: [offers]tls.record.ClientConfig,
    sessions: [base.peers]Session,
    /// The latest ticket a peer's session took, and the instant it took it at.
    ticket: ?tls.Ticket,
    ticket_ns: u64,
    /// Where a peer's session opens a record.
    plain: [sim.tls_provider.constants.protocol.record_ciphertext_len_max]u8,
    endpoints: [limits.datagram_peers]Endpoint,
    /// The handle of the connection in each QUIC slot that an event named, or generation 0, and
    /// the handles whose `ended` came, the latest last to be replaced.
    datagram_live: [base.datagram_slots]ConnectionHandle,
    datagram_ended: [base.ended_connections_max]ConnectionHandle,
    datagram_ended_len: u32,
    datagram_ended_next: u32,
    /// The next connection a QUIC peer starts, which its connection IDs carry.
    datagram_serial: u64,
    datagram: [limits.datagram_space_len + base.guard_len]u8,
    /// Where a peer writes a datagram, and the copy of one it sends twice.
    packet: [limits.datagram_space_len]u8,
    replay: [limits.datagram_space_len]u8,
    /// The requests that ended `peer_reset` in an honest seed after a peer refused a response.
    resets_excused: u64,
    /// What a hook found, which the step that called it returns.
    violation: ?Violation,
    counts: Counts,

    /// The driver that `world` is placed in.
    pub fn of(world: *World) *Secure {
        return @alignCast(@fieldParentPtr("world", world));
    }

    pub fn of_const(world: *const World) *const Secure {
        return @alignCast(@fieldParentPtr("world", world));
    }

    /// Sets every field of the driver, so a run reads nothing of the run before it.
    pub fn init(secure: *Secure, plan: Plan, random: Random) Violation!void {
        secure.world.init(plan, random);
        secure.world.secure = &hooks;
        var seeds = random;
        secure.server_random = Random.init(seeds.next());
        secure.client_random = Random.init(seeds.next());
        secure.tls_buffer = @splat(0);
        secure.retry = .{ .crypto = identity.crypto(.init(&secure.server_random, fill)), .key = &token_key, .lifetime_seconds = limits.retry_lifetime_seconds };
        for (&secure.client_configs, std.enums.values(Offer)) |*config, offer| {
            config.init(.{
                .trust = .{ .web_pki = .{ .anchors = &identity.anchors, .server_name = identity.authority } },
                .alpn = alpn_of(offer),
                .crypto = identity.crypto(.init(&secure.client_random, fill)),
            }) catch return error.EngineRefused;
        }
        for (&secure.sessions) |*session| session.init();
        for (&secure.endpoints, 0..) |*endpoint, index| endpoint.init(index);
        secure.ticket = null;
        secure.ticket_ns = 0;
        secure.plain = @splat(0);
        secure.datagram = @splat(engine_hostile_world.guard_byte);
        secure.packet = @splat(0);
        secure.replay = @splat(0);
        secure.datagram_serial = 0;
        secure.violation = null;
        secure.resets_excused = 0;
        secure.counts = .{};
        secure.reset_ledger();
    }

    fn reset_ledger(secure: *Secure) void {
        secure.datagram_live = @splat(.{ .slot = 0, .generation = 0 });
        secure.datagram_ended = @splat(.{ .slot = 0, .generation = 0 });
        secure.datagram_ended_len = 0;
        secure.datagram_ended_next = 0;
    }

    /// Starts an engine that holds no connection, with a TLS identity, over the one before. The
    /// peers' sessions and connections of the engine before go on, and the new engine knows
    /// none of them.
    pub fn start_life(secure: *Secure) Violation!void {
        const world = &secure.world;
        // The engine before reported `closed`, or took the steps after its `shutdown`: its
        // connections name nothing in the new one.
        for (&world.peers, &secure.sessions) |*peer, *session| {
            if (peer.socket != .none) session.abandon();
        }
        for (&secure.endpoints) |*endpoint| endpoint.abandon();
        secure.reset_ledger();
        world.reset_ledger();
        const elapsed_seconds = (world.now_ns - base.start_ns) / base.second_ns;
        world.config = .{
            .cpu_features = .none(),
            .tls = .{
                .identities = &identity.identities,
                .cookie_key = &identity.cookie_key,
                .ticket_key = if (world.coin()) &ticket_key else null,
                .crypto = identity.crypto(.init(&secure.server_random, fill)),
            },
            .tls_buffer = &secure.tls_buffer,
            .retry = if (world.coin()) &secure.retry else null,
            .retry_from_percent = world.pick(u8, &limits.retry_percents),
            .switch_to = if (world.coin()) .v2 else null,
            .ecn = world.coin(),
        };
        world.config.limits.requests_max = world.pick(u32, &base.requests_limits);
        const now: server.Timestamp = .{ .unix_seconds = identity.now_seconds + elapsed_seconds, .monotonic_ns = world.now_ns };
        world.engine.init(&world.config, now) catch return error.EngineRefused;
        world.counts.lives += 1;
        world.fold(tag_life, world.config.limits.requests_max);
    }

    pub fn session_of(secure: *Secure, peer: *const Peer) *Session {
        const index = (@intFromPtr(peer) - @intFromPtr(&secure.world.peers)) / @sizeOf(Peer);
        return &secure.sessions[index];
    }

    /// Whether `handle` names one of the engine's QUIC slots.
    pub fn is_datagram(handle: ConnectionHandle) bool {
        return handle.slot >= base.slots and handle.slot < base.slots + base.datagram_slots;
    }

    /// The handle of a QUIC connection an event named whose `ended` has not come, or null.
    pub fn live_datagram(secure: *Secure) ?ConnectionHandle {
        const first = secure.world.random.below(base.datagram_slots);
        for (0..base.datagram_slots) |offset| {
            const handle = secure.datagram_live[@intCast((first + offset) % base.datagram_slots)];
            if (handle.generation != 0) return handle;
        }
        return null;
    }

    /// The handle of a QUIC connection that ended, or null before any did.
    pub fn ended_datagram(secure: *Secure) ?ConnectionHandle {
        if (secure.datagram_ended_len == 0) return null;
        return secure.datagram_ended[secure.world.random.below(secure.datagram_ended_len)];
    }

    /// Returns what a hook found, once.
    pub fn check(secure: *Secure) Violation!void {
        const found = secure.violation orelse return;
        secure.violation = null;
        secure.resets_excused = 0;
        return found;
    }
};

pub fn fill(random: *Random, buffer: []u8) void {
    for (buffer) |*byte| byte.* = @truncate(random.next());
}

const hooks: engine_hostile_world.SecureHooks = .{
    .server_name = identity.authority,
    .took = took,
    .output = output,
    .sent = sent,
    .datagram_connection = datagram_connection,
    .datagram_ended = datagram_ended,
    .datagram_holding = datagram_holding,
    .excuses_reset = excuses_reset,
    .changed_name = changed_name,
};

fn took(world: *World, peer: *Peer, bytes: []const u8) void {
    const secure = Secure.of(world);
    if (trace) std.debug.print("  slot {d}: took {d} bytes by send_stream\n", .{ peer.handle.slot, bytes.len });
    engine_secure_hostile_session.read(secure, secure.session_of(peer), bytes);
}

/// The engine keeps what `output_stream` returned in place until `sent_stream` (decision 176),
/// so the peer reads from there the bytes its socket took.
fn output(world: *World, peer: *Peer, bytes: []const u8) void {
    const secure = Secure.of(world);
    if (trace) std.debug.print("  slot {d}: output_stream returned {d} bytes\n", .{ peer.handle.slot, bytes.len });
    const session = secure.session_of(peer);
    session.flight = bytes;
    session.flight_crc32 = std.hash.Crc32.hash(bytes);
}

fn sent(world: *World, peer: *Peer, len: usize) void {
    const secure = Secure.of(world);
    const session = secure.session_of(peer);
    if (trace) std.debug.print("  slot {d}: sent_stream of {d} bytes of {d}\n", .{ peer.handle.slot, len, session.flight.len });
    assert(len <= session.flight.len);
    // Decision 176: until `sent_stream` the engine keeps the bytes in place.
    if (std.hash.Crc32.hash(session.flight) != session.flight_crc32) secure.violation = error.OutputNotKept;
    engine_secure_hostile_session.read(secure, session, session.flight[0..len]);
    session.flight = &.{};
}

fn datagram_connection(world: *World, handle: ConnectionHandle) bool {
    const secure = Secure.of(world);
    if (!Secure.is_datagram(handle) or handle.generation == 0) return false;
    for (secure.datagram_ended[0..secure.datagram_ended_len]) |ended| {
        if (ended == handle) return false;
    }
    const live = &secure.datagram_live[handle.slot - base.slots];
    if (live.generation == 0) {
        live.* = handle;
        secure.counts.connections_reported += 1;
    }
    // A slot takes its next connection after the `ended` of the one before (INV-30).
    return live.* == handle;
}

fn datagram_ended(world: *World, handle: ConnectionHandle) void {
    const secure = Secure.of(world);
    secure.datagram_live[handle.slot - base.slots] = .{ .slot = 0, .generation = 0 };
    secure.datagram_ended[secure.datagram_ended_next] = handle;
    secure.datagram_ended_next = @intCast((secure.datagram_ended_next + 1) % base.ended_connections_max);
    secure.datagram_ended_len = @min(secure.datagram_ended_len + 1, base.ended_connections_max);
    secure.counts.connections_ended += 1;
}

fn datagram_holding(world: *const World) usize {
    const secure = Secure.of_const(world);
    var count: usize = 0;
    for (secure.datagram_live) |handle| count += @intFromBool(handle.generation != 0);
    return count;
}

/// The program writes a Content-Length its content may not match (RFC 9110 §8.6), in an honest
/// seed too. A QUIC peer's h3 refuses such a response and resets its stream (RFC 9114 §4.1.2),
/// so one request of a QUIC connection may end `peer_reset` for each response a peer refused.
fn excuses_reset(world: *World, id: engine_hostile_world.RequestId) bool {
    const secure = Secure.of(world);
    if (!Secure.is_datagram(id.connection) or secure.resets_excused == secure.counts.responses_refused) return false;
    secure.resets_excused += 1;
    return true;
}

fn changed_name(world: *World, peer: *Peer) bool {
    return Secure.of(world).session_of(peer).changed;
}

const tag_life: u8 = 0xb0;
