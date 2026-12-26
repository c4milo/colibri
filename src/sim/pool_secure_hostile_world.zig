//! The state of one run of the pool secure hostile check (`pool_secure_hostile_check.zig`): one
//! `client.ConnectionPool` over TLS, with TCP and QUIC, and the driver that is both its servers
//! and its program (decision 187 ruling 1).
//!
//! The driver holds what the driver of the pool hostile check holds (`pool_hostile_world.zig`),
//! and its calls have the same names, so the two checks share the requests of the program, the
//! h11 and h2 messages of the servers, and the checks of an exchange's events. Beside that it
//! holds a TLS session for each TCP server (`pool_secure_hostile_tcp.zig`), one QUIC server
//! (`pool_secure_hostile_quic.zig`), and the tickets the pool took.
//!
//! The pool's TLS is chapulin's, which no simulated provider replaces. So each server runs a
//! real session over the test identity, and each draw of each session comes from `tls_random`,
//! a second stream of the seed (decision 175). A server holds no key of another session, so
//! its false values are false plaintext under true records, and bytes changed after the seal.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const tls = @import("tls");
const identity = @import("client_trace_identity.zig");
const client_trace_world = @import("client_trace_world.zig");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_hostile_ledger = @import("pool_hostile_ledger.zig");
const pool_secure_hostile_ledger = @import("pool_secure_hostile_ledger.zig");
const pool_secure_hostile_events = @import("pool_secure_hostile_events.zig");
const pool_secure_hostile_tcp = @import("pool_secure_hostile_tcp.zig");
const pool_secure_hostile_quic = @import("pool_secure_hostile_quic.zig");

const Random = sim.Random;
const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;

pub const Pool = client.ConnectionPool(.{});
pub const Connection = pool_hostile_world.Connection;
pub const Slot = pool_hostile_world.Slot;
pub const Shape = pool_hostile_world.Shape;
pub const ConnectionHandle = client.ConnectionHandle;
pub const RequestId = client.RequestId;
pub const Exchange = pool_hostile_ledger.Exchange;
pub const Server = pool_hostile_ledger.Server;
pub const guard_byte = pool_hostile_ledger.guard_byte;
pub const payload = pool_hostile_world.payload;
pub const TlsServer = pool_secure_hostile_tcp.TlsServer;
pub const QuicServer = pool_secure_hostile_quic.QuicServer;

pub const Violation = pool_secure_hostile_ledger.Violation;
pub const Paths = pool_secure_hostile_ledger.Paths;
pub const Plan = pool_secure_hostile_ledger.Plan;
pub const Counts = pool_secure_hostile_ledger.Counts;
pub const Kept = pool_secure_hostile_ledger.Kept;

const memory_len = Pool.memory_bytes(.{ .tcp_connections = limits.slots_max, .requests = limits.requests_most, .connection_requests = limits.requests_most });

pub const World = struct {
    pool: Pool,
    pool_memory: [memory_len]u8 align(Pool.memory_alignment),
    /// The receive pool of the pool's QUIC connections (decision 61), and whether this life's
    /// pool was given it.
    receive_pool: client.ReceivePool(.{}),
    receive_given: bool,
    config: client.Config,
    /// The values `init` and each `set_destination` name beside the addresses.
    record: ?client.HttpsRecord,
    addresses: [limits.addresses]client.Address,
    random: Random,
    /// The draws of every TLS session, of the pool's and of each server's (decision 175).
    tls_random: Random,
    plan: Plan,
    /// The protocol of the TCP server that writes now, which the shared writers read.
    protocol: client.Protocol,
    now_ns: u64,
    servers: [limits.slots_max]Server,
    sessions: [limits.slots_max]TlsServer,
    server_configs: [secure.alpn_sets]tls.record.ServerConfig,
    server_configs_plain: [secure.alpn_sets]tls.record.ServerConfig,
    quic: QuicServer,
    /// The last ticket the program took from a connection of each transport.
    kept: [transports]Kept,
    exchanges: [limits.exchanges_max]Exchange,
    exchange_next: u32,
    last_id: u64,
    ended_ids: [limits.ended_ids_max]RequestId,
    ended_ids_len: u32,
    ended_ids_next: u32,
    ended_handles: [limits.ended_handles_max]ConnectionHandle,
    ended_handles_len: u32,
    ended_handles_next: u32,
    slot_used: [limits.slots_max]bool,
    shut_down: bool,
    closed: bool,
    ending_steps: u32,
    /// The program cancelled an exchange in a life that speaks h11, which may end an h11
    /// connection and each exchange on it (`ConnectionPool.cancel`).
    cancel_cut: bool,
    event_seen: bool,
    output: [limits.output_len + limits.guard_len]u8,
    /// A flight, a sealed write or an opened record of a TCP server, which no step keeps.
    scratch: [secure.scratch_len]u8,
    crc32: std.hash.Crc32,
    counts: Counts,

    pub const transports = std.meta.fields(client.Transport).len;

    /// Sets every field of the driver, so a run reads nothing of the run before it.
    pub fn init(world: *World, plan: Plan, random: Random, seed: u64) Violation!void {
        world.random = random;
        world.tls_random = Random.init(seed ^ tls_seed_mark);
        world.plan = plan;
        world.protocol = .h11;
        world.now_ns = limits.start_ns;
        world.crc32 = .init();
        world.counts = .{};
        world.event_seen = false;
        world.exchange_next = 0;
        world.receive_given = true;
        world.record = null;
        world.output = @splat(guard_byte);
        world.scratch = @splat(0);
        world.pool_memory = @splat(0);
        for (&world.addresses, 0..) |*address, index| {
            const octets: [limits.address_len]u8 = @splat(limits.address_first + @as(u8, @intCast(index)));
            address.* = client.Address.init(&octets, 0);
        }
        for (&world.servers) |*server| server.wire = @splat(0);
        for (&world.sessions) |*session| session.clear();
        for (&world.exchanges) |*exchange| exchange.clear();
        for (&world.kept) |*kept| kept.* = .{ .held = false, .ticket = std.mem.zeroes(tls.Ticket), .taken_ns = 0 };
        try pool_secure_hostile_tcp.configure(world);
        try world.quic.configure(world);
        world.reset_ledger();
    }

    fn reset_ledger(world: *World) void {
        for (&world.servers) |*server| server.reset();
        for (&world.sessions) |*session| session.reset();
        world.quic.reset();
        for (&world.exchanges) |*exchange| exchange.live = false;
        world.last_id = 0;
        world.ended_ids = @splat(@enumFromInt(0));
        world.ended_ids_len = 0;
        world.ended_ids_next = 0;
        world.ended_handles = @splat(.{ .slot = 0, .generation = 0 });
        world.ended_handles_len = 0;
        world.ended_handles_next = 0;
        world.slot_used = @splat(false);
        world.shut_down = false;
        world.closed = false;
        world.ending_steps = 0;
        world.cancel_cut = false;
    }

    /// The source of every TLS session's draws.
    pub fn tls_source(world: *World) identity.RandomSource {
        return client_trace_world.tls_source(&world.tls_random);
    }

    /// The instant every handshake judges its chain at, which moves with the run's own.
    pub fn now_seconds(world: *const World) u64 {
        return identity.now_seconds + (world.now_ns - limits.start_ns) / limits.second_ns;
    }

    /// Starts a pool that holds no connection and no exchange, in the storage of the one
    /// before. `end_life` first ends what that one held.
    pub fn start_life(world: *World) Violation!void {
        world.reset_ledger();
        world.draw_config();
        const counts: Pool.Counts = .{ .tcp_connections = world.config.tcp_connections, .requests = world.config.requests, .connection_requests = world.config.connection_requests };
        const memory = world.pool_memory[0..Pool.memory_bytes(counts)];
        const tcp_offered = world.config.protocols.h11 or world.config.protocols.h2;
        if (!tcp_offered and !world.receive_given) {
            // `ConnectionPool.init`: `error.NoVersion` says the configuration offers neither
            // transport. A pool offers QUIC only with a receive pool.
            const refusal = world.pool.init(memory, &world.config, &world.destination(&world.addresses), null);
            if (refusal != error.NoVersion) return error.ResultWrong;
            world.counts.init_refused += 1;
            world.receive_given = true;
        }
        const storage = if (world.receive_given) world.receive_pool.storage() else null;
        world.pool.init(memory, &world.config, &world.destination(&world.addresses), storage) catch return error.PoolRefused;
        world.counts.lives += 1;
        world.fold(tag_life, @as(u3, @bitCast(Offer{ .h11 = world.config.protocols.h11, .h2 = world.config.protocols.h2, .h3 = world.config.protocols.h3 })));
        world.fold(tag_life, world.config.tcp_connections);
        world.fold(tag_life, world.config.requests);
    }

    const Offer = packed struct(u3) { h11: bool, h2: bool, h3: bool };
    const offers_tcp = [_]Offer{ .{ .h11 = true, .h2 = false, .h3 = false }, .{ .h11 = false, .h2 = true, .h3 = false }, .{ .h11 = true, .h2 = true, .h3 = false } };
    const offers_both = [_]Offer{ .{ .h11 = true, .h2 = false, .h3 = true }, .{ .h11 = false, .h2 = true, .h3 = true }, .{ .h11 = true, .h2 = true, .h3 = true } };

    /// Draws every value of the life's configuration. An honest seed passes no deadline, so it
    /// holds no timeout shorter than its run.
    fn draw_config(world: *World) void {
        const offer: Offer = switch (world.plan.paths) {
            .tcp => world.pick(Offer, &offers_tcp),
            .quic => .{ .h11 = false, .h2 = false, .h3 = true },
            .both => world.pick(Offer, &offers_both),
        };
        const drawn = world.draw_timeouts();
        const takes = !world.one_in(secure.takes_none_one_in);
        const receive_none = world.one_in(secure.receive_none_one_in);
        const honest_seed = world.honest();
        world.receive_given = honest_seed or !receive_none;
        const unadvertised = world.draw_record(honest_seed and !offer.h11 and !offer.h2);
        world.config = .{
            .cpu_features = .none(),
            .tls = .{
                .trust = .{ .web_pki = .{ .anchors = &identity.anchors, .server_name = identity.authority } },
                .crypto = identity.crypto(world.tls_source()),
                .takes_tickets = takes,
            },
            .authority = identity.authority,
            .protocols = .{ .h11 = offer.h11, .h2 = offer.h2, .h3 = offer.h3, .prefer = if (world.coin()) .quic else .tcp },
            .tcp_connections = world.pick(u16, &limits.slot_counts),
            .requests = world.pick(u16, &limits.request_counts),
            .connection_requests = world.pick(u16, &limits.request_counts),
            .quic_unadvertised = unadvertised,
            .fallback_delay_ns = world.pick(u64, &secure.fallback_delays_ns),
            .idle_timeout_ms = drawn.idle_ms,
            .timeouts = drawn.timeouts,
        };
    }

    const Drawn = struct { timeouts: client.Timeouts, idle_ms: u64 };

    fn draw_timeouts(world: *World) Drawn {
        const drops = [_]?u64{ client.constants.policy.drop_timeout_ns, 0, limits.drop_short_ns, null };
        const connects = [_]?u64{ client.constants.policy.connect_timeout_ns, secure.connect_short_ns, null };
        const handshakes = [_]?u64{ client.constants.policy.handshake_timeout_ns, 0, secure.connect_short_ns, null };
        const silences = [_]?u64{ null, 0, secure.connect_short_ns };
        const idles = [_]u64{ secure.idle_timeout_ms, secure.idle_timeout_ms, secure.idle_short_ms };
        const drawn: Drawn = .{
            .timeouts = .{
                .drop_ns = world.pick(?u64, &drops),
                .connect_ns = world.pick(?u64, &connects),
                .handshake_ns = world.pick(?u64, &handshakes),
                .silence_ns = world.pick(?u64, &silences),
            },
            .idle_ms = world.pick(u64, &idles),
        };
        if (world.honest()) return .{ .timeouts = .{ .drop_ns = null, .connect_ns = null, .handshake_ns = null, .silence_ns = null }, .idle_ms = secure.idle_timeout_ms };
        return drawn;
    }

    /// Draws the life's HTTPS record, and returns whether the pool tries QUIC that nothing
    /// advertised. With QUIC alone, an honest life names h3 where a record or the configuration
    /// can, so each of its exchanges has a transport (`pool_links.quic_allowed`).
    fn draw_record(world: *World, needs_quic: bool) bool {
        const names_h3 = world.coin() or needs_quic;
        const unadvertised = world.coin() or needs_quic;
        const exists = world.one_in(secure.record_one_in);
        world.record = if (exists) .{ .h3 = names_h3, .port = if (world.coin()) secure.port_record else null } else null;
        return unadvertised;
    }

    /// The values the program gives the pool for `addresses`: the origin's port, the HTTPS
    /// record of the life, and now and then an alternative an earlier pool learned.
    pub fn destination(world: *World, addresses: []const client.Address) client.Destination {
        var values: client.Destination = .{ .addresses = addresses, .port = secure.port, .https_record = world.record };
        const names = world.one_in(secure.alternative_one_in);
        const fresh = world.coin();
        if (names) values.alternative = .{ .port = secure.port_alternative, .fresh_until_ns = if (fresh) world.now_ns + limits.hour_ns else world.now_ns };
        return values;
    }

    /// Whether the response a TCP server writes now names h3 in Alt-Svc
    /// (`pool_hostile_peer.alternative_named`).
    pub fn names_alternative(world: *World) bool {
        const names = world.one_in(secure.alt_svc_one_in);
        world.counts.alternatives += @intFromBool(names);
        return names;
    }

    /// Ends what the pool holds before the next one takes its storage: the program closes each
    /// socket and cancels each exchange, then reads what the pool reports.
    pub fn end_life(world: *World) Violation!void {
        for (&world.servers) |*server| {
            if (server.socket == .none) continue;
            world.pool.transport_closed(server.handle);
            world.drop_server(server);
        }
        if (world.quic.socket != .none) {
            world.pool.transport_closed(world.quic.handle);
            world.drop_quic();
        }
        for (&world.exchanges) |*exchange| {
            if (!exchange.live) continue;
            world.pool.cancel(exchange.id, world.now_ns);
            world.end_exchange(exchange);
        }
        for (0..limits.last_calls_max) |_| {
            _ = try world.receive(.none);
            if (!world.event_seen) break;
        }
        // `ConnectionPool.init`: a program calls it again on a pool with no open transport.
        if (world.holding() != 0) return error.ResultWrong;
        for (&world.exchanges) |*exchange| {
            if (!exchange.untouched()) return error.WrittenAfterEnding;
        }
    }

    pub fn honest(world: *const World) bool {
        return world.plan.shape == .honest;
    }

    pub fn coin(world: *World) bool {
        return world.random.below(coin_sides) == 0;
    }

    pub fn one_in(world: *World, count: u64) bool {
        return world.random.below(count) == 0;
    }

    /// True once in `hostile_one_in` draws, and never in an honest seed, which still draws.
    pub fn hostile(world: *World) bool {
        return world.one_in(limits.hostile_one_in) and !world.honest();
    }

    pub fn pick(world: *World, comptime T: type, values: []const T) T {
        return values[world.random.below(values.len)];
    }

    /// Adds one thing that happened to the run's CRC-32.
    pub fn fold(world: *World, tag: u8, value: u64) void {
        var bytes: [1 + @sizeOf(u64)]u8 = undefined;
        bytes[0] = tag;
        std.mem.writeInt(u64, bytes[1..], value, .little);
        world.crc32.update(&bytes);
    }

    /// Moves the instant forward by one step's time.
    pub fn advance(world: *World) void {
        const durations: []const u64 = switch (world.plan.shape) {
            .hostile => &limits.durations_hostile_ns,
            .timed => &limits.durations_timed_ns,
            .honest => &secure.durations_honest_ns,
        };
        world.now_ns += world.pick(u64, durations);
    }

    /// The TCP server whose socket carries the connection `handle` names, or null.
    pub fn server_of(world: *World, handle: ConnectionHandle) ?*Server {
        for (&world.servers) |*server| {
            if (server.socket != .none and server.handle == handle) return server;
        }
        return null;
    }

    /// The TLS session of `server`, which has the server's index.
    pub fn session_of(world: *World, server: *const Server) *TlsServer {
        const index = (@intFromPtr(server) - @intFromPtr(&world.servers)) / @sizeOf(Server);
        return &world.sessions[index];
    }

    /// How many sockets and UDP flows the pool asked for and has not closed.
    pub fn holding(world: *const World) usize {
        var count: usize = @intFromBool(world.quic.socket != .none);
        for (&world.servers) |*server| count += @intFromBool(server.socket != .none);
        return count;
    }

    fn keep_handle(world: *World, handle: ConnectionHandle) void {
        world.ended_handles[world.ended_handles_next] = handle;
        world.ended_handles_next = @intCast((world.ended_handles_next + 1) % limits.ended_handles_max);
        world.ended_handles_len = @min(world.ended_handles_len + 1, limits.ended_handles_max);
    }

    /// The server's socket is gone: the program keeps its handle for its stale calls, and drops
    /// the bytes it read and still holds (`Event.close`).
    pub fn drop_server(world: *World, server: *Server) void {
        assert(server.socket != .none);
        world.keep_handle(server.handle);
        world.session_of(server).reset();
        server.reset();
    }

    /// The UDP flow is gone, and each datagram the program read from it.
    pub fn drop_quic(world: *World) void {
        assert(world.quic.socket != .none);
        world.keep_handle(world.quic.handle);
        world.quic.reset();
    }

    pub fn ended_handle(world: *World) ?ConnectionHandle {
        if (world.ended_handles_len == 0) return null;
        return world.ended_handles[world.random.below(world.ended_handles_len)];
    }

    pub fn handle_ended(world: *const World, handle: ConnectionHandle) bool {
        for (world.ended_handles[0..world.ended_handles_len]) |ended| {
            if (ended == handle) return true;
        }
        return false;
    }

    pub fn exchange_of(world: *World, id: RequestId) ?*Exchange {
        for (&world.exchanges) |*exchange| {
            if (exchange.live and exchange.id == id) return exchange;
        }
        return null;
    }

    /// The exchange whose request is at `request`, or null: the program placed each one.
    pub fn exchange_at(world: *World, request: *const client.Request) ?*Exchange {
        for (&world.exchanges) |*exchange| {
            if (&exchange.request == request) return exchange;
        }
        return null;
    }

    pub fn live_count(world: *const World) usize {
        var count: usize = 0;
        for (&world.exchanges) |*exchange| count += @intFromBool(exchange.live);
        return count;
    }

    /// A live exchange the seed draws among those `wanted` takes, or null with none.
    pub fn live_exchange(world: *World, comptime wanted: fn (*const Exchange) bool) ?*Exchange {
        var matching: usize = 0;
        for (&world.exchanges) |*exchange| matching += @intFromBool(exchange.live and wanted(exchange));
        if (matching == 0) return null;
        var skip = world.random.below(matching);
        for (&world.exchanges) |*exchange| {
            if (!exchange.live or !wanted(exchange)) continue;
            if (skip == 0) return exchange;
            skip -= 1;
        }
        unreachable;
    }

    pub fn free_exchange(world: *World) ?*Exchange {
        for (0..limits.exchanges_max) |offset| {
            const index = (world.exchange_next + offset) % limits.exchanges_max;
            if (world.exchanges[index].live) continue;
            world.exchange_next = @intCast((index + 1) % limits.exchanges_max);
            return &world.exchanges[index];
        }
        return null;
    }

    /// The exchange ended: its `finished` event came, or the program cancelled it. The program
    /// keeps its id for its stale calls and fills its response's rooms, which the pool writes
    /// no more (`ConnectionPool.cancel`, `Event.finished`).
    pub fn end_exchange(world: *World, exchange: *Exchange) void {
        assert(exchange.live);
        world.ended_ids[world.ended_ids_next] = exchange.id;
        world.ended_ids_next = @intCast((world.ended_ids_next + 1) % limits.ended_ids_max);
        world.ended_ids_len = @min(world.ended_ids_len + 1, limits.ended_ids_max);
        exchange.retire();
    }

    pub fn ended_id(world: *World) ?RequestId {
        if (world.ended_ids_len == 0) return null;
        return world.ended_ids[world.random.below(world.ended_ids_len)];
    }

    /// Makes one `receive`, checks what it took, and checks and notes its event. Returns the
    /// bytes consumed.
    pub fn receive(world: *World, input: client.Input) Violation!usize {
        const given: usize = switch (input) {
            .stream => |stream| stream.bytes.len,
            .datagram => |datagram| datagram.bytes.len,
            .none => 0,
        };
        const result = world.pool.receive(input, world.now_ns);
        if (result.consumed > given) return error.ConsumedPastInput;
        world.counts.bytes_in += result.consumed;
        world.fold(tag_consumed, result.consumed);
        world.event_seen = result.event != null;
        const reported = result.event orelse {
            world.fold(tag_no_event, 0);
            return result.consumed;
        };
        try pool_secure_hostile_events.on_event(world, &reported);
        return result.consumed;
    }

    /// Counts a call that can refuse, and whether it did.
    pub fn called(world: *World, refused: bool) void {
        world.counts.calls += 1;
        world.counts.calls_refused += @intFromBool(refused);
        world.fold(tag_called, @intFromBool(refused));
    }
};

const coin_sides: u64 = 2;
/// What makes the seed of the TLS sessions' draws differ from the seed of the driver's.
const tls_seed_mark: u64 = 0x746c_735f_7365_6564;

const tag_life: u8 = 0xf0;
const tag_consumed: u8 = 0xf1;
const tag_no_event: u8 = 0xf2;
const tag_called: u8 = 0xf4;
