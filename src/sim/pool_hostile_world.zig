//! The state of one run of the pool hostile check (`pool_hostile_check.zig`): one
//! `client.ConnectionPool` with TCP alone, in cleartext, and the driver that is both its servers
//! and its program (decision 187 ruling 1).
//!
//! The driver holds what a program holds: the memory of each exchange, the socket of each
//! connection the pool asked for, the bytes each server wrote that the pool has not consumed,
//! and the ids and handles that ended, which it makes its stale calls with. `receive` makes the
//! pool's call and hands each event to `pool_hostile_events.zig`, which checks it against that
//! ledger. Each thing that happens is added to the run's CRC-32, which two runs of one seed must
//! share.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const pool_hostile_events = @import("pool_hostile_events.zig");
const pool_hostile_ledger = @import("pool_hostile_ledger.zig");

const Random = sim.Random;
const limits = sim.constants.pool_hostile;

pub const Pool = client.ConnectionPool(.{ .quic = false });
/// The connection a TCP slot of the pool holds, and a slot of its exchanges. A server reads
/// them to learn which requests the pool wrote, which a program does not.
pub const Connection = std.meta.Elem(@FieldType(Pool, "tcp"));
pub const Slot = std.meta.Elem(@FieldType(@FieldType(Connection, "slots"), "slots"));
pub const ConnectionHandle = client.ConnectionHandle;
pub const RequestId = client.RequestId;
pub const Violation = pool_hostile_ledger.Violation;
pub const Counts = pool_hostile_ledger.Counts;
pub const Exchange = pool_hostile_ledger.Exchange;
pub const Server = pool_hostile_ledger.Server;
pub const Reply = pool_hostile_ledger.Reply;
pub const guard_byte = pool_hostile_ledger.guard_byte;

const memory_len = Pool.memory_bytes(.{ .tcp_connections = limits.slots_max, .requests = limits.requests_most, .connection_requests = limits.requests_most });

/// What the servers and the program of a seed do.
pub const Shape = enum(u8) {
    /// One value in `hostile_one_in` is false, servers close at any step, and steps are short.
    hostile,
    /// As `hostile`, and steps take up to a minute.
    timed,
    /// No server sends a false value, refuses a connect or closes, and no deadline passes.
    honest,
};

/// The protocol each life of the pool speaks in cleartext (decision 117).
pub const Mix = enum(u8) { h11, h2, mixed };

pub const Plan = struct {
    shape: Shape,
    mix: Mix,
};

/// The content of each request and of each response: byte `i` is `i % pattern_modulus`.
pub const payload: [limits.piece_past_space]u8 = pattern: {
    @setEvalBranchQuota(limits.piece_past_space * pattern_branches);
    var bytes: [limits.piece_past_space]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @intCast(index % limits.pattern_modulus);
    break :pattern bytes;
};
const pattern_branches: u32 = 4;

pub const World = struct {
    pool: Pool,
    pool_memory: [memory_len]u8 align(Pool.memory_alignment),
    config: client.Config,
    addresses: [limits.addresses]client.Address,
    random: Random,
    plan: Plan,
    /// The protocol of this life's connections.
    protocol: client.Protocol,
    now_ns: u64,
    servers: [limits.slots_max]Server,
    exchanges: [limits.exchanges_max]Exchange,
    /// The exchange the next `request` tries first, so each one's memory is used again.
    exchange_next: u32,
    /// The number of the last id `request` returned in this life.
    last_id: u64,
    /// The ids and handles that ended in this life, the latest last to be replaced, and how
    /// many of each ring are set.
    ended_ids: [limits.ended_ids_max]RequestId,
    ended_ids_len: u32,
    ended_ids_next: u32,
    ended_handles: [limits.ended_handles_max]ConnectionHandle,
    ended_handles_len: u32,
    ended_handles_next: u32,
    /// Whether each slot held a connection in this life, which a later one recycles.
    slot_used: [limits.slots_max]bool,
    /// The program called `shutdown`, the pool reported `closed`, and the steps since each.
    shut_down: bool,
    closed: bool,
    ending_steps: u32,
    /// In an h11 life the program cancelled an exchange a connection held, which may end that
    /// connection and each exchange on it (`ConnectionPool.cancel`).
    cancel_cut: bool,
    /// Whether the last `receive` reported an event.
    event_seen: bool,
    output: [limits.output_len + limits.guard_len]u8,
    crc32: std.hash.Crc32,
    counts: Counts,

    /// Sets every field of the driver, so a run reads nothing of the run before it.
    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.protocol = .h11;
        world.now_ns = limits.start_ns;
        world.crc32 = .init();
        world.counts = .{};
        world.event_seen = false;
        world.exchange_next = 0;
        world.output = @splat(guard_byte);
        world.pool_memory = @splat(0);
        for (&world.addresses, 0..) |*address, index| {
            const octets: [limits.address_len]u8 = @splat(limits.address_first + @as(u8, @intCast(index)));
            address.* = client.Address.init(&octets, 0);
        }
        for (&world.servers) |*server| server.wire = @splat(0);
        for (&world.exchanges) |*exchange| exchange.clear();
        world.reset_ledger();
    }

    fn reset_ledger(world: *World) void {
        for (&world.servers) |*server| server.reset();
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

    /// Starts a pool that holds no connection and no exchange, in the storage of the one
    /// before. `end_life` first ends what that one held.
    pub fn start_life(world: *World) Violation!void {
        world.reset_ledger();
        world.protocol = switch (world.plan.mix) {
            .h11 => .h11,
            .h2 => .h2,
            .mixed => if (world.coin()) .h11 else .h2,
        };
        const drops = [_]?u64{ client.constants.policy.drop_timeout_ns, 0, limits.drop_short_ns, null };
        const drop_ns = world.pick(?u64, &drops);
        const silences = [_]?u64{ null, 0, limits.drop_short_ns };
        const read_ns = world.pick(?u64, &silences);
        world.config = .{
            .cpu_features = .none(),
            .authority = "pool.test",
            // Decision 117: in cleartext a pool speaks h11 when its protocols allow it.
            .protocols = .{ .h11 = world.protocol == .h11, .h2 = world.protocol == .h2, .h3 = false },
            .tcp_connections = world.pick(u16, &limits.slot_counts),
            .requests = world.pick(u16, &limits.request_counts),
            .connection_requests = world.pick(u16, &limits.request_counts),
            // An honest seed ends no drop and no connection for its time.
            .timeouts = if (world.honest()) .{ .drop_ns = null, .read_ns = null } else .{ .drop_ns = drop_ns, .read_ns = read_ns },
        };
        const counts: Pool.Counts = .{ .tcp_connections = world.config.tcp_connections, .requests = world.config.requests, .connection_requests = world.config.connection_requests };
        const memory = world.pool_memory[0..Pool.memory_bytes(counts)];
        world.pool.init(memory, &world.config, &.{ .addresses = &world.addresses, .port = limits.port }, null) catch return error.PoolRefused;
        world.counts.lives += 1;
        world.fold(tag_life, @intFromEnum(world.protocol));
        world.fold(tag_life, world.config.tcp_connections);
        world.fold(tag_life, world.config.requests);
    }

    /// Ends what the pool holds before the next one takes its storage: the program closes each
    /// socket and cancels each exchange, then reads what the pool reports.
    pub fn end_life(world: *World) Violation!void {
        for (&world.servers) |*server| {
            if (server.socket == .none) continue;
            world.pool.transport_closed(server.handle);
            world.drop_server(server);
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
        // The pool wrote no response after its exchange ended.
        for (&world.exchanges) |*exchange| {
            if (!exchange.untouched()) return error.WrittenAfterEnding;
        }
    }

    pub fn honest(world: *const World) bool {
        return world.plan.shape == .honest;
    }

    /// True for one draw in two.
    pub fn coin(world: *World) bool {
        return world.random.below(coin_sides) == 0;
    }

    /// True once in `count` draws.
    pub fn one_in(world: *World, count: u64) bool {
        return world.random.below(count) == 0;
    }

    /// True once in `hostile_one_in` draws, and never in an honest seed, which still draws.
    pub fn hostile(world: *World) bool {
        return world.one_in(limits.hostile_one_in) and !world.honest();
    }

    /// One of `values`.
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
            .honest => &limits.durations_honest_ns,
        };
        world.now_ns += world.pick(u64, durations);
    }

    /// The server whose socket carries the connection `handle` names, or null.
    pub fn server_of(world: *World, handle: ConnectionHandle) ?*Server {
        for (&world.servers) |*server| {
            if (server.socket != .none and server.handle == handle) return server;
        }
        return null;
    }

    /// How many servers hold a socket the pool asked for and has not closed.
    pub fn holding(world: *const World) usize {
        var count: usize = 0;
        for (&world.servers) |*server| count += @intFromBool(server.socket != .none);
        return count;
    }

    /// The server's socket is gone: the program keeps its handle for its stale calls, and drops
    /// the bytes it read and still holds (`Event.close`).
    pub fn drop_server(world: *World, server: *Server) void {
        assert(server.socket != .none);
        world.ended_handles[world.ended_handles_next] = server.handle;
        world.ended_handles_next = @intCast((world.ended_handles_next + 1) % limits.ended_handles_max);
        world.ended_handles_len = @min(world.ended_handles_len + 1, limits.ended_handles_max);
        server.reset();
    }

    /// The handle of a connection that ended, or null before any did.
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

    /// The live exchange `id`, or null.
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

    /// An exchange with no request, the one after the last taken first, or null.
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
    /// keeps its id for its stale calls and fills its response's spaces, which the pool writes
    /// no more (`ConnectionPool.cancel`, `Event.finished`).
    pub fn end_exchange(world: *World, exchange: *Exchange) void {
        assert(exchange.live);
        world.ended_ids[world.ended_ids_next] = exchange.id;
        world.ended_ids_next = @intCast((world.ended_ids_next + 1) % limits.ended_ids_max);
        world.ended_ids_len = @min(world.ended_ids_len + 1, limits.ended_ids_max);
        exchange.retire();
    }

    /// The id of an exchange that ended, or null before any did.
    pub fn ended_id(world: *World) ?RequestId {
        if (world.ended_ids_len == 0) return null;
        return world.ended_ids[world.random.below(world.ended_ids_len)];
    }

    /// Makes one `receive`, checks what it took, and checks and notes its event. Returns the
    /// bytes consumed.
    pub fn receive(world: *World, input: client.Input) Violation!usize {
        const given: usize = switch (input) {
            .stream => |stream| stream.bytes.len,
            .none, .datagram => 0,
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
        try pool_hostile_events.on_event(world, &reported);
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

const tag_life: u8 = 0xf0;
const tag_consumed: u8 = 0xf1;
const tag_no_event: u8 = 0xf2;
const tag_called: u8 = 0xf4;
