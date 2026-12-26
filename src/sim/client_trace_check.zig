//! The client trace run (decision 105, design §8 step 17d): a `client.ConnectionPool` carries a seed's
//! exchanges over QUIC and TCP while the plan loses, delays or refuses QUIC, and its servers
//! answer, reject, reset and send GOAWAY (`client_trace_world.zig`). After each instant the run
//! computes spec/tla/client_exchanges's state (`client_trace_state.zig`) and keeps it when it
//! differs from the last one kept, which is the trace `client_trace_tla.zig` writes for TLC.
//!
//! The model's safety property is checked here too, without TLC, and every seed must end with
//! the pool closed, each exchange reported once or cancelled, and, in a clean seed, each one
//! that was not cancelled ended in a response: design §8 step 17d's "one completed request per
//! request made". Each seed runs twice and must go through the same states (invariant 5).
const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const sim = @import("sim");
const world_module = @import("client_trace_world.zig");
const state_module = @import("client_trace_state.zig");
const plan_module = @import("client_trace_plan.zig");

const limits = sim.constants.client_trace;
const World = world_module.World;
const Plan = plan_module.Plan;
const State = state_module.State;
const Tracker = state_module.Tracker;

pub const Violation = world_module.Error || error{
    /// A reported or cancelled exchange's memory is still read by a QUIC stream.
    HeldAfterReturn,
    /// A stream holds an exchange's bytes on a connection that is not live.
    HeldOffLiveConnection,
    /// A connection refused an exchange its server processed, the caller received `refused` for an
    /// exchange a server processed, two servers processed a request that is not idempotent, or an
    /// exchange moved more than `moves_max` times (decision 124).
    RefusedProcessed,
    ProcessedTwice,
    MovedTooOften,
    /// A connection closed while it held an exchange.
    ClosedHolding,
    /// Decision 153: the caller has an exchange back while the pool holds a piece of its request
    /// or the caller holds one of its response, holds two pieces of one response, received
    /// `refused` for an exchange a piece of whose request was taken, or such an exchange waits to
    /// go out again.
    PieceAfterReturn,
    PiecesHeld,
    RefusedTaken,
    MovedTaken,
    /// Design §8 step 43: the pool's first `open` named another transport than the one it
    /// prefers, or, preferring TCP, its first connection was not h2 where TCP works, or not h3
    /// where TCP refuses each connect.
    OpenedOutOfOrder,
    ConnectedOutOfOrder,
    /// Decision 152: a server read the end of a request with content and no trailer section
    /// before it, or a trailer section on a request that carries none.
    TrailersLost,
    /// The run moved through more instants than `instants_max`, or through one instant more
    /// often than a step can revisit it, or kept more states than `states_max`.
    Unfinished,
    TraceFull,
    /// The run ended with the pool open or closed too late after its shutdown, an exchange
    /// neither reported nor cancelled, or, in a clean seed, an exchange that ended without a
    /// response.
    NotClosed,
    ClosedLate,
    NotReported,
    NoResponse,
    /// The seed's second run went through different states from its first (invariant 5).
    ReplayDiverged,
};

/// The storage one seed runs in, outside any stack frame (decision 35).
pub const Storage = struct {
    world: World,
    tracker: Tracker,
    states: [limits.states_max]State,
    states_len: usize,
    first: [limits.states_max]State,

    pub fn trace(storage: *const Storage) []const State {
        return storage.states[0..storage.states_len];
    }
};

/// One seed's counts.
pub const Result = struct {
    states: u64 = 0,
    requests: u64 = 0,
    responses: u64 = 0,
    refused: u64 = 0,
    failed: u64 = 0,
    cancelled: u64 = 0,
    moved: u64 = 0,
    /// Exchanges the pool sent again after a connection closed before any of the response
    /// arrived (decision 124).
    resent: u64 = 0,
    quic_connections: u64 = 0,
    tcp_connections: u64 = 0,
    goaways: u64 = 0,
    learned: u64 = 0,
    /// QUIC connections that retired near their idle timeout, and the PINGs that kept one with an
    /// exchange outstanding from it (design §8 step 17g).
    retired: u64 = 0,
    keep_alives: u64 = 0,
    /// Decision 153: exchanges whose bodies went in pieces, request pieces taken, and response
    /// pieces the caller held.
    streamed: u64 = 0,
    taken: u64 = 0,
    pieces: u64 = 0,
    /// Design §8 step 43: seeds whose pool prefers TCP, and those of them whose TCP server
    /// refuses each connect, so that QUIC carries the exchanges.
    prefer_tcp: u64 = 0,
    quic_after_tcp: u64 = 0,
    /// Decision 152: requests whose server read their trailer section before their end.
    trailers: u64 = 0,
};

pub const Census = struct {
    seeds: u64 = 0,
    result: Result = .{},
    /// The longest a seed's pool took to close once it had nothing left to carry.
    closing_max_ns: u64 = 0,
    /// The CRC-32 of each seed's wire checksum, least significant byte first, in seed order.
    wire_crc32: std.hash.Crc32 = .init(),

    fn count(census: *Census, result: Result, closing_ns: u64, wire: u32) void {
        census.seeds += 1;
        inline for (std.meta.fields(Result)) |field| {
            @field(census.result, field.name) += @field(result, field.name);
        }
        census.closing_max_ns = @max(census.closing_max_ns, closing_ns);
        var wire_octets: [@sizeOf(u32)]u8 = undefined;
        std.mem.writeInt(u32, &wire_octets, wire, .little);
        census.wire_crc32.update(&wire_octets);
    }
};

/// Times one run may stay at an instant: each step there must move something on.
const repeats_max: u32 = 64;

/// Runs one seed twice and returns the first run's counts.
pub fn run_seed(storage: *Storage, seed: u64) Violation!Result {
    const first = try run_once(storage, seed);
    const first_len = storage.states_len;
    const first_wire = storage.world.wire.final();
    @memcpy(storage.first[0..first_len], storage.states[0..first_len]);
    const second = try run_once(storage, seed);
    if (second.states != first.states) return error.ReplayDiverged;
    if (storage.world.wire.final() != first_wire) return error.ReplayDiverged;
    for (storage.first[0..first_len], storage.states[0..first_len]) |*before, *again| {
        if (!std.meta.eql(before.*, again.*)) return error.ReplayDiverged;
    }
    return first;
}

fn run_once(storage: *Storage, seed: u64) Violation!Result {
    const world = &storage.world;
    world.init(seed) catch return error.Stuck;
    storage.tracker.init();
    storage.states_len = 0;
    try record(storage);
    var last_at: u64 = 0;
    var repeats: u32 = 0;
    for (0..limits.instants_max) |_| {
        if (world.closed) break;
        const due = world.next_instant() orelse return error.Stuck;
        const at = @max(due, world.now_ns);
        repeats = if (at == last_at) repeats + 1 else 0;
        if (repeats > repeats_max) return error.Unfinished;
        last_at = at;
        try world.step(at);
        try record(storage);
    } else return error.Unfinished;
    try check_end(world);
    try check_order(world);
    try check_trailers(world);
    return result_of(storage);
}

/// Keeps the model's state after an instant when it differs from the last one kept, and fails
/// the run on what the model's safety property forbids.
fn record(storage: *Storage) Violation!void {
    storage.tracker.update(&storage.world);
    const state = state_module.compute(&storage.world, &storage.tracker);
    try check_safe(&state, &storage.world.plan);
    if (storage.states_len > 0 and std.meta.eql(storage.states[storage.states_len - 1], state)) return;
    if (storage.states_len == storage.states.len) return error.TraceFull;
    storage.states[storage.states_len] = state;
    storage.states_len += 1;
}

/// spec/tla/client_exchanges's Safe, over this state.
fn check_safe(state: *const State, plan: *const Plan) Violation!void {
    for (0..plan.requests) |index| {
        try check_exchange(state, index);
        try check_processed(state, index, plan.idempotent(index));
        try check_pieces(state, index);
    }
}

/// Safe's rules of a streamed exchange's pieces (decision 153 rulings 3 and 7).
fn check_pieces(state: *const State, index: usize) Violation!void {
    const returned = state.stage[index] == .reported or state.stage[index] == .cancelled;
    if (returned and (state.handed[index] or state.pieces[index] > 0)) return error.PieceAfterReturn;
    if (state.pieces[index] > 1) return error.PiecesHeld;
    const refused = state.stage[index] == .reported and state.outcome[index] == .refused;
    if (refused and state.taken[index]) return error.RefusedTaken;
    if (state.taken[index] and state.stage[index] == .waiting) return error.MovedTaken;
}

/// Safe's rules of what a server processed and how often an exchange moved. A connection refuses
/// only what its server did not process, and the caller receives `refused` only for an exchange no
/// server processed. Decision 124: the pool sends an idempotent request again once, so two
/// servers may process it, and no other request is processed twice.
fn check_processed(state: *const State, index: usize, idempotent: bool) Violation!void {
    const refused = state.outcome[index] == .refused;
    if (refused and state.seen[index]) return error.RefusedProcessed;
    if (refused and state.stage[index] == .reported and state.processed[index] > 0) return error.RefusedProcessed;
    if (state.processed[index] > 1 and !idempotent) return error.ProcessedTwice;
    if (state.moved[index] > client.constants.limits.moves_max) return error.MovedTooOften;
}

fn check_exchange(state: *const State, index: usize) Violation!void {
    const returned = state.stage[index] == .reported or state.stage[index] == .cancelled;
    if (returned and state.holds[index]) return error.HeldAfterReturn;
    const quic_live = state.phase[0] == .open or state.phase[0] == .draining;
    if (state.holds[index] and !(state.carrier[index] == .quic and quic_live)) return error.HeldOffLiveConnection;
    const held = state.stage[index] == .queued or state.stage[index] == .sent or state.stage[index] == .ended;
    const phase = switch (state.carrier[index]) {
        .none => return,
        .quic => state.phase[0],
        .tcp => state.phase[1],
    };
    if (held and phase == .closed) return error.ClosedHolding;
}

fn check_end(world: *const World) Violation!void {
    if (!world.closed) return error.NotClosed;
    // A connection that ends only at its idle timeout once it holds nothing was never closed.
    if (world.now_ns - closing_from_ns(world) > limits.closing_max_ns) return error.ClosedLate;
    for (0..world.plan.requests) |index| {
        if (!world.reported[index] and !world.cancelled[index]) return error.NotReported;
        if (!world.plan.clean or !world.reported[index]) continue;
        // Design §8 step 17d: every request made completes.
        if (world.responses[index].result != .response) return error.NoResponse;
    }
}

/// Design §8 step 43 (decision 117 as amended): the pool opens first the transport it prefers,
/// where the plan allows it. Every seed's client speaks h2 over TCP. QUIC is allowed from the
/// start only under the policy `first`. A pool that prefers TCP connects over h2 first in a clean
/// seed where TCP works, and over h3 alone where TCP refuses each connect.
fn check_order(world: *const World) Violation!void {
    const plan = &world.plan;
    const quic_first = plan.prefer == .quic and plan.policy == .first;
    const expected: client.Transport = if (quic_first) .quic else .tcp;
    if (world.first_open) |opened| {
        if (opened != expected) return error.OpenedOutOfOrder;
    }
    if (plan.prefer != .tcp) return;
    const connected = world.first_connected orelse return;
    if (plan.tcp == .refused and connected != .h3) return error.ConnectedOutOfOrder;
    if (plan.tcp == .works and plan.clean and connected != .h2) return error.ConnectedOutOfOrder;
}

/// Decision 152: each request whose end a server read carried its trailer section to it, over h2
/// (RFC 9113 §8.1) and over h3 (RFC 9114 §4.1), and no other request carried one.
fn check_trailers(world: *const World) Violation!void {
    const ledger = &world.ledger;
    for (0..world.plan.requests) |index| {
        const expected = if (world.plan.carries_trailers(index)) ledger.ends[index] else 0;
        if (ledger.trailer_ends[index] != expected) return error.TrailersLost;
    }
}

/// Whether the pool's first connection spoke h3.
fn connected_h3(world: *const World) bool {
    const connected = world.first_connected orelse return false;
    return connected == .h3;
}

/// The instant the pool has nothing left to carry: its shutdown, or its last exchange's end.
fn closing_from_ns(world: *const World) u64 {
    return @max(world.plan.shutdown_at_ns, world.settled_ns);
}

fn result_of(storage: *const Storage) Result {
    const world = &storage.world;
    var result: Result = .{
        .states = storage.states_len,
        .requests = world.plan.requests,
        .quic_connections = world.pool.quic_link.opens,
        .tcp_connections = world.pool.tcp_links[0].opens,
        .goaways = world.ledger.goaways,
        .learned = @intFromBool(world.plan.policy == .learn and world.pool.alternative() != null),
        .keep_alives = world.keep_alives,
        .streamed = world.plan.streamed_count(),
        .taken = world.pieces.taken_events,
        .pieces = world.pieces.body_events,
        .prefer_tcp = @intFromBool(world.plan.prefer == .tcp),
        .quic_after_tcp = @intFromBool(world.plan.prefer == .tcp and world.plan.tcp == .refused and connected_h3(world)),
    };
    // Each logged state that finds the QUIC connection stale where the one before did not.
    for (storage.states[1..storage.states_len], storage.states[0 .. storage.states_len - 1]) |now, before| {
        result.retired += @intFromBool(now.stale and !before.stale);
    }
    const last = &storage.states[storage.states_len - 1];
    for (0..world.plan.requests) |index| {
        result.cancelled += @intFromBool(world.cancelled[index]);
        result.moved += last.moved[index];
        result.resent += @intFromBool(storage.tracker.resent[index]);
        result.trailers += world.ledger.trailer_ends[index];
        if (!world.reported[index]) continue;
        switch (world.responses[index].result) {
            .response => result.responses += 1,
            .refused => result.refused += 1,
            else => result.failed += 1,
        }
    }
    return result;
}

/// Runs seeds `[0, seeds)` in order. On a violation, `failed_seed` names the seed.
pub fn run_check(storage: *Storage, seeds: u64, census: *Census, failed_seed: *?u64) Violation!void {
    for (0..seeds) |seed| {
        failed_seed.* = seed;
        const result = try run_seed(storage, seed);
        census.count(result, storage.world.now_ns - closing_from_ns(&storage.world), storage.world.wire.final());
    }
    failed_seed.* = null;
    assert(census.seeds == seeds);
}

const testing = std.testing;

/// The storage the check test runs in, outside any stack frame.
var test_storage: Storage align(@alignOf(Storage)) = undefined;

test "client trace run: every seed closes the pool with each exchange reported once, and clean ones answered" {
    var census: Census = .{};
    var failed_seed: ?u64 = null;
    run_check(&test_storage, sim.constants.check_seeds_default, &census, &failed_seed) catch |failure| {
        std.debug.print("client trace run: seed 0x{x} failed: {t}\n", .{ failed_seed.?, failure });
        return failure;
    };
    // The seeds reached the paths the model checks: QUIC and TCP carried exchanges, exchanges
    // moved after a refusal, GETs went out again after a close (decision 124), a GOAWAY went out,
    // the pool learned h3, some were cancelled, a QUIC connection retired near its idle
    // timeout, and PINGs kept others from it. Streamed exchanges handed request pieces the pool
    // took, and held response pieces (decision 153). Pools that prefer TCP opened it first, and
    // QUIC carried the exchanges where TCP refused each connect (design §8 step 43). Requests
    // with content carried their trailer sections to the servers (decision 152). A seed
    // replays in every build mode (invariant 5), so the census is pinned, as Debug and
    // `-Drelease` both give it.
    try testing.expectEqual(Result{
        .states = 2638,
        .requests = 534,
        .responses = 328,
        .refused = 85,
        .failed = 51,
        .cancelled = 70,
        .moved = 11,
        .resent = 9,
        .quic_connections = 81,
        .tcp_connections = 295,
        .goaways = 50,
        .learned = 61,
        .retired = 4,
        .keep_alives = 10,
        .streamed = 80,
        .taken = 127,
        .pieces = 145,
        .prefer_tcp = 137,
        .quic_after_tcp = 11,
        .trailers = 123,
    }, census.result);
    // Every byte the pool sent, so a change to one changes it (decision 175).
    try testing.expectEqual(census_wire_crc32_expected, census.wire_crc32.final());
}

/// The census's `wire_crc32`, committed with its new value once the check passes in both build
/// modes.
const census_wire_crc32_expected: u32 = 0xf1d18482;
