//! The state of one run of the engine hostile check (`engine_hostile_check.zig`): one
//! `server.Engine` of `slots` TCP slots in cleartext, and the driver that is both its peers and
//! its program (decision 187 ruling 1). The engine secure hostile check places this state
//! inside its own (`engine_secure_hostile_world.zig`) and sets `secure`.
//!
//! The driver holds what a program holds: each peer's socket and the bytes it wrote that the
//! engine has not consumed, the requests the engine reported open, and the ids and handles of
//! the ones that ended, which it makes its stale calls with. `receive` makes the engine's call
//! and hands each event to `engine_hostile_events.zig`, which checks it against that ledger.
//! Each thing that happens is added to the run's CRC-32, which two runs of one seed must share.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const server = @import("server");
const engine_hostile_events = @import("engine_hostile_events.zig");

const Random = sim.Random;
const limits = sim.constants.engine_hostile;

pub const Engine = server.Engine(.{ .tcp_connections = limits.slots, .quic_connections = limits.datagram_slots });
pub const ConnectionHandle = server.ConnectionHandle;
pub const RequestId = server.RequestId;

pub const Violation = error{
    /// `Engine.init` refused a configuration in cleartext.
    EngineRefused,
    /// `receive` consumed more bytes than it was given.
    ConsumedPastInput,
    /// `receive` left bytes of a connection that reads no more, which it consumes and drops.
    DroppedNotConsumed,
    /// `send_stream` returned more bytes than its room, or wrote past it.
    WrittenPastRoom,
    /// `write_body` took more bytes than it was given.
    TakenPastContent,
    /// An event named a connection that the engine never gave the program, or whose `ended` it
    /// had reported.
    EventOfNoConnection,
    /// A `request` event named a request that is open, or one that had ended.
    RequestTwice,
    /// An event named a request whose `finished` the engine had reported, or whose `cancel` the
    /// program had called (INV-30).
    EventAfterEnding,
    /// A `body` or `trailers` event came after the event that ended the request's body.
    BodyAfterEnd,
    /// The engine took a 101 for a request that asked no websocket upgrade (RFC 9110 §7.8).
    SwitchTaken,
    /// The `finished` after the program's `cancel` gave another reason than `program`.
    CancelNotReported,
    /// An event carried another word than the program set for its request (decision 119).
    UserDataWrong,
    /// A `send`, `half_close` or `close` named a connection whose socket had closed.
    TransportEventAfterClose,
    /// A second `half_close` of one connection.
    HalfCloseTwice,
    /// An `ended` named a connection whose socket was open.
    EndedWhileOpen,
    /// An `ended` came before the `finished` of a request of its connection (INV-30).
    EndedBeforeRequests,
    /// An `ended` came while a send held bytes `output_stream` returned (decision 176).
    EndedWhileSending,
    /// `closed` came twice, before `shutdown`, or while a connection had not ended.
    ClosedWrong,
    /// `accept` gave no handle with a slot free, a handle after `shutdown`, or a handle that
    /// names a connection the program holds.
    AcceptWrong,
    /// A call by the id of a request that ended, or by the handle of a connection that ended,
    /// was taken.
    StaleCallTaken,
    /// `output_stream` returned fewer bytes than a send holds, or more than the output's length.
    OutputWrong,
    /// `deadline_ns` is not the soonest deadline of the connections (INV-31).
    DeadlineWrong,
    /// A `timer` came for a request with no timer set, or before its instant, or `deadline_ns`
    /// left out a timer that the program set (decision 192).
    TimerWrong,
    /// `server_name` returned a name in cleartext, or a name no peer sent.
    ServerNameWrong,
    /// In an honest seed a connection failed, was cut for a deadline or a limit, or lost a
    /// request for another reason than the program's `cancel`.
    HonestFailed,
    /// The engine reported more open requests than its limits allow.
    LedgerFull,
};

/// What the peers and the program of a seed do.
pub const Shape = enum(u8) {
    /// One value in `hostile_one_in` is false, peers close at any step, and steps are short.
    hostile,
    /// As `hostile`, and steps take up to a minute.
    timed,
    /// No peer sends a false value or closes, and no deadline passes.
    honest,
};

pub const Plan = struct {
    shape: Shape,
};

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Engines started, and those that reported `closed`.
    lives: u64 = 0,
    closed: u64 = 0,
    /// Connections accepted, `accept` calls that gave none, and connections that ended, of which
    /// those the engine said failed and those it cut for a deadline or a limit.
    accepted: u64 = 0,
    accepts_refused: u64 = 0,
    ended: u64 = 0,
    failed: u64 = 0,
    cut: u64 = 0,
    /// Slots that took a connection after another ended there.
    recycled: u64 = 0,
    /// Events, and those of each kind the census prints.
    events: u64 = 0,
    requests: u64 = 0,
    bodies: u64 = 0,
    trailers: u64 = 0,
    sent: u64 = 0,
    cancelled: u64 = 0,
    writables: u64 = 0,
    sends: u64 = 0,
    half_closes: u64 = 0,
    closes: u64 = 0,
    /// The 101 responses that opened a tunnel, and the `body` events of those tunnels.
    tunnels: u64 = 0,
    tunnel_bodies: u64 = 0,
    /// The `timer` events (decision 192).
    timers: u64 = 0,
    /// Bytes the peers wrote that the engine consumed, and bytes the engine wrote.
    bytes_in: u64 = 0,
    bytes_out: u64 = 0,
    /// The program's calls that can refuse, those that did, and its stale calls.
    calls: u64 = 0,
    calls_refused: u64 = 0,
    stale_calls: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

pub const Protocol = enum(u8) { h11, h2 };

pub const Socket = enum(u8) {
    /// The peer holds no connection.
    none,
    open,
    /// The socket closed: the driver called `transport_closed`, or the engine reported `close`.
    /// The connection's `ended` has not come.
    closed,
};

/// A stream of an h2 peer whose body the peer has not ended.
pub const PeerStream = struct {
    id: u32,
    open: bool,
    /// The bytes of the declared Content-Length the peer has not sent, or null with none declared.
    rest: ?u32,
};

/// One peer: a client's socket, and what the client knows of its connection.
pub const Peer = struct {
    socket: Socket,
    handle: ConnectionHandle,
    protocol: Protocol,
    /// Whether the program takes the connection's output.
    reads: bool,
    /// Whether the program sends from the engine's output in place (decision 176).
    in_place: bool,
    /// The bytes `output_stream` returned that no `sent_stream` has answered.
    in_flight_len: usize,
    half_closed: bool,
    /// The bytes the peer wrote that the engine has not consumed, and how many of them a
    /// `receive` was given: the next call brings those again, and more.
    wire: [limits.wire_len]u8,
    wire_len: usize,
    offered_len: usize,
    /// h2: the next stream the peer opens (RFC 9113 §5.1.1), the streams it opened, the streams
    /// whose bodies it still sends, and the DATA bytes an honest peer may still send.
    next_stream_id: u32,
    streams_opened: u32,
    streams: [limits.peer_streams_max]PeerStream,
    streams_next: u32,
    data_budget: u32,
    /// h11: the bytes of a declared body the peer has not written.
    body_rest: u64,

    fn reset(peer: *Peer) void {
        peer.socket = .none;
        peer.handle = .{ .slot = 0, .generation = 0 };
        peer.protocol = .h11;
        peer.reads = true;
        peer.in_place = false;
        peer.in_flight_len = 0;
        peer.half_closed = false;
        peer.wire_len = 0;
        peer.offered_len = 0;
        peer.next_stream_id = 1;
        peer.streams_opened = 0;
        peer.streams = @splat(.{ .id = 0, .open = false, .rest = null });
        peer.streams_next = 0;
        peer.data_budget = limits.data_budget;
        peer.body_rest = 0;
    }

    pub fn free(peer: *Peer) []u8 {
        return peer.wire[peer.wire_len..];
    }
};

/// One request the engine reported, from its `request` event to its `finished`.
pub const Request = struct {
    id: RequestId,
    open: bool,
    /// The program called `cancel`: only the request's `finished` follows.
    cancelled: bool,
    /// An event ended the request's body.
    body_ended: bool,
    /// The word the program set (decision 119).
    word: usize,
    /// The request asked the websocket upgrade, so a 101 may answer it (decision 191).
    upgrade: bool = false,
    /// The engine took the program's 101: the request's `body` events hold the tunnel's bytes.
    tunnel: bool = false,
    /// The instant the request's timer passes at, or null with none set (decision 192).
    timer_ns: ?u64 = null,
};

/// What the engine secure hostile check adds to the driver (`engine_secure_hostile_world.zig`):
/// the peers' TLS sessions, which read the bytes the program takes, and the QUIC connections,
/// which the program learns of from events alone. The cleartext check sets none.
pub const SecureHooks = struct {
    /// The server_name each peer's ClientHello carries (RFC 9846 §9.2).
    server_name: []const u8,
    /// `send_stream` copied `bytes` of the output of `peer`'s connection.
    took: *const fn (world: *World, peer: *Peer, bytes: []const u8) void,
    /// `output_stream` returned `bytes` for `peer`'s connection.
    output: *const fn (world: *World, peer: *Peer, bytes: []const u8) void,
    /// The program is about to call `sent_stream` with `len` for `peer`'s connection.
    sent: *const fn (world: *World, peer: *Peer, len: usize) void,
    /// Whether `handle` names a QUIC connection whose `ended` has not come. The first event
    /// that names a connection makes it known.
    datagram_connection: *const fn (world: *World, handle: ConnectionHandle) bool,
    /// The engine reported the `ended` of the QUIC connection `handle`.
    datagram_ended: *const fn (world: *World, handle: ConnectionHandle) void,
    /// How many QUIC connections the program knows whose `ended` has not come.
    datagram_holding: *const fn (world: *const World) usize,
    /// Whether a peer reset the request `id` because the program's response was malformed.
    excuses_reset: *const fn (world: *World, id: RequestId) bool,
    /// Whether `peer` changed a byte it wrote, so its ClientHello may carry another name.
    changed_name: *const fn (world: *World, peer: *Peer) bool,
};

/// What the peers' bodies and the program's carry.
pub const payload: [limits.piece_past_output]u8 = @splat('x');

pub const World = struct {
    engine: Engine,
    config: server.Config,
    random: Random,
    plan: Plan,
    now_ns: u64,
    /// The instant of the last `receive`, which the engine counts a timer from (decision 192).
    received_ns: u64,
    peers: [limits.peers]Peer,
    requests: [limits.requests_max]Request,
    /// The ids and handles that ended, the latest last to be replaced, and how many of each ring
    /// are set.
    ended_requests: [limits.ended_requests_max]RequestId,
    ended_requests_len: u32,
    ended_requests_next: u32,
    ended_connections: [limits.ended_connections_max]ConnectionHandle,
    ended_connections_len: u32,
    ended_connections_next: u32,
    /// Whether each slot held a connection in this life, which a later one recycles.
    slot_used: [limits.slots]bool,
    /// The program called `shutdown`, the engine reported `closed`, and the steps since each.
    shut_down: bool,
    closed: bool,
    ending_steps: u32,
    result: server.ReceiveResult,
    output: [limits.output_len + limits.guard_len]u8,
    crc32: std.hash.Crc32,
    counts: Counts,
    /// Null in the cleartext check.
    secure: ?*const SecureHooks,

    /// Sets every field of the driver, so a run reads nothing of the run before it.
    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.now_ns = limits.start_ns;
        world.received_ns = limits.start_ns;
        world.crc32 = .init();
        world.counts = .{};
        world.secure = null;
        world.result = .{ .consumed = 0, .event = null };
        world.output = @splat(guard_byte);
        for (&world.peers) |*peer| {
            peer.wire = @splat(0);
            peer.reset();
        }
        world.reset_ledger();
    }

    pub fn reset_ledger(world: *World) void {
        for (&world.peers) |*peer| peer.reset();
        world.requests = @splat(.{ .id = no_request, .open = false, .cancelled = false, .body_ended = false, .word = 0 });
        world.ended_requests = @splat(no_request);
        world.ended_requests_len = 0;
        world.ended_requests_next = 0;
        world.ended_connections = @splat(.{ .slot = 0, .generation = 0 });
        world.ended_connections_len = 0;
        world.ended_connections_next = 0;
        world.slot_used = @splat(false);
        world.shut_down = false;
        world.closed = false;
        world.ending_steps = 0;
    }

    /// Starts an engine that holds no connection. An engine has no call that ends it: the
    /// program places the next one over it.
    pub fn start_life(world: *World) Violation!void {
        world.reset_ledger();
        world.config = .{ .cpu_features = .none() };
        world.config.limits.requests_max = world.pick(u32, &limits.requests_limits);
        world.engine.init(&world.config, .{ .unix_seconds = limits.start_unix_seconds, .monotonic_ns = world.now_ns }) catch return error.EngineRefused;
        world.counts.lives += 1;
        world.fold(tag_life, world.config.limits.requests_max);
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
        const durations: []const u64 = if (world.plan.shape == .timed) &limits.durations_timed_ns else &limits.durations_honest_ns;
        world.now_ns += world.pick(u64, durations);
    }

    /// The peer whose connection `handle` names, or null.
    pub fn peer_of(world: *World, handle: ConnectionHandle) ?*Peer {
        for (&world.peers) |*peer| {
            if (peer.socket != .none and peer.handle == handle) return peer;
        }
        return null;
    }

    /// How many peers hold a connection whose `ended` has not come.
    pub fn holding(world: *const World) usize {
        var count: usize = 0;
        for (&world.peers) |*peer| count += @intFromBool(peer.socket != .none);
        return count;
    }

    /// The open request `id`, or null.
    pub fn request_of(world: *World, id: RequestId) ?*Request {
        for (&world.requests) |*request| {
            if (request.open and request.id == id) return request;
        }
        return null;
    }

    /// An open request the seed draws, or null with none open.
    pub fn open_request(world: *World) ?*Request {
        var open: usize = 0;
        for (&world.requests) |*request| open += @intFromBool(request.open);
        if (open == 0) return null;
        var skip = world.random.below(open);
        for (&world.requests) |*request| {
            if (!request.open) continue;
            if (skip == 0) return request;
            skip -= 1;
        }
        unreachable;
    }

    /// The id of a request that ended, or null before any did.
    pub fn ended_request(world: *World) ?RequestId {
        if (world.ended_requests_len == 0) return null;
        return world.ended_requests[world.random.below(world.ended_requests_len)];
    }

    /// The handle of a connection that ended, or null before any did.
    pub fn ended_connection(world: *World) ?ConnectionHandle {
        if (world.ended_connections_len == 0) return null;
        return world.ended_connections[world.random.below(world.ended_connections_len)];
    }

    /// Whether `id` is one of the ended requests the driver keeps.
    pub fn has_ended(world: *const World, id: RequestId) bool {
        for (world.ended_requests[0..world.ended_requests_len]) |ended| {
            if (ended == id) return true;
        }
        return false;
    }

    pub fn note_ended_request(world: *World, id: RequestId) void {
        world.ended_requests[world.ended_requests_next] = id;
        world.ended_requests_next = @intCast((world.ended_requests_next + 1) % limits.ended_requests_max);
        world.ended_requests_len = @min(world.ended_requests_len + 1, limits.ended_requests_max);
    }

    pub fn note_ended_connection(world: *World, handle: ConnectionHandle) void {
        world.ended_connections[world.ended_connections_next] = handle;
        world.ended_connections_next = @intCast((world.ended_connections_next + 1) % limits.ended_connections_max);
        world.ended_connections_len = @min(world.ended_connections_len + 1, limits.ended_connections_max);
    }

    /// Makes one `receive`, checks what it took, and checks and notes its event. Returns the
    /// bytes consumed.
    pub fn receive(world: *World, input: server.Input) Violation!usize {
        const given: usize = switch (input) {
            .stream => |stream| stream.bytes.len,
            .none => 0,
            .datagram => |datagram| datagram.bytes.len,
        };
        world.engine.receive(input, world.now_ns, &world.result);
        world.received_ns = world.now_ns;
        const consumed = world.result.consumed;
        if (consumed > given) return error.ConsumedPastInput;
        world.counts.bytes_in += consumed;
        world.fold(tag_consumed, consumed);
        const reported = world.result.event orelse {
            world.fold(tag_no_event, 0);
            return consumed;
        };
        try engine_hostile_events.on_event(world, &reported);
        return consumed;
    }

    /// Whether the last `receive` reported an event.
    pub fn has_event(world: *const World) bool {
        return world.result.event != null;
    }

    /// Checks that `deadline_ns` is the soonest deadline of the connections (INV-31). The check
    /// reads the engine's state, which a program does not.
    pub fn check_deadline(world: *World) Violation!void {
        var soonest: ?u64 = null;
        for (0..limits.slots + limits.datagram_slots) |slot| {
            const at_ns = world.engine.state.deadline_of(@intCast(slot)) orelse continue;
            soonest = @min(soonest orelse at_ns, at_ns);
        }
        const named = world.engine.deadline_ns();
        if (!std.meta.eql(soonest, named)) return error.DeadlineWrong;
        world.fold(tag_deadline, named orelse 0);
    }

    /// Counts a call that can refuse, and whether it did.
    pub fn called(world: *World, refused: bool) void {
        world.counts.calls += 1;
        world.counts.calls_refused += @intFromBool(refused);
        world.fold(tag_called, @intFromBool(refused));
    }
};

/// An id that names no request: generation 0 names no connection.
pub const no_request: RequestId = .{ .connection = .{ .slot = 0, .generation = 0 }, .number = 0 };

/// What the bytes after a room hold, which no call may change.
pub const guard_byte: u8 = 0xa5;

const coin_sides: u64 = 2;

const tag_life: u8 = 0xf0;
const tag_consumed: u8 = 0xf1;
const tag_no_event: u8 = 0xf2;
const tag_deadline: u8 = 0xf3;
const tag_called: u8 = 0xf4;
