//! One worker of the test-only server (`../server.zig`): a core's Rotor loop, its listening socket,
//! its sockets in a fixed array, and one session, whose engine serves every connection of the
//! worker (`server_session.zig`, design §8 step 21b.6).
//!
//! Each turn waits in the loop's `tick` until an operation ends or the engine's next deadline
//! passes. It hands each event to the socket it names (`server_socket.zig`), hands the engine
//! the instant when a deadline is due, steps every entry a socket or the engine named, and last
//! submits what each socket it changed needs next. A socket whose peer closed first tells the
//! engine, which ends its connection.
//!
//! A socket and its entry in the session share an index, and the worker accepts from the kernel
//! only while a socket is free. Every connection the engine holds belongs to a socket that is
//! not free, so a free socket implies a free slot in the engine.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const h11 = @import("h11");
const server = @import("server");
const constants = @import("../constants.zig");
const entropy = @import("../entropy.zig");
const cpu = @import("../cpu.zig");
const h11_echo = @import("../h11/h11_echo.zig");
const server_mode = @import("server_mode.zig");
const server_session = @import("server_session.zig");
const server_routes = @import("server_routes.zig");
const server_forms = @import("server_forms.zig");
const server_websocket = @import("server_websocket.zig");
const server_socket = @import("server_socket.zig");

const Socket = server_socket.Socket;
const Kind = server_socket.Kind;
const kind_bits = server_socket.kind_bits;
const Touched = std.bit_set.IntegerBitSet(constants.connections_per_worker_max);

/// The user data of the one accept a worker keeps in flight. No socket's user data reaches it.
pub const accept_user_data: u64 = std.math.maxInt(u64);

/// The operations a worker's loop holds in flight: an accept, and for each socket a receive, a
/// send, a close and the shutdown of a staged close (decision 160).
const loop_options: rotor.Loop.Options = .{
    .operations = constants.connections_per_worker_max * server_socket.operations_per_socket + 1,
};

/// Steps one turn takes at most. A step that leaves its entry pending is taken again, so this
/// only bounds the loop, and what it leaves keeps the next tick from waiting.
const steps_per_turn_max: usize = constants.connections_per_worker_max * constants.steps_per_read_max;

/// One worker: a core's loop, listener, sockets and session. One thread touches these fields
/// once the worker runs, and the loop's memory, aligned to a cache line or more, keeps the next
/// worker off this one's lines.
pub const Worker = struct {
    /// Which of `workers` this is, which picks its sockets' echoes.
    index: usize,
    loop_memory: [rotor.Loop.memory_bytes(&loop_options)]u8 align(@max(rotor.memory_alignment, constants.cache_line_bytes)),
    loop: rotor.Loop,
    listener: rotor.Descriptor,
    accepting: bool,
    sockets: [constants.connections_per_worker_max]Socket,
    /// The sockets this turn changed, which it arms at its end.
    touched: Touched,
    /// The entry after the one the worker stepped last, where the next step looks first. A turn
    /// that ends early then starves no entry.
    serve_cursor: usize,
    events: [loop_options.operations]rotor.Event,
    /// The h11 decoders the worker's connections share, and their buffer (decisions 91 and 98).
    decoders: h11.coding.Pool(.{ .count = constants.h11_decoders_per_worker }),
    decoded: [constants.h11_decoded_len]u8,
    /// The encoders the worker's connections code responses with under `--coded` (decision 101).
    encoders: server.EncoderPool(.{ .count = constants.encoders_per_worker, .level = server.constants.policy.encoder_level_default }),
    /// Room for a TLS session for each of the worker's connections, which its engine takes under
    /// `--tls` (decision 167).
    tls_buffer: [server.Config.tls_buffer_len(constants.connections_per_worker_max)]u8,
    /// What the worker's engine serves under: the identity or none, the versions, and the
    /// decoders.
    config: server.Config,
    /// The engine and what each socket's connection owes. It stays where `start` found it.
    session: server_session.WorkerSession,
};

/// The workers, in static storage: each is large, and there is one per core at most.
pub var workers: [constants.workers_max]Worker align(@alignOf(Worker)) = undefined;

/// Each worker's router pool in the `--routes github` mode, which `begin` prepares in that mode
/// alone (design §8 step 13f).
var github_pools: [constants.workers_max]server_routes.github.Pool align(@alignOf(server_routes.github.Pool)) = undefined;
/// Each worker's router pool in the `--routes kubernetes` mode (design §8 step 13l).
var kubernetes_pools: [constants.workers_max]server_routes.kubernetes.Pool align(@alignOf(server_routes.kubernetes.Pool)) = undefined;
/// Each worker's router pool in the `--routes forms` mode (design §8 step 82).
var forms_pools: [constants.workers_max]server_forms.Pool align(@alignOf(server_forms.Pool)) = undefined;
/// Each worker's router pool in the `--routes websocket` mode (design §8 step 127).
var websocket_pools: [constants.workers_max]server_websocket.Pool align(@alignOf(server_websocket.Pool)) = undefined;

comptime {
    // The loop's memory leads the struct, so its alignment is the struct's, and every worker
    // starts and ends on a cache line.
    assert(@alignOf(Worker) >= constants.cache_line_bytes);
    assert(@sizeOf(Worker) % constants.cache_line_bytes == 0);
    assert(loop_options.operations <= rotor.constants.batch_max);
    assert(constants.connections_per_worker_max < accept_user_data >> kind_bits);
}

/// Where each socket of each worker keeps its echo in the `--echo` mode. Apart from the
/// sessions, so the mode costs every other one nothing, and mapped by the operating system only
/// when a connection touches it.
var echoes: [constants.workers_max][constants.connections_per_worker_max]h11_echo.Echo align(@alignOf(h11_echo.Echo)) = undefined;

/// Binds the listener of each of the first `count` workers, before any worker runs, and returns
/// the port they share. With a `port` of 0 the first takes the port the kernel chooses, and the
/// others bind that one (https://github.com/c4milo/colibri/issues/94).
pub fn bind_listeners(port: u16, count: usize) !u16 {
    assert(count >= 1 and count <= constants.workers_max);
    var bound = port;
    for (workers[0..count], 0..) |*worker, index| {
        const address = rotor.Address.ipv4(server_mode.listen_address, bound);
        worker.listener = try rotor.sync.listen(&address, .{ .backlog = constants.kernel_backlog, .reuse_port = true });
        const local = try rotor.sync.local_address(worker.listener);
        // SO_REUSEPORT: each worker's listener has the port of the first.
        assert(index == 0 or local.port == bound);
        bound = local.port;
    }
    assert(bound != 0);
    return bound;
}

/// Prepares `workers[index]` and starts its engine under what the command line asked for
/// (`server_mode.zig`). The main thread calls it for every worker before a listener is bound, so
/// an identity the engine refuses ends the run before a peer can connect.
pub fn start(index: usize) server.StartError!void {
    const worker = &workers[index];
    worker.index = index;
    for (&worker.sockets) |*socket| socket.live = false;
    worker.accepting = false;
    worker.touched = Touched.initEmpty();
    worker.serve_cursor = 0;
    worker.decoders.init();
    worker.config = .{
        // The CPU features stdx's codecs use: the ones the program's context holds, asked of the
        // CPU once, and not in colibri (decision 169).
        .cpu_features = cpu.features(),
        .tls = server_mode.identity,
        .tls_buffer = if (server_mode.identity == null) &.{} else &worker.tls_buffer,
        .protocols = server_mode.versions,
        .decoders = worker.decoders.storage(),
        .decoded = &worker.decoded,
        .h3_alternative = server_mode.h3_alternative,
    };
    if (server_mode.coded_mode) {
        worker.encoders.init();
        worker.config.codings = &server_mode.served_codings;
        worker.config.encoders = worker.encoders.encoders();
    }
    // The loop starts on the worker's own thread, later, so no instant is read yet. This start
    // checks the identity before a listener is bound, and issues no ticket.
    try begin(worker, .{ .unix_seconds = 0, .monotonic_ns = 0 });
}

/// Starts the worker's engine at `now`, with the router's pool in the `--routes` mode. The
/// engine holds no connection yet.
fn begin(worker: *Worker, now: server.Timestamp) server.StartError!void {
    // A Unix time pairs with an instant a tick read: the monotonic clock is past 0 by then.
    assert(now.unix_seconds == 0 or now.monotonic_ns > 0);
    try worker.session.init(&worker.config, now);
    switch (server_mode.routes_mode) {
        .none => {},
        .github => {
            github_pools[worker.index].init();
            worker.session.routes = .{ .github = &github_pools[worker.index] };
        },
        .kubernetes => {
            kubernetes_pools[worker.index].init();
            worker.session.routes = .{ .kubernetes = &kubernetes_pools[worker.index] };
        },
        .forms => {
            forms_pools[worker.index].init();
            worker.session.routes = .{ .forms = &forms_pools[worker.index] };
        },
        .websocket => {
            websocket_pools[worker.index].init();
            worker.session.routes = .{ .websocket = &websocket_pools[worker.index] };
        },
    }
}

/// Serves connections on `workers[index]`, which `start` prepared and whose listener is bound,
/// until the process is stopped.
pub fn run(index: usize) !void {
    const worker = &workers[index];
    // Decision 175: each thread that runs TLS sets its own timing, which stdx states to chapulin.
    cpu.set_timing();
    // Rotor's rule: the loop belongs to the thread that starts it.
    try worker.loop.init(&worker.loop_memory, &loop_options);
    defer worker.loop.deinit();
    // The engine dates each ticket from the Unix seconds plus the loop's time since this instant,
    // so the two start together here, before the first accept (decision 161). The loop reads its
    // clock at a tick, and this first one waits for nothing (decision 63).
    if (server_mode.unix_seconds) |seconds| {
        _ = try worker.loop.tick(&worker.events, 0);
        try begin(worker, .{ .unix_seconds = seconds, .monotonic_ns = worker.loop.now_ns() });
    }
    defer rotor.sync.close_now(worker.listener);
    while (true) try turn(worker);
}

/// One turn of the loop: an accept when a socket is free, one tick, what its events ask for, and
/// then the operations each socket it changed needs next.
fn turn(worker: *Worker) !void {
    arm_accept(worker);
    const deadline_ns = worker.session.deadline_ns();
    const count = try worker.loop.tick(&worker.events, wait_ns(worker, deadline_ns, worker.loop.now_ns()));
    const now_ns = worker.loop.now_ns();
    handle(worker, worker.events[0..count], deadline_ns, now_ns);
    arm(worker);
}

/// How long the tick after `now_ns` may wait: until `deadline_ns`, the soonest deadline of a
/// connection, and never longer than Rotor's longest wait. No time while the session has work
/// left.
pub fn wait_ns(worker: *const Worker, deadline_ns: ?u64, now_ns: u64) u64 {
    if (!worker.session.settled()) return 0;
    const at_ns = deadline_ns orelse return rotor.constants.wait_ns_max;
    return @min(rotor.constants.wait_ns_max, at_ns -| now_ns);
}

/// What a turn does with its tick's events at `now_ns`, with no call on the loop: each event goes
/// to its socket, the engine gets the instant when `deadline_ns`, read before the tick, has
/// passed, and every entry an event named is stepped.
pub fn handle(worker: *Worker, events: []const rotor.Event, deadline_ns: ?u64, now_ns: u64) void {
    for (events) |event| on_event(worker, event, now_ns);
    const due = if (deadline_ns) |at_ns| at_ns <= now_ns else false;
    // With no deadline due the engine has nothing to fire, so the call is skipped.
    if (due or worker.session.undrained) worker.session.on_instant(now_ns);
    serve(worker, now_ns);
}

fn on_event(worker: *Worker, event: rotor.Event, now_ns: u64) void {
    if (event.user_data == accept_user_data) return on_accept(worker, event, now_ns);
    const index: usize = @intCast(event.user_data >> kind_bits);
    const kind: Kind = @enumFromInt(@as(u8, @truncate(event.user_data)));
    const socket = &worker.sockets[index];
    assert(socket.live);
    switch (kind) {
        .receive => socket.on_received(event),
        .send => end_send(worker, index, event, now_ns),
        .close => socket.closed = true,
        .shutdown => socket.on_shut_down(event),
    }
    // The peer closed first, or the socket failed: the engine ends the connection.
    if (socket.failed) worker.session.peer_closed(index, now_ns);
    worker.session.mark(index);
}

/// Takes the end of the send of the socket at `index`, and hands the engine what the send took.
/// The engine returns no more bytes for a connection it closed (decision 176 as amended). So a
/// socket whose connection closed sends the rest of the bytes in flight first, from where the
/// engine holds them, and the engine hears of the bytes once they are all out or the socket failed.
fn end_send(worker: *Worker, index: usize, event: rotor.Event, now_ns: u64) void {
    const socket = &worker.sockets[index];
    const held = socket.outgoing;
    const sent = socket.on_sent(event);
    const closed = worker.session.entries[index].closing;
    if (closed and sent > 0 and sent < held.len) return socket.give(held[sent..]);
    worker.session.sent(index, sent, now_ns);
}

/// Keeps one accept in flight while a socket is free. A worker with every socket taken leaves
/// new connections in the kernel's backlog until one frees.
pub fn arm_accept(worker: *Worker) void {
    if (worker.accepting or free_socket(worker) == null) return;
    const taken = worker.loop.submit(&.{rotor.Operation.accept(accept_user_data, worker.listener)}, &.{});
    assert(taken == 1);
    worker.accepting = true;
}

/// Takes the socket an accept delivered into a free entry, at `now_ns`, and starts its
/// connection in the engine.
fn on_accept(worker: *Worker, event: rotor.Event, now_ns: u64) void {
    worker.accepting = false;
    const descriptor: rotor.Descriptor = @intCast(event.outcome() catch return);
    const index = free_socket(worker) orelse unreachable; // `arm_accept` waits for one.
    const socket = &worker.sockets[index];
    socket.open(descriptor);
    send_at_once(descriptor);
    // `server_options.read` refuses `--echo` but for h11 in cleartext.
    const echo: ?*h11_echo.Echo = if (server_mode.echo_mode) &echoes[worker.index][index] else null;
    const tls = server_mode.identity != null;
    // A free socket implies a free slot, so the engine refuses only a session chapulin does
    // not start.
    if (!worker.session.accept(index, tls, echo, now_ns)) socket.failed = true;
    worker.session.mark(index);
}

/// Turns Nagle's algorithm off on an accepted socket (TCP_NODELAY), so a small response leaves at
/// once and does not wait for the peer to acknowledge the one before it. With it on, h2 at low
/// rates waited about 3 ms a request on the judge (design §8 step 13f), as Go's server, which sets
/// it, did not. A socket that refuses the option is served as it is.
pub fn send_at_once(descriptor: rotor.Descriptor) void {
    rotor.sync.set_no_delay(descriptor, true) catch {};
}

/// The index of an entry this worker can put a socket in.
pub fn free_socket(worker: *Worker) ?usize {
    for (&worker.sockets, 0..) |*socket, index| {
        if (!socket.live) return index;
    }
    return null;
}

/// Steps every entry a socket or the engine named, until none is named.
fn serve(worker: *Worker, now_ns: u64) void {
    for (0..steps_per_turn_max) |_| {
        const index = worker.session.next_pending_from(worker.serve_cursor) orelse return;
        worker.serve_cursor = (index + 1) % constants.connections_per_worker_max;
        // A step that gave its socket many bytes ends the turn. The tick after it sends them while
        // they are in the cache, before another entry's step writes more (design §8 step 137).
        if (serve_entry(worker, index, now_ns) >= constants.send_now_len_min) return;
    }
}

/// Steps the session over the socket at `index`: its unread bytes go in. A socket Rotor has
/// finished with, whose connection the engine has ended, frees its entry. Returns the bytes the
/// step gave the socket to send.
fn serve_entry(worker: *Worker, index: usize, now_ns: u64) usize {
    const socket = &worker.sockets[index];
    if (!socket.live) return 0;
    if (socket.finished() and !worker.session.entries[index].attached) {
        socket.live = false;
        return 0;
    }
    worker.touched.set(index);
    if (socket.stopped()) return 0;
    // A socket has one send in flight at most: one that holds bytes in flight, in a send or
    // before it, begins no other until that send ended.
    const socket_free = socket.outgoing.len == 0;
    const stepped = worker.session.step(index, socket.unread(), socket_free, now_ns);
    socket.consume(stepped.consumed);
    // The socket sends the bytes in flight from where the engine holds them (decision 176).
    if (stepped.to_send.len > 0) socket.give(stepped.to_send);
    // The engine closed the connection: the socket closes once its bytes are out.
    if (worker.session.entries[index].closing) socket.closing = true;
    // The engine closes in stages: the socket's write side closes once its bytes are out.
    if (worker.session.entries[index].half_closing) socket.half_closing = true;
    return stepped.to_send.len;
}

/// Begins the send of the records that the TLS connection of the socket at `index` owes
/// (decision 176). The call seals the connection's output, which frees its room, and the engine
/// then reports what the room brings. So the worker calls it once every entry of the turn was
/// stepped: no step of the turn reads those events before the socket sends (design §8 step 80).
/// A socket that holds bytes in flight begins no other send, and a stopped socket sends no more.
pub fn begin_send_sealed(worker: *Worker, index: usize) void {
    const socket = &worker.sockets[index];
    if (socket.stopped() or socket.outgoing.len > 0) return;
    const sealed = worker.session.begin_send_sealed(index);
    if (sealed.len > 0) socket.give(sealed);
}

/// Submits what each socket this turn changed needs next. A cleartext socket began its
/// send in its step, and knows of a `close` that the send brought, so one that closes
/// arms no receive (decision 176 as amended). A TLS socket takes its records here.
pub fn arm(worker: *Worker) void {
    for (0..constants.connections_per_worker_max) |_| {
        const index = worker.touched.toggleFirstSet() orelse return;
        const socket = &worker.sockets[index];
        if (!socket.live) continue;
        begin_send_sealed(worker, index);
        socket.arm(&worker.loop, index);
    }
}

test {
    _ = @import("server_worker_test.zig");
    _ = @import("server_worker_sealed_test.zig");
    // The tests of the `--routes websocket` mode drive a worker. They are here, and not at the
    // route's file: the client's test program reads that file through the session, and with
    // the worker's pools its data passes the 2 GB that its code reaches (design §8 step 130).
    _ = @import("server_websocket_test.zig");
    _ = @import("server_websocket_direct_test.zig");
    _ = @import("server_websocket_flood_test.zig");
}
