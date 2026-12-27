//! The program of the pool hostile check (`pool_hostile_check.zig`): the calls a program makes
//! on a `client.ConnectionPool`, in an order and with values a seed draws. The program keeps
//! each call's documented contract and chooses only the order and the values: it cancels at any
//! point, it calls by ids and handles that ended, it takes output into a space of any length, it
//! passes instants at and long past the pool's deadline, and it goes on after `shutdown`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_hostile_program_request = @import("pool_hostile_program_request.zig");

const limits = sim.constants.pool_hostile;
const World = pool_hostile_world.World;
const Violation = pool_hostile_world.Violation;
const Exchange = pool_hostile_world.Exchange;
const Server = pool_hostile_world.Server;
const Pool = pool_hostile_world.Pool;
const guard_byte = pool_hostile_world.guard_byte;

/// What the program does at one step.
pub const Kind = enum(u8) {
    /// One `receive` with no input.
    poll,
    /// `receive` with no input until it reports nothing.
    drain,
    request,
    /// `write_body`.
    body,
    /// `release_body`.
    release,
    cancel,
    /// `send_stream`.
    send,
    /// `deadline_ns` and `on_instant`.
    timer,
    /// `alternative`, `phase` and `take_ticket`.
    query,
    /// `set_destination`.
    destination,
    shutdown,
    /// A call by an id or a handle that ended.
    stale,
};

/// The kinds the program draws from, each as often as it is listed.
const kinds = [_]Kind{
    .poll,  .poll,        .drain,    .drain,   .drain,  .drain, .request, .request, .request, .request, .body, .body,
    .body,  .release,     .release,  .release, .cancel, .send,  .send,    .send,    .send,    .send,    .send, .timer,
    .query, .destination, .shutdown, .stale,   .stale,
};

const tag_program: u8 = 0xb0;
const tag_sent: u8 = 0xb1;
const tag_deadline: u8 = 0xb2;

pub fn step(world: *World) Violation!Kind {
    const drawn = world.pick(Kind, &kinds);
    const kind = try run(world, drawn);
    world.fold(tag_program, @intFromEnum(kind));
    return kind;
}

/// Makes the calls of `drawn`. A kind with nothing to call on is a poll.
fn run(world: *World, drawn: Kind) Violation!Kind {
    const done = switch (drawn) {
        .poll => false,
        .drain => try drain(world),
        .request => try pool_hostile_program_request.request(world),
        .body => try pool_hostile_program_request.body(world),
        .release => try release(world),
        .cancel => cancel(world),
        .send => try send(world),
        .timer => try timer(world),
        .query => try query(world),
        .destination => destination(world),
        .shutdown => shutdown(world),
        .stale => try stale(world),
    };
    if (done) return drawn;
    _ = try world.receive(.none);
    return .poll;
}

/// `receive` with no input reports an event at most `receive_events_without_input_max` times
/// in a row, while the program makes no other call.
fn drain(world: *World) Violation!bool {
    const config = &world.config;
    const events_max = Pool.receive_events_without_input_max(.{ .tcp_connections = config.tcp_connections, .requests = config.requests, .connection_requests = config.connection_requests });
    for (0..events_max) |_| {
        _ = try world.receive(.none);
        if (world.event_seen) continue;
        // Decision 208: `receive` reported each piece, so a connection holds one only while the program does.
        for (world.servers[0..config.tcp_connections]) |*server| try pool_hostile_program_request.expect_piece_known(world, server.handle);
        return true;
    }
    _ = try world.receive(.none);
    if (world.event_seen) return error.EventsUnbounded;
    return true;
}

fn holds_piece(exchange: *const Exchange) bool {
    return exchange.body_held;
}

fn any(exchange: *const Exchange) bool {
    _ = exchange;
    return true;
}

/// Gives back the piece of a streamed response a `body` event reported.
fn release(world: *World) Violation!bool {
    if (world.hostile()) return release_early(world);
    const exchange = world.live_exchange(holds_piece) orelse return false;
    world.pool.release_body(exchange.id);
    exchange.body_held = false;
    // `Response.body_len`: 0 from `release_body` until the next `body` event.
    if (exchange.response.body_len != 0) return error.ResultWrong;
    return true;
}

/// `release_body` for a live exchange with no piece to give back: its response is not streamed,
/// or no `body` event reported a piece since the last release. The call changes nothing.
fn release_early(world: *World) bool {
    const exchange = world.live_exchange(any) orelse return false;
    if (exchange.body_held) return false;
    world.pool.release_body(exchange.id);
    return true;
}

/// Ends an exchange at any point, after which the pool reports nothing for it and its memory
/// is the program's (`ConnectionPool.cancel`).
fn cancel(world: *World) bool {
    if (!world.one_in(limits.cancel_one_in)) return false;
    const exchange = world.live_exchange(any) orelse return false;
    world.pool.cancel(exchange.id, world.now_ns);
    world.end_exchange(exchange);
    world.cancel_cut = world.cancel_cut or world.protocol == .h11;
    world.counts.cancelled += 1;
    return true;
}

/// Takes the bytes the pool has to send to a server into a space of any length. The bytes after the
/// space stay the program's, and the call reports no more bytes than the space holds.
fn send(world: *World) Violation!bool {
    const index = world.random.below(world.config.tcp_connections);
    const drawn = world.pick(usize, &limits.send_spaces);
    const server = &world.servers[index];
    // A server that reads nothing takes no byte, so its socket's buffer stays full.
    if (server.socket != .open or !server.reads) return false;
    const space = if (world.honest()) @max(drawn, limits.space_frame) else drawn;
    try send_into(world, server.handle, space);
    return true;
}

fn send_into(world: *World, handle: client.ConnectionHandle, space: usize) Violation!void {
    const written = world.pool.send_stream(handle, world.output[0..space], world.now_ns);
    if (written > space or !std.mem.allEqual(u8, world.output[space..], guard_byte)) return error.WrittenPastBuffer;
    @memset(world.output[0..written], guard_byte);
    world.counts.sends += 1;
    world.counts.bytes_out += written;
    world.fold(tag_sent, written);
}

/// Reads the pool's deadline and passes an instant: the step's, the deadline, or one long
/// after it. No instant is earlier than the one before.
fn timer(world: *World) Violation!bool {
    const deadline = world.pool.deadline_ns();
    // The pool holds TCP alone, so a deadline is the end of an h11 drop (decision 146) or of the time
    // of a silent server (decision 206).
    const ends_when_idle = world.config.timeouts.read_ns != null;
    if (deadline != null and world.protocol != .h11 and !ends_when_idle) return error.ResultWrong;
    world.fold(tag_deadline, deadline orelse 0);
    const jumps = world.one_in(limits.deadline_one_in) and !world.honest();
    const late = world.coin();
    if (jumps) {
        const reached = @max(world.now_ns, deadline orelse world.now_ns);
        world.now_ns = if (late) reached + limits.hour_ns else reached;
    }
    world.pool.on_instant(world.now_ns);
    return true;
}

fn query(world: *World) Violation!bool {
    const slot: u32 = @intCast(world.random.below(world.config.tcp_connections));
    _ = world.pool.alternative();
    _ = world.pool.has_unreported_end();
    _ = world.pool.phase(slot);
    // No server issues a ticket in cleartext.
    if (world.pool.take_ticket(world.servers[slot].handle) != null) return error.ResultWrong;
    return true;
}

/// Gives the pool the addresses of a later DNS answer, with the origin's port
/// (`ConnectionPool.set_destination`).
fn destination(world: *World) bool {
    const first = world.random.below(limits.addresses);
    const addresses = if (world.coin()) world.addresses[first..] else world.addresses[0 .. first + 1];
    world.pool.set_destination(&.{ .addresses = addresses, .port = limits.port });
    return true;
}

/// Shuts the pool down once in `shutdown_one_in` draws, and again in a pool it shut down.
fn shutdown(world: *World) bool {
    if (!world.one_in(limits.shutdown_one_in)) return false;
    world.pool.shutdown();
    if (!world.shut_down) world.ending_steps = 0;
    world.shut_down = true;
    world.counts.shutdowns += 1;
    return true;
}

/// The calls of a program that kept an id or a handle past its end. Each changes nothing: the
/// pool holds no exchange by the id and no connection by the handle.
fn stale(world: *World) Violation!bool {
    const by_id = world.coin();
    const unknown = world.coin();
    world.counts.stale_calls += 1;
    if (by_id) {
        // An id the pool gave and that ended, or one it has not given yet.
        const id = if (unknown) @as(client.RequestId, @enumFromInt(world.last_id + 1)) else world.ended_id() orelse return false;
        return stale_id(world, id);
    }
    const handle = world.ended_handle() orelse return false;
    return stale_handle(world, handle);
}

const StaleId = enum { write, release, cancel };

fn stale_id(world: *World, id: client.RequestId) Violation!bool {
    switch (world.pick(StaleId, std.enums.values(StaleId))) {
        .write => {
            const refusal = world.pool.write_body(id, pool_hostile_world.payload[0..limits.piece_short], .more);
            world.called(true);
            if (refusal != error.UnknownRequest) return error.ResultWrong;
        },
        // `release_body`: an id the pool does not hold changes nothing.
        .release => world.pool.release_body(id),
        .cancel => world.pool.cancel(id, world.now_ns),
    }
    return true;
}

const StaleHandle = enum { send, start, closed, ticket, bytes };

fn stale_handle(world: *World, handle: client.ConnectionHandle) Violation!bool {
    switch (world.pick(StaleHandle, std.enums.values(StaleHandle))) {
        // `send_stream`: 0 for a handle that names no running connection.
        .send => {
            const sends = world.counts.bytes_out;
            try send_into(world, handle, limits.space_frame);
            if (world.counts.bytes_out != sends) return error.ResultWrong;
        },
        .start => world.pool.start_tcp(handle, limits.start_unix_seconds, null) catch return error.ResultWrong,
        // `transport_closed` and `transport_failed`: a handle whose `close` went out names nothing.
        .closed => {
            world.pool.transport_closed(handle);
            world.pool.transport_failed(handle);
        },
        .ticket => {
            if (world.pool.take_ticket(handle) != null) return error.ResultWrong;
            try pool_hostile_program_request.expect_piece_known(world, handle);
        },
        // `Event.close`: the bytes of a connection that ended are never the next one's. The
        // call consumes no more than it was given, which `World.receive` checks.
        .bytes => {
            var bytes = [_]u8{ 'H', 'T', 'T', 'P' };
            _ = try world.receive(.{ .stream = .{ .connection = handle, .bytes = &bytes } });
        },
    }
    return true;
}
