//! The program of the pool secure hostile check (`pool_secure_hostile_check.zig`): the calls a
//! program makes on a `client.ConnectionPool` over TLS, with TCP and QUIC, in an order and with
//! values a seed draws. Its requests are those of the pool hostile check's program
//! (`pool_hostile_program_request.zig`).
//!
//! The program keeps each call's documented contract and chooses only the order and the
//! values. It cancels at any point, calls by ids and handles that ended, takes records and
//! datagrams into a space of any length, passes instants at and long past the pool's deadline,
//! which holds the fallback delay, and goes on after `shutdown`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const pool_hostile_program_request = @import("pool_hostile_program_request.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");

const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;
const World = pool_secure_hostile_world.World;
const Violation = pool_secure_hostile_world.Violation;
const Exchange = pool_secure_hostile_world.Exchange;
const Pool = pool_secure_hostile_world.Pool;
const guard_byte = pool_secure_hostile_world.guard_byte;

comptime {
    assert(secure.space_record == client.constants.limits.stream_output_len_min);
}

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
    /// `send_stream`, or `send_datagram`.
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
    .poll, .poll,    .drain,   .drain,   .drain,       .drain,    .request, .request, .request, .request, .body, .body,
    .body, .release, .release, .release, .cancel,      .send,     .send,    .send,    .send,    .send,    .send, .send,
    .send, .timer,   .timer,   .query,   .destination, .shutdown, .stale,   .stale,
};

const tag_program: u8 = 0xb0;
const tag_sent: u8 = 0xb1;
const tag_deadline: u8 = 0xb2;
const tag_datagram: u8 = 0xb3;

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
/// in a row, while the program makes no other call than those the bound allows: it takes the
/// ticket a `ticket` names, and it drops the socket a `close` names.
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

/// `release_body` for a live exchange with no piece to give back, which changes nothing.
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
    world.cancel_cut = world.cancel_cut or world.config.protocols.h11;
    world.counts.cancelled += 1;
    return true;
}

/// Takes what the pool has to send on one transport the seed draws among those the program holds:
/// the records of a TCP connection, or the datagrams of the QUIC connection.
fn send(world: *World) Violation!bool {
    const drawn = world.random.below(world.config.tcp_connections + 1);
    const space_drawn = world.pick(usize, &secure.send_spaces);
    const quic_open = world.quic.socket == .open;
    if (drawn == world.config.tcp_connections or world.servers[drawn].socket != .open) {
        if (!quic_open) return false;
        try send_datagrams(world);
        return true;
    }
    const server = &world.servers[drawn];
    const session = world.session_of(server);
    // A server that reads nothing takes no byte, so its socket's buffer stays full.
    if (!server.reads) return false;
    const space = if (world.honest()) @max(space_drawn, secure.space_record) else space_drawn;
    const taken = @min(space, session.input_free());
    const written = try send_into(world, server.handle, taken);
    session.take(world.output[0..written]);
    // The space was the pool's to write in, past the bytes it reports too.
    @memset(world.output[0..taken], guard_byte);
    return true;
}

/// Takes the bytes the pool has to send on a TCP connection into a space of any length. The bytes
/// after the space stay the program's, and the call reports no more bytes than the space holds.
fn send_into(world: *World, handle: client.ConnectionHandle, space: usize) Violation!usize {
    const written = world.pool.send_stream(handle, world.output[0..space], world.now_ns);
    if (written > space or !std.mem.allEqual(u8, world.output[space..], guard_byte)) return error.WrittenPastBuffer;
    world.counts.sends += 1;
    world.counts.bytes_out += written;
    world.fold(tag_sent, written);
    return written;
}

/// Takes the datagrams the pool has to send, each into a space of one drawn length, and passes each
/// to the server. A seed that is not honest loses one now and then. An honest program gives a space
/// that holds a whole datagram (RFC 9000 §14.1).
fn send_datagrams(world: *World) Violation!void {
    const server = &world.quic;
    const drawn = world.pick(usize, &secure.datagram_spaces);
    const space = if (world.honest()) @max(drawn, secure.datagram_len) else drawn;
    for (0..secure.datagrams_step_max) |_| {
        const lost = world.one_in(secure.datagram_fate_one_in) and !world.honest();
        const sent = world.pool.send_datagram(world.output[0..space], world.now_ns) orelse return;
        const len = sent.bytes.len;
        if (len > space or (len > 0 and sent.bytes.ptr != world.output[0..].ptr)) return error.WrittenPastBuffer;
        if (!std.mem.allEqual(u8, world.output[space..], guard_byte)) return error.WrittenPastBuffer;
        if (!sent.to.eql(&server.to)) return error.DatagramAddressWrong;
        if (!lost) server.take(world, world.output[0..len]);
        @memset(world.output[0..space], guard_byte);
        world.counts.datagrams_out += 1;
        world.counts.bytes_out += len;
        world.fold(tag_datagram, len);
    }
}

/// Reads the pool's deadline and passes an instant: the step's, the deadline, or one long
/// after it. No instant is earlier than the one before.
fn timer(world: *World) Violation!bool {
    const deadline = world.pool.deadline_ns();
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

/// An honest program passes the instant as soon as it reaches the pool's deadline, as a loop
/// does, so QUIC's timers run (RFC 9002 §6.2).
pub fn on_time(world: *World) void {
    if (!world.honest()) return;
    const deadline = world.pool.deadline_ns() orelse return;
    if (deadline <= world.now_ns) world.pool.on_instant(world.now_ns);
}

/// `alternative`, `phase` of each slot, the QUIC slot too, and `take_ticket` for a connection
/// the program holds, which keeps what it gives.
fn query(world: *World) Violation!bool {
    const slot: u32 = @intCast(world.random.below(world.config.tcp_connections + 1));
    _ = world.pool.alternative();
    _ = world.pool.has_unreported_end();
    _ = world.pool.phase(slot);
    const handle = if (slot == world.config.tcp_connections) world.quic.handle else world.servers[slot].handle;
    const transport: client.Transport = if (slot == world.config.tcp_connections) .quic else .tcp;
    // Decision 208: no socket of its own waits for a piece over QUIC.
    if (transport == .quic and world.pool.holds_body(handle)) return error.ResultWrong;
    const ticket = world.pool.take_ticket(handle) orelse return true;
    world.kept[@intFromEnum(transport)] = .{ .held = true, .ticket = ticket, .taken_ns = world.now_ns };
    world.counts.tickets += 1;
    return true;
}

/// Gives the pool the values of a later DNS answer, with the origin's port
/// (`ConnectionPool.set_destination`).
fn destination(world: *World) bool {
    const first = world.random.below(limits.addresses);
    const addresses = if (world.coin()) world.addresses[first..] else world.addresses[0 .. first + 1];
    world.pool.set_destination(&world.destination(addresses));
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

/// The calls of a program that kept an id or a handle past its end, and its calls for the
/// wrong transport. Each changes nothing.
fn stale(world: *World) Violation!bool {
    const by_id = world.coin();
    const unknown = world.coin();
    world.counts.stale_calls += 1;
    if (by_id) {
        // An id the pool gave and that ended, or one it has not given yet.
        const id = if (unknown) @as(client.RequestId, @enumFromInt(world.last_id + 1)) else world.ended_id() orelse return false;
        return stale_id(world, id);
    }
    if (unknown) return crossed(world);
    const handle = world.ended_handle() orelse return false;
    return stale_handle(world, handle);
}

/// The first bytes of a record of application data (RFC 9846 §5.2).
const record_start = "\x17\x03\x03\x00";

const StaleId = enum { write, release, cancel };

fn stale_id(world: *World, id: client.RequestId) Violation!bool {
    switch (world.pick(StaleId, std.enums.values(StaleId))) {
        .write => {
            const refusal = world.pool.write_body(id, pool_secure_hostile_world.payload[0..limits.piece_short], .more);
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
        // `send_stream`: 0 for a handle that names no running TCP connection.
        .send => {
            if (try send_into(world, handle, limits.space_frame) != 0) return error.ResultWrong;
            @memset(world.output[0..limits.space_frame], guard_byte);
        },
        .start => world.pool.start_tcp(handle, world.now_seconds(), null) catch return error.ResultWrong,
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
            var bytes = record_start.*;
            _ = try world.receive(.{ .stream = .{ .connection = handle, .bytes = &bytes } });
        },
    }
    return true;
}

const Crossed = enum { stream_bytes, send_stream, start_tcp, datagram, send_datagram };

/// Calls that name the QUIC connection where a TCP connection belongs, and a datagram passed
/// or asked for with no QUIC connection running.
fn crossed(world: *World) Violation!bool {
    const quic_open = world.quic.socket == .open;
    switch (world.pick(Crossed, std.enums.values(Crossed))) {
        .stream_bytes => {
            if (!quic_open) return false;
            var bytes = record_start.*;
            _ = try world.receive(.{ .stream = .{ .connection = world.quic.handle, .bytes = &bytes } });
        },
        .send_stream => return quic_open and try crossed_send(world),
        .start_tcp => {
            if (!quic_open) return false;
            world.pool.start_tcp(world.quic.handle, world.now_seconds(), null) catch return error.ResultWrong;
        },
        .datagram => {
            if (world.quic.socket != .none) return false;
            var bytes: [secure.datagram_small]u8 = @splat(0);
            _ = try world.receive(.{ .datagram = .{ .bytes = &bytes, .from = world.addresses[0] } });
        },
        // `send_datagram`: null while no QUIC connection runs, before `start_quic` too.
        .send_datagram => {
            if (quic_open) return false;
            if (world.pool.send_datagram(world.output[0..secure.datagram_len], world.now_ns) != null) return error.ResultWrong;
        },
    }
    return true;
}

/// `send_stream` with the handle of the QUIC connection that runs.
fn crossed_send(world: *World) Violation!bool {
    if (try send_into(world, world.quic.handle, limits.space_frame) != 0) return error.ResultWrong;
    @memset(world.output[0..limits.space_frame], guard_byte);
    return true;
}
