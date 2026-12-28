//! The program's calls that QUIC alone has, in the engine secure hostile check
//! (`engine_secure_hostile_check.zig`): `send_datagram` into a space of any length, and the calls
//! that take a connection's handle, made with the handle of a QUIC connection, which runs or
//! which ended. The calls both transports share are the engine hostile check's
//! (`engine_hostile_program.zig`), and they answer a request of a QUIC connection as they
//! answer one of a TCP connection.
//!
//! The program is also the network: it passes each datagram it took from the engine to the
//! peer whose address the engine named, or loses it when that peer learns nothing.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const h3 = @import("h3");
const server = @import("server");
const identity = @import("client_trace_identity.zig");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_secure_hostile_world = @import("engine_secure_hostile_world.zig");
const engine_secure_hostile_datagram = @import("engine_secure_hostile_datagram.zig");
const engine_secure_hostile_packet = @import("engine_secure_hostile_packet.zig");

const base = sim.constants.engine_hostile;
const limits = sim.constants.engine_secure_hostile;
const Secure = engine_secure_hostile_world.Secure;
const Violation = engine_secure_hostile_world.Violation;
const ConnectionHandle = engine_secure_hostile_world.ConnectionHandle;
const Endpoint = engine_secure_hostile_datagram.Endpoint;

/// What the program does at one step.
pub const Kind = enum(u8) {
    /// `send_datagram`, until the engine has none to send or the step's count is reached.
    send,
    /// A TCP call by the handle of a QUIC connection that runs.
    stream_call,
    /// A call by the handle of a QUIC connection that ended.
    stale,
    timeouts,
    name,
};

const kinds = [_]Kind{ .send, .send, .send, .send, .send, .stream_call, .stale, .timeouts, .name };

const StreamCall = enum { send, output, sent, closed, bytes };

/// Takes one step of the program and returns its kind.
pub fn step(secure: *Secure) Violation!Kind {
    const world = &secure.world;
    const kind = world.pick(Kind, &kinds);
    secure.counts.datagram_calls += 1;
    switch (kind) {
        .send => try send(secure),
        .stream_call => try stream_call(secure),
        .stale => try stale(secure),
        .timeouts => try timeouts(secure),
        .name => try name(secure),
    }
    world.fold(tag_program, @intFromEnum(kind));
    try secure.check();
    return kind;
}

/// Takes the datagrams the engine has to send into a space of a drawn length, and passes each to its
/// peer. A space too short for a datagram takes none.
fn send(secure: *Secure) Violation!void {
    const world = &secure.world;
    const space_len = world.pick(usize, &limits.datagram_spaces);
    for (0..limits.datagrams_per_step_max) |_| {
        const space = secure.datagram[0..space_len];
        // The datagram before is the peer's now, and the space holds nothing.
        @memset(&secure.datagram, engine_hostile_world.guard_byte);
        const datagram = world.engine.send_datagram(space, world.now_ns);
        for (secure.datagram[space_len..][0..base.guard_len]) |byte| {
            if (byte != engine_hostile_world.guard_byte) return error.DatagramPastBuffer;
        }
        const sent = datagram orelse break;
        const len = sent.bytes.len;
        if (sent.bytes.ptr != space.ptr or len > space_len or len == 0) return error.DatagramPastBuffer;
        secure.counts.datagrams_out += 1;
        world.counts.bytes_out += len;
        world.fold(tag_sent, len);
        world.fold(tag_sent, sent.to.port);
        try route(secure, space[0..len], &sent.to);
    }
}

fn route(secure: *Secure, bytes: []u8, to: *const quic.PeerAddress) Violation!void {
    if (engine_secure_hostile_datagram.is_junk(to)) {
        // RFC 9000 §6 and §8.1.2: Version Negotiation, a Retry, or the answer to an Initial
        // whose first bytes alone were QUIC's.
        secure.counts.datagrams_stateless += 1;
        return;
    }
    const index = engine_secure_hostile_datagram.peer_of(to) orelse return error.DatagramToNoPeer;
    try receive(secure, &secure.endpoints[index], bytes);
}

/// A peer reads one datagram of the engine's, and then what its streams hold.
fn receive(secure: *Secure, endpoint: *Endpoint, bytes: []u8) Violation!void {
    const world = &secure.world;
    if (endpoint.stage != .running or endpoint.traits.deaf) return;
    const complete = endpoint.completed;
    const retry = endpoint.receive(bytes, world.now_ns) catch return engine_secure_hostile_packet.fail(secure, endpoint);
    secure.counts.retries += @intFromBool(retry);
    secure.counts.connections_complete += @intFromBool(endpoint.completed and !complete);
    const refused = endpoint.refused;
    const read_len = endpoint.read(world.now_ns) catch return engine_secure_hostile_packet.fail(secure, endpoint);
    secure.counts.responses_refused += endpoint.refused - refused;
    secure.counts.stream_bytes_read += read_len;
    world.fold(tag_received, read_len);
    const close = endpoint.close orelse return;
    endpoint.stage = .over;
    secure.counts.connections_closed += 1;
    world.fold(tag_received, close.error_code);
    if (engine_secure_hostile_world.trace) std.debug.print("  peer {d} read a close: application={} code=0x{x} completed={}\n", .{ endpoint.index, close.application, close.error_code, endpoint.completed });
    // RFC 9114 §5.2 and §8.1: an engine that closes a connection of an honest peer says
    // H3_NO_ERROR, or NO_ERROR (RFC 9000 §20.1). RFC 9000 §10.2.3: before the engine's
    // handshake completes, an application's close leaves as APPLICATION_ERROR, which a
    // `shutdown` causes. The peer's handshake can be complete before the engine reads the
    // peer's Finished, so `endpoint.completed` does not tell the two apart (seed 0x1db).
    const early = !close.application and close.error_code == quic.error_code.application_error;
    const graceful = early or close.error_code == no_error_of(close.application);
    if (world.honest() and !graceful) return error.PeerSessionFailed;
}

fn no_error_of(application: bool) u64 {
    return if (application) h3.constants.protocol.error_no_error else quic.error_code.no_error;
}

/// A TCP call by the handle of a QUIC connection that runs. Each returns what it returns for a
/// handle that names no TCP connection.
fn stream_call(secure: *Secure) Violation!void {
    const world = &secure.world;
    const drawn = world.pick(StreamCall, std.enums.values(StreamCall));
    const handle = secure.live_datagram() orelse return;
    // `transport_closed` says the socket of a TCP connection closed. A QUIC connection has
    // none, so a program that keeps the contract does not make that call.
    if (drawn == .closed) return;
    try by_handle(secure, handle, drawn);
}

/// A call by the handle of a QUIC connection whose `ended` came. It names no connection.
fn stale(secure: *Secure) Violation!void {
    const world = &secure.world;
    const drawn = world.pick(StreamCall, std.enums.values(StreamCall));
    const handle = secure.ended_datagram() orelse return;
    world.counts.stale_calls += 1;
    try by_handle(secure, handle, drawn);
    world.engine.set_timeouts(handle, .{}) catch |refused| {
        if (refused != error.ConnectionUnknown) return error.StaleCallTaken;
        return;
    };
    return error.StaleCallTaken;
}

fn by_handle(secure: *Secure, handle: ConnectionHandle, drawn: StreamCall) Violation!void {
    const world = &secure.world;
    switch (drawn) {
        .send => {
            const written = world.engine.send_stream(handle, world.output[0..base.guard_len], world.now_ns);
            if (written != 0) return error.DatagramCallTaken;
        },
        .output => if (world.engine.output_stream(handle, world.now_ns).len != 0) return error.DatagramCallTaken,
        .sent => world.engine.sent_stream(handle, 0, world.now_ns),
        .closed => world.engine.transport_closed(handle),
        .bytes => {
            const bytes = world.output[0..base.guard_len];
            // Bytes of a handle that names no TCP connection are consumed and dropped.
            const consumed = try world.receive(.{ .stream = .{ .connection = handle, .bytes = bytes } });
            if (consumed != bytes.len) return error.DroppedNotConsumed;
            @memset(bytes, engine_hostile_world.guard_byte);
        },
    }
    world.fold(tag_call, @intFromEnum(drawn));
}

/// Replaces the limits of a QUIC connection that runs (decision 110).
fn timeouts(secure: *Secure) Violation!void {
    const world = &secure.world;
    const short = world.plan.shape == .timed and world.coin();
    const handle = secure.live_datagram() orelse return;
    var deadlines: server.Timeouts = .{};
    if (short) deadlines.idle_ns = base.timeout_short_ns;
    const refused = if (world.engine.set_timeouts(handle, deadlines)) false else |_| true;
    world.called(refused);
}

/// Reads the server_name of a QUIC connection that runs (RFC 9846 §9.2): the name each peer
/// sends, or null before the engine read a ClientHello. Its client has the address of a peer
/// (decision 200).
fn name(secure: *Secure) Violation!void {
    const world = &secure.world;
    const handle = secure.live_datagram() orelse return;
    const address = world.engine.client_address(handle) orelse return error.ClientAddressWrong;
    if (engine_secure_hostile_datagram.peer_of(&address) == null) return error.ClientAddressWrong;
    // No `accept` started the connection, so it has no number of the program's (decision 209).
    if (world.engine.connection_user_data(handle) != null) return error.ConnectionUserDataWrong;
    const named = world.engine.server_name(handle) orelse return;
    if (!std.mem.eql(u8, named, identity.authority)) return error.ServerNameWrong;
    world.fold(tag_call, named.len);
}

const tag_program: u8 = 0xc8;
const tag_sent: u8 = 0xc9;
const tag_received: u8 = 0xca;
const tag_call: u8 = 0xcb;
