//! The TCP sockets of a `colibri.Client` (design §8 step 42): one for each TCP slot of the pool,
//! opened and closed when the pool asks. Each is `socket.zig`'s, which a server's accepted sockets
//! are too, and its `Connection` holds what only a client needs: the connection's handle, the
//! address its connect names, the connect's deadline, and an open that waits for the slot's last
//! close. The host opens each socket at its connect (decision 159).
//!
//! The pool's events name a TCP connection by its handle, whose slot is the socket's index. A slot
//! holds one socket at a time: an open the pool asks for while the slot's last socket still
//! closes waits for that close's final completion, so the host never holds two sockets for one
//! slot.
const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const constants = @import("constants.zig");
const host = @import("host.zig");
const operation_table = @import("operation_table.zig");
const pending_sockets = @import("pending_sockets.zig");
const socket_module = @import("socket.zig");
const client_loop = @import("client_loop.zig");

/// What the client holds for the socket of one TCP slot, beside the socket.
pub const Connection = struct {
    /// The connection the slot's socket carries, which the pool's calls and events name.
    handle: client.ConnectionHandle,
    /// The peer the connect names.
    address: client.Address,
    /// The connect is not written yet, or is in flight. The socket receives and sends nothing until
    /// its completion.
    connecting: bool,
    /// The next turn writes the connect.
    connect_pending: bool,
    /// The instant the connect ends at, and whether its cancel was written. Null for no limit.
    connect_deadline_ns: ?u64,
    connect_canceled: bool,
    /// When the send in flight started, or null for none.
    send_from_ns: ?u64,
    /// The pool's connection runs on the socket: `start_tcp` took it. The flag stays set after the
    /// pool's `close` and after a failure, and the pool changes nothing more for the connection.
    /// After `close` its handle names none, and a second `transport_closed` changes nothing.
    started: bool,
    /// An open the pool asked for while the slot's last socket was still closing.
    waiting: ?client.Open,

    pub const empty: Connection = .{
        .handle = .{ .slot = 0, .generation = 0 },
        .address = .{},
        .connecting = false,
        .connect_pending = false,
        .connect_deadline_ns = null,
        .connect_canceled = false,
        .send_from_ns = null,
        .started = false,
        .waiting = null,
    };
};

/// Takes the socket the pool's `open` event asks for, or holds the open until the slot's last
/// socket has closed.
pub fn open(state: anytype, asked: client.Open) void {
    const slot: usize = asked.connection.slot;
    assert(slot < state.sockets.len and asked.transport == .tcp);
    const connection = &state.connections[slot];
    if (state.sockets[slot].live) {
        assert(connection.waiting == null);
        connection.waiting = asked;
        return;
    }
    take(state, slot, asked);
}

/// Takes the socket of `slot` for `asked`. The next turn writes its connect.
fn take(state: anytype, slot: usize, asked: client.Open) void {
    // A slot holds one socket at a time: `open` holds an open until the last socket has closed.
    assert(!state.sockets[slot].live);
    state.connections[slot] = .{
        .handle = asked.connection,
        .address = asked.to,
        .connecting = true,
        .connect_pending = true,
        .connect_deadline_ns = null,
        .connect_canceled = false,
        .send_from_ns = null,
        .started = false,
        .waiting = null,
    };
    state.sockets[slot].open();
    state.outputs[slot].clear();
    state.touched.set(slot);
}

/// The instant a connect written at `now_ns` ends at: `connect_ns` later, at once for 0, and never
/// for null.
pub fn connect_deadline(now_ns: u64, connect_ns: ?u64) ?u64 {
    return now_ns +| (connect_ns orelse return null);
}

/// The pool is done with a connection: its socket sends its unsent bytes and closes. The pool reads
/// nothing more of it, and the slot's next socket starts with no input (`Socket.open`), so the next
/// connection gets none of its bytes. An open still waiting for the slot's last close is the one
/// the pool gave up, and never starts. A socket whose connect is in flight closes at once (`arm`),
/// and one whose connect is not written yet frees its slot with no operation.
pub fn close(state: anytype, handle: client.ConnectionHandle) void {
    if (handle.slot >= state.sockets.len) return;
    const slot: usize = handle.slot;
    const connection = &state.connections[slot];
    if (connection.waiting) |asked| {
        if (std.meta.eql(asked.connection, handle)) {
            connection.waiting = null;
            return;
        }
    }
    const socket = &state.sockets[slot];
    if (!socket.live or !std.meta.eql(connection.handle, handle)) return;
    socket.closing = true;
    if (connection.connect_pending) {
        // The host holds no socket for the slot yet, so nothing is closed.
        connection.connect_pending = false;
        connection.connecting = false;
        socket.close_submitted = true;
        socket.closed = true;
    }
    state.pending.set(slot);
}

/// Marks the socket of a TCP connection that has bytes to send, so the turn steps it. A step of a
/// slot whose connection has nothing to send writes nothing, so the handle's generation is not
/// checked.
pub fn note_pending_send(state: anytype, handle: client.ConnectionHandle) void {
    if (handle.slot < state.sockets.len) state.pending.set(handle.slot);
}

/// Marks each socket with no receive in flight, so the turn steps it and writes its receive. A
/// connection reads nothing while the program holds a piece of a response, and no completion follows
/// the release of the piece or the end of its exchange (decision 208).
pub fn resume_reading(state: anytype) void {
    for (&state.sockets, 0..) |*socket, slot| {
        if (socket.live and !socket.receiving) state.pending.set(slot);
    }
}

/// Whether the socket of `slot` may receive. It may not while bytes wait in the client: the program
/// holds a piece of a response, or the turn ended before the socket's last step. A receive could then
/// read the peer's close, which ends the connection and drops those bytes (decision 208).
fn may_receive(state: anytype, slot: usize) bool {
    // `Socket.arm` writes no second receive.
    if (state.sockets[slot].receiving) return true;
    return !pending_sockets.waits(state, slot) and !state.pool.holds_body(state.connections[slot].handle);
}

/// Hands a completion to the socket of `slot`.
pub fn complete(run: anytype, slot: usize, kind: socket_module.Kind, result: host.Completion.Result, now_ns: u64) void {
    const state = run;
    const socket = &state.sockets[slot];
    assert(socket.live);
    switch (kind) {
        .connect => on_connected(state, slot, result, now_ns),
        .receive => socket.on_received(result),
        .send => {
            state.outputs[slot].took(socket.on_sent(result));
            state.connections[slot].send_from_ns = null;
        },
        .close => socket.closed = true,
        // A client never closes its write side alone (`socket_module.client_operations_per_socket`).
        .shutdown => unreachable,
    }
    // The peer closed first, or a call failed: the pool ends the connection. Only a receive that read the
    // peer's close completes a response that runs until it (decision 208). The pool changes nothing for
    // a handle it already ended, so each later completion of the socket may call again.
    if (socket.failed) {
        const handle = state.connections[slot].handle;
        const peer_closed = kind == .receive and result == .received;
        if (peer_closed) state.pool.transport_closed(handle) else state.pool.transport_failed(handle);
    }
    state.pending.set(slot);
}

/// Starts the pool's connection on a socket whose connect succeeded. A connect that failed ends the
/// attempt, whether the peer refused it or its deadline passed. A start the TLS stack refuses ends
/// it too. The pool reports no `close` for a connection that never started, so the socket closes
/// here.
fn on_connected(state: anytype, slot: usize, result: host.Completion.Result, now_ns: u64) void {
    const connection = &state.connections[slot];
    const socket = &state.sockets[slot];
    assert(connection.connecting and !connection.connect_pending);
    connection.connecting = false;
    // The pool asked for the close while the connect ran, and `arm` writes it or did. The connect
    // ended canceled, or it succeeded first: either way the connection never starts.
    if (socket.closing) return;
    if (result != .connected) {
        // `complete` then tells the pool.
        socket.failed = true;
        return;
    }
    // Decision 161: the newest TCP ticket, offered by this connection alone (RFC 9846 Appendix
    // C.4). The start copies what it needs, so the client's copy is wiped once it returns.
    var offered = state.tickets.take(.tcp, now_ns);
    defer if (offered) |*held| held.ticket.wipe();
    const resumption = if (offered) |*held| held.resumption(now_ns) else null;
    state.pool.start_tcp(connection.handle, client_loop.unix_seconds(state, now_ns), resumption) catch {
        socket.failed = true;
        return;
    };
    connection.started = true;
}

/// Steps every socket a completion named, until none is named, or on `.attached` until the turn's
/// bound (`pending_sockets.zig`).
pub fn serve(run: anytype, now_ns: u64) void {
    const state = run;
    pending_sockets.allow_events(state);
    for (0..pending_sockets.steps_max(state)) |_| {
        if (state.events_left == 0) return;
        const slot = pending_sockets.next(state) orelse return;
        serve_slot(run, slot, now_ns);
    }
}

/// Steps the socket of `slot`. A socket the host has finished with frees the slot, and the open
/// that waited for it starts. A connect the close cancelled still waits for its final completion
/// (decision 159, rule 2).
fn serve_slot(run: anytype, slot: usize, now_ns: u64) void {
    const state = run;
    const socket = &state.sockets[slot];
    const connection = &state.connections[slot];
    if (!socket.live) return;
    if (socket.finished() and !connection.connecting) {
        socket.live = false;
        const asked = connection.waiting orelse return;
        connection.waiting = null;
        return take(state, slot, asked);
    }
    state.touched.set(slot);
    if (socket.stopped() or !connection.started) return;
    step(run, slot, now_ns);
}

/// Passes the socket's unread bytes to the pool and writes what its connection has to send into
/// the socket's space, until neither moves.
pub fn step(run: anytype, slot: usize, now_ns: u64) void {
    const state = run;
    const socket = &state.sockets[slot];
    const connection = &state.connections[slot];
    // Bounded: a pass in which nothing moves ends the loop.
    for (0..constants.limits.events_per_step_max) |_| {
        // The turn handled its last event, so the socket goes on in the next one.
        if (state.events_left == 0) return state.pending.set(slot);
        const unread = socket.unread();
        const input: client.Input = if (unread.len == 0) .none else .{ .stream = .{ .connection = connection.handle, .bytes = unread } };
        const received = state.pool.receive(input, now_ns);
        socket.consume(received.consumed);
        if (received.event) |reported| client_loop.handle(run, reported, now_ns);
        if (socket.stopped()) return;
        const written = write(state, slot, now_ns);
        if (received.consumed == 0 and received.event == null and written == 0) return;
    } else state.pending.set(slot);
}

/// Writes what the slot's connection has to send into its socket's output.
fn write(state: anytype, slot: usize, now_ns: u64) usize {
    const output = &state.outputs[slot];
    const space = output.space();
    if (space.len == 0) return 0;
    const written = state.pool.send_stream(state.connections[slot].handle, space, now_ns);
    output.wrote(written);
    return written;
}

/// Writes what each socket this turn changed needs next. A socket that connects receives and
/// sends nothing. Once the pool closed its connection, the socket's close goes at once: the host's
/// close cancels the connect in flight, which could otherwise wait for the system's own limit. A
/// socket whose operation found no space stays changed for the next turn.
pub fn arm(state: anytype, out: *operation_table.Outbox, now_ns: u64) void {
    var left: @TypeOf(state.touched) = .initEmpty();
    for (0..state.sockets.len) |_| {
        const slot = state.touched.toggleFirstSet() orelse break;
        const socket = &state.sockets[slot];
        const connection = &state.connections[slot];
        if (!socket.live) continue;
        if (connection.connect_pending) {
            if (!write_connect(state, out, slot, now_ns)) left.set(slot);
            continue;
        }
        // A connecting socket wrote nothing, so `Socket.arm` writes its close alone.
        assert(!connection.connecting or state.outputs[slot].len == 0);
        if (connection.connecting and !socket.closing) continue;
        give_unsent(state, slot);
        if (!socket.arm(out, &state.operations, slot, may_receive(state, slot))) left.set(slot);
        note_send(state, slot, now_ns);
    }
    state.touched.setUnion(left);
}

/// Keeps `now_ns` as the start of the send that `arm` just wrote for `slot`, if it wrote one.
fn note_send(state: anytype, slot: usize, now_ns: u64) void {
    const connection = &state.connections[slot];
    if (state.sockets[slot].sending and connection.send_from_ns == null) connection.send_from_ns = now_ns;
}

/// Gives the socket of `slot` every byte its output holds that no send took, which its next
/// send writes. A socket with a send in flight keeps what that send writes.
fn give_unsent(state: anytype, slot: usize) void {
    const socket = &state.sockets[slot];
    if (socket.sending) return;
    _ = socket.drop_unsent();
    socket.give(state.outputs[slot].unsent());
}

/// Writes the connect of `slot`, whose deadline starts at `now_ns` (decision 153 ruling 9).
fn write_connect(state: anytype, out: *operation_table.Outbox, slot: usize, now_ns: u64) bool {
    if (!out.space()) return false;
    const connection = &state.connections[slot];
    const id = state.operations.issue(socket_module.slot_of(slot, .connect));
    out.put(.{ .id = id, .kind = .{ .connect = .{ .socket = @enumFromInt(slot), .address = connection.address } } });
    connection.connect_pending = false;
    connection.connect_deadline_ns = connect_deadline(now_ns, state.pool_config.timeouts.connect_ns);
    return true;
}

/// Cancels each connect whose deadline passed at `now_ns`. Its completion then ends the attempt
/// as a refused one (`on_connected`).
pub fn cancel_late(state: anytype, out: *operation_table.Outbox, now_ns: u64) void {
    for (&state.connections, 0..) |*connection, slot| {
        if (!connection.connecting or connection.connect_pending or connection.connect_canceled) continue;
        const at_ns = connection.connect_deadline_ns orelse continue;
        if (at_ns > now_ns) continue;
        if (!out.space()) return;
        const target = state.operations.id(socket_module.slot_of(slot, .connect));
        out.put(.{ .id = target, .kind = .{ .cancel = .{ .target = target } } });
        connection.connect_canceled = true;
    }
}

/// Closes each socket that the pool is done with and whose peer took none of the last bytes for the
/// time of `read_ns` (decision 206). Without it, a peer that reads nothing would hold the socket,
/// and with it the slot and a shutdown.
pub fn close_stuck(state: anytype, now_ns: u64) void {
    if (state.pool_config.timeouts.read_ns == null) return;
    for (0..state.sockets.len) |slot| {
        const at_ns = stuck_at(state, slot) orelse continue;
        if (at_ns > now_ns) continue;
        // The bytes left are dropped, and `arm` writes the close.
        state.sockets[slot].failed = true;
        state.touched.set(slot);
    }
}

/// The instant at which the last bytes of a closing socket have waited too long, or null.
fn stuck_at(state: anytype, slot: usize) ?u64 {
    const socket = &state.sockets[slot];
    if (!socket.live or !socket.closing or socket.stopped()) return null;
    const from_ns = state.connections[slot].send_from_ns orelse return null;
    return connect_deadline(from_ns, state.pool_config.timeouts.read_ns);
}

/// The soonest instant a connect in flight ends at, or a closing socket does, or null for none.
pub fn next_deadline(state: anytype) ?u64 {
    var soonest: ?u64 = null;
    for (&state.connections, 0..) |*connection, slot| {
        if (stuck_at(state, slot)) |at_ns| soonest = @min(soonest orelse at_ns, at_ns);
        if (!connection.connecting or connection.connect_pending or connection.connect_canceled) continue;
        const at_ns = connection.connect_deadline_ns orelse continue;
        soonest = @min(soonest orelse at_ns, at_ns);
    }
    return soonest;
}

comptime {
    // Decision 124: the socket holds what the pool needs of a TCP connection's input and output.
    assert(constants.limits.socket_input_len >= client.constants.limits.stream_input_len_min);
    assert(constants.limits.socket_output_len >= client.constants.limits.stream_output_len_min);
}

test "decision 153 ruling 9: a connect ends at the pool's limit, never for null, and at once for 0" {
    const now_ns: u64 = 5;
    try std.testing.expectEqual(now_ns + 10_000_000_000, connect_deadline(now_ns, client.constants.policy.connect_timeout_ns).?);
    try std.testing.expectEqual(null, connect_deadline(now_ns, null));
    try std.testing.expectEqual(now_ns, connect_deadline(now_ns, 0).?);
    // The largest limit saturates, so the connect never ends by its deadline.
    try std.testing.expectEqual(std.math.maxInt(u64), connect_deadline(now_ns, std.math.maxInt(u64)).?);
}
