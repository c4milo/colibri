//! The program around a `colibri.Server`'s engine, with no socket in it: the bytes a socket read
//! go in, the bytes it sends come out, and the router answers every request. Moved from the
//! test-only server's `server_session.zig` for design §8 step 37b, with the router in place of its
//! fixed answers. `server_loop.zig` is the socket side.
//!
//! The server keeps one entry for each socket, and the entry outlives the engine's slot: the
//! engine frees a slot when it reports the connection's `ended`, straight after its `close`,
//! while the socket may still hold bytes to send. So `entry_of` maps each slot to the entry of
//! the connection the slot holds now, and an entry keeps its connection's whole handle.
//!
//! `step` serves one socket. It repeats three things until none of them moves:
//!   1. passes the socket's unread bytes to the engine and routes every event it reports;
//!   2. in cleartext, begins a send of the connection's unsent bytes, which the engine returns
//!      where it holds them (decision 176), when the entry has unsent bytes and the socket has
//!      no send in flight;
//!   3. reads the engine's events until it reports none.
//! The router writes each response as it takes the request's events. A socket with no unread
//! bytes passes none, so the engine is not asked to read nothing, and the third thing reads what
//! its connection reports.
//!
//! In cleartext the send begins before the read of the events, as the copy of `send_stream` did
//! (design §8 step 80). An entry's `has_unsent` says that its connection may hold bytes that no
//! send took yet. The step sets it when the router takes an event at which a route may write: the
//! end of a request, a `writable` and, in cleartext, each part of a body. The engine's `send` sets
//! it too. A response that the first thing wrote is in flight before the engine is asked for an
//! event, so the engine reports no `send` for it, and an entry with no unsent bytes asks the engine
//! for nothing. Bytes in flight are out (decision 176 as amended). So the third thing reads the
//! `close` of a connection whose last bytes the second thing put in flight, and the driver arms no
//! receive on its socket.
//!
//! A socket has one send in flight at most. One that holds bytes in flight, in a send or before it,
//! begins no other until `sent` hands back what the send took, and its entry keeps `has_unsent`.
//! After `output_stream` the engine may report a `send` at once, for bytes that the call had no
//! space for, such as a coded response's bytes that the output did not hold. A second call would
//! return no more of them before the send ends, and the engine would report its `send` again.
//!
//! Over TLS `output_stream` seals what the output holds into records, and the engine may hold
//! requests of a record after it consumed the record's bytes, which it reports with its events.
//! So a step begins no send over TLS. The driver calls `begin_send_sealed` when it arms the
//! socket, once every entry of the turn was stepped, and the responses to the requests one read
//! carried leave in one record and one send (decision 119 as amended). The records stay where
//! the protocol wrote their plaintext, so the call frees no space: the space comes once the send
//! took them, as in cleartext (decision 182). A read of the turn that finds a response not
//! in flight yet pauses an h2 stream's send meter, and the send that begins at the same instant
//! takes the meter's window back (decision 110 as amended on 2026-11-27). The `close` that such
//! a send brings is read in the entry's next step.
//!
//! Each function takes `run`, the server, which holds the program's router and context behind
//! `erased.zig`'s `Router`.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const constants = @import("constants.zig");

/// What the server holds for one socket's connection.
pub const Entry = struct {
    /// The connection the entry was given last. The entry keeps it after the connection ended,
    /// when it names nothing, so a late call for the socket reaches no later connection.
    handle: server.ConnectionHandle,
    /// Whether the engine holds that connection: it has not reported its `ended`.
    attached: bool,
    /// The engine reported the connection's `close`: the socket closes once its bytes are out.
    closing: bool,
    /// The engine reported the connection's `half_close`: the socket's write side closes once its
    /// bytes are out, and its receives go on (decision 160).
    half_closing: bool = false,
    /// The connection may hold bytes for its socket that no send took yet: the router took an
    /// event it may write at, or the engine reported a `send`.
    has_unsent: bool,
    /// Whether the connection runs TLS, where `output_stream` seals records: its entry begins a
    /// send when the driver arms its socket, and never in a step.
    tls: bool = false,
};

/// The handle of an entry no socket has taken yet. Generation 0 names no connection (decision
/// 119).
pub const no_connection: server.ConnectionHandle = .{ .slot = 0, .generation = 0 };

/// Starts the connection of a socket the listener accepted at `now_ns`, in the free entry
/// `index`, for the client that the host named, or null (decision 200), with the program's number,
/// or null (decision 209). False when the engine starts none: the caller closes the socket.
pub fn accept(run: anytype, index: usize, tls: bool, client_address: ?server.Address, user_data: ?u64, now_ns: u64) bool {
    const state = run;
    const entry = &state.entries[index];
    assert(!entry.attached);
    state.now_ns = now_ns;
    const handle = state.engine.accept(.{ .tls = tls, .client_address = client_address, .user_data = user_data }, now_ns) orelse return false;
    // A slot the engine hands out is one whose last connection it reported `ended`.
    assert(state.entry_of[handle.slot] == null);
    state.entry_of[handle.slot] = @intCast(index);
    entry.* = .{ .handle = handle, .attached = true, .closing = false, .has_unsent = false, .tls = tls };
    return true;
}

/// Serves `socket`, the socket of entry `index`, at `now_ns`: consumes what it can of its unread
/// bytes. See the header.
pub fn step(run: anytype, index: usize, socket: anytype, now_ns: u64) void {
    const state = run;
    const entry = &state.entries[index];
    state.now_ns = now_ns;
    // Bounded: a pass in which nothing moves ends the loop.
    for (0..constants.limits.events_per_step_max) |_| {
        // The turn handled its last event, so the entry goes on in the next one.
        if (state.events_left == 0) return state.pending.set(index);
        const taken = read(run, entry, socket.unread());
        socket.consume(taken.consumed);
        // In cleartext the send begins before the read of the events. See the header.
        if (!entry.tls) begin_send(run, index);
        drain(run);
        // The router may have written to an event that the drain reported.
        const can_send = !entry.tls and entry.has_unsent and takes_send(socket);
        if (taken.moved or can_send) continue;
        state.pending.unset(index);
        break;
    } else state.pending.set(index);
    // A pass follows each event that left a cleartext entry with unsent bytes, so none is left
    // here that its socket could take. A TLS entry begins its send once the turn's steps are over.
}

/// Begins a send of the unsent bytes of entry `index`'s TLS connection, which the engine seals. The
/// driver calls it when it arms the socket, once every entry of the turn was stepped. An entry
/// in cleartext begins its send in its step. See the header.
pub fn begin_send_sealed(run: anytype, index: usize) void {
    if (run.entries[index].tls) begin_send(run, index);
}

/// Whether a send may begin for `socket`: it still sends, and it holds no bytes in flight, in a
/// send or before it. See the header.
fn takes_send(socket: anytype) bool {
    return !socket.stopped() and socket.outgoing.len == 0;
}

/// Begins a send of the unsent bytes of entry `index`'s connection, and gives its socket the
/// bytes where the engine holds them (decision 176). An entry with no unsent bytes asks the engine
/// for nothing. A socket that holds bytes in flight takes nothing, and its entry keeps
/// `has_unsent`. One
/// whose connection ended takes nothing, since its handle names none. The socket sends from
/// there, and `sent` hands back what each send took.
pub fn begin_send(run: anytype, index: usize) void {
    const state = run;
    const entry = &state.entries[index];
    const socket = &state.sockets[index];
    if (!entry.has_unsent or !takes_send(socket)) return;
    entry.has_unsent = false;
    const to_send = state.engine.output_stream(entry.handle, state.now_ns);
    if (to_send.len > 0) socket.give(to_send);
}

/// The socket of entry `index` sent `sent_len` of the bytes in flight: 0 for a send that failed
/// or never went. The engine ends a connection whose socket closed only after this call.
pub fn sent(run: anytype, index: usize, sent_len: usize, now_ns: u64) void {
    const state = run;
    state.engine.sent_stream(state.entries[index].handle, sent_len, now_ns);
}

/// The socket of entry `index` closed before the engine asked: its peer closed it, or a read, a
/// send or a shutdown failed. The engine ends the connection, and its slot frees. The next turn
/// reads the engine's events, so no route runs inside the `complete` of a TCP operation (decision
/// 159 as amended on 2026-11-10, ruling 6). The engine changes nothing for a connection that
/// ended, so each later completion of the socket may call again.
pub fn peer_closed(run: anytype, index: usize) void {
    const state = run;
    state.engine.transport_closed(state.entries[index].handle);
    state.undrained = true;
}

const Read = struct { consumed: usize, moved: bool };

/// Passes `input` to the entry's connection until the engine consumes nothing and reports
/// nothing, or no byte is left, routing each event. A connection the engine closed or ended reads
/// nothing. With no byte to pass, the engine is not asked, and `drain` reads what the connection
/// reports.
fn read(run: anytype, entry: *Entry, input: []u8) Read {
    const state = run;
    var taken: Read = .{ .consumed = 0, .moved = false };
    for (0..constants.limits.events_per_step_max) |_| {
        if (entry.closing or !entry.attached or state.events_left == 0) break;
        if (taken.consumed == input.len) break;
        const bytes: server.StreamBytes = .{ .connection = entry.handle, .bytes = input[taken.consumed..] };
        const received = &state.received;
        state.engine.receive(.{ .stream = bytes }, state.now_ns, received);
        taken.consumed += received.consumed;
        if (received.event) |*reported| route(run, reported);
        if (received.consumed == 0 and received.event == null) break;
        taken.moved = true;
    }
    return taken;
}

/// Reads the engine's events until it reports none, or until the turn's bound, and routes each.
pub fn drain(run: anytype) void {
    const state = run;
    for (0..constants.limits.events_per_step_max) |_| {
        if (state.events_left == 0) break;
        state.engine.receive(.none, state.now_ns, &state.received);
        const reported = if (state.received.event) |*event| event else {
            state.undrained = false;
            return;
        };
        route(run, reported);
    }
    state.undrained = true;
}

/// Hands an event of a TCP or a QUIC connection to the router. The router writes each response
/// itself, so the TCP connection of a request's event is stepped. The router hands back the events
/// of the connections, which are the server's I/O. A QUIC connection's datagrams leave in the
/// loop's flush.
pub fn route(run: anytype, reported: *const server.Event) void {
    run.events_left -|= 1;
    if (request_connection(reported)) |handle| {
        if (is_tcp(run, handle)) {
            // What the router writes, the connection has not sent yet.
            const entry = named(run, handle);
            if (writes_unsent(reported, entry.tls)) entry.has_unsent = true;
        }
    }
    switch (run.router.handle(&run.engine, reported)) {
        .taken => {},
        .event => |other| on_connection_event(run, other),
    }
}

/// Wakes request `handle` (decision 199), and returns whether it is open. The drain of this turn
/// or of the next one reads its `wake`.
pub fn wake(run: anytype, handle: server.RequestHandle) bool {
    const open = run.router.wake(&run.engine, handle);
    if (open) run.undrained = true;
    return open;
}

/// Whether the router may write at `reported`, an event of a request: a route answers a request
/// once it read it whole, and writes more of a response at its `writable`, at its `timer`
/// (decision 192) and at its `wake` (decision 199). The engine's `send` reports the bytes of a
/// route that answers sooner, and `writes_unsent` adds each part of a body in cleartext.
pub fn router_writes(reported: *const server.Event) bool {
    return switch (reported.*) {
        .request => |request| request.end,
        .body => |body| body.end,
        .trailers, .writable, .timer, .wake => true,
        .finished, .send, .half_close, .close, .ended, .closed => false,
    };
}

/// Whether the router may leave the connection unsent bytes at `reported`, an event of a request,
/// over TLS when `tls` says so. In cleartext a route may write at each part of a body, as a tunnel
/// echoes each message it reads. The step's send then takes the bytes before the engine is asked
/// for its events, and the engine is not polled for a `send` (design §8 step 139). For a part at
/// which the route wrote nothing, `output_stream` returns no byte. Over TLS the send begins once
/// the turn's steps are over, and the engine's `send` says whether the route wrote: an
/// `output_stream` that returns no byte would cost a poll of the slot that finds nothing.
fn writes_unsent(reported: *const server.Event, tls: bool) bool {
    if (!tls and reported.* == .body) return true;
    return router_writes(reported);
}

/// The connection of a request's event, or null for a connection's own event.
fn request_connection(reported: *const server.Event) ?server.ConnectionHandle {
    return switch (reported.*) {
        .request => |request| request.id.connection,
        .body => |body| body.id.connection,
        .trailers => |trailers| trailers.id.connection,
        .writable => |writable| writable.id.connection,
        .timer => |timer| timer.id.connection,
        .wake => |woken| woken.id.connection,
        .finished => |finished| finished.id.connection,
        .send, .half_close, .close, .ended, .closed => null,
    };
}

fn on_connection_event(state: anytype, reported: *const server.Event) void {
    switch (reported.*) {
        // The entry's next send takes the bytes, in this step or once the send in flight ended.
        .send => |handle| named(state, handle).has_unsent = true,
        .half_close => |handle| named(state, handle).half_closing = true,
        .close => |handle| named(state, handle).closing = true,
        // A QUIC connection has no socket of its own, and its slot frees in the engine.
        // A server for h3 alone has no entry, which the compiler must know to leave the lines out.
        .ended => |over| if (state.entries.len > 0 and is_tcp(state, over.connection)) {
            // The slot takes another connection from here on, and the entry stays its socket's.
            named(state, over.connection).attached = false;
            state.entry_of[over.connection.slot] = null;
        },
        // The shut-down engine holds no connection, and `run` returns.
        .closed => state.over = true,
        // The router takes every event of a request.
        .request, .body, .trailers, .writable, .timer, .wake, .finished => {},
    }
}

/// Whether `handle` names a TCP connection: the engine's TCP slots come first.
fn is_tcp(state: anytype, handle: server.ConnectionHandle) bool {
    return handle.slot < state.entries.len;
}

/// The entry of the connection `handle` names, which the loop steps.
fn named(state: anytype, handle: server.ConnectionHandle) *Entry {
    // The engine asks for a send or a close of a TCP connection alone, and a server for h3 alone holds none.
    if (state.entries.len == 0) unreachable;
    const index = state.entry_of[handle.slot].?;
    const entry = &state.entries[index];
    // The engine reports nothing of a connection after its `ended`, which empties the slot's
    // place in the map, so the entry found is this connection's.
    assert(entry.attached and std.meta.eql(entry.handle, handle));
    state.pending.set(index);
    return entry;
}
