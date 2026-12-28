//! The TCP slots of the server's engine (`engine_state.zig`, decision 119): a connection the
//! program accepted, the bytes its socket read, the event a TCP slot has for the program and in
//! what order, the bytes its connection has for the socket, and how it closes and ends. The program
//! owns each socket: the engine names the slot in a `send` event when its connection has bytes to
//! send, and in a `close` event when the program closes the socket. Split out of `engine_state.zig`
//! for length; `server.zig` does not export this file.
const std = @import("std");
const assert = std.debug.assert;
const PeerAddress = @import("quic").PeerAddress;
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const connection_module = @import("../connection/connection.zig");
const connection_internal = @import("../connection/connection_internal.zig");
const connection_queries = @import("../connection/connection_queries.zig");
const connection_close = @import("../connection/connection_close.zig");
const connection_output = @import("../connection/connection_output.zig");
const engine_requests = @import("engine_requests.zig");
const engine_state = @import("engine_state.zig");
const engine_state_events = @import("engine_state_events.zig");

const State = engine_state.State;
const Connection = connection_module.Connection;
const Event = event.Event;
const ConnectionHandle = event.ConnectionHandle;
const Entry = engine_requests.Entry;

/// What `accept` takes of a TCP socket the program accepted.
pub const Accepted = struct {
    /// Whether the connection runs TLS, which it does unless the program opts out.
    tls: bool = true,
    /// The address and port of the client, as accept(2) or getpeername(2) gives them, or null
    /// when the program does not know them (decision 200). colibri owns no socket, so it cannot
    /// ask. It gives the address to the program's routes, and reads no byte of it.
    client_address: ?PeerAddress = null,
    /// A number of the program's, such as the index of the listener that took the socket, or null for
    /// none (decision 209). colibri gives it to the program's routes, and does not interpret it.
    user_data: ?u64 = null,
};

/// Bytes a TCP connection's socket read, which chapulin may open in place.
pub const StreamBytes = struct { connection: ConnectionHandle, bytes: []u8 };

/// What `take_stream` took of its bytes, and whether it wrote an event into the engine's
/// `event` (design §8 step 58).
pub const Taken = struct { consumed: usize, reported: bool };

/// A TCP slot's open requests: as many as an h2 connection holds at once.
pub const TcpTable = engine_requests.Table(constants.limits.tcp_requests_max, constants.protocol.tcp_request_number_step);

/// Whether a TCP slot's socket is open, or who closed it: the engine, with a `close` event, or
/// the program, with `transport_closed`.
pub const Transport = enum(u8) { open, closed_by_engine, closed_by_program };

/// Starts a connection on a socket the program accepted, in a free TCP slot, or returns null
/// when none is free, when no TLS session is free for a socket over TLS (decision 167), after
/// `shutdown`, when `versions` allows no TCP version, or when chapulin refuses to start its
/// session. The program closes the socket on null.
pub fn accept(state: *State, socket: Accepted, now_ns: u64) ?ConnectionHandle {
    assert(state.slots.tcp_count > 0);
    // An engine that serves no TCP version builds no TCP configuration to read.
    if (state.shutting_down or !state.served.tcp) return null;
    assert(!socket.tls or state.tcp_configs.secure.tls != null);
    // Decision 167: a connection over TLS runs in a session of the program's buffer, and none
    // is free while each is held.
    const session = if (socket.tls) (state.tls_sessions.take() orelse return null) else null;
    const handle = state.slots.take(.tcp) orelse {
        if (session) |taken| state.tls_sessions.put(taken);
        return null;
    };
    const slot = handle.slot;
    const config = if (socket.tls) &state.tcp_configs.secure else &state.tcp_configs.cleartext;
    const seconds = state.connections.seconds_at(now_ns);
    state.tcp[slot].init(config, session, seconds, now_ns) catch |failure| {
        // `init` refuses the versions and the limits `build` already took, so chapulin alone may
        // refuse here: it starts no session from the values (RFC 9846 §9.2).
        assert(failure == error.TlsRefused);
        if (session) |taken| state.tls_sessions.put(taken);
        state.slots.release(handle);
        return null;
    };
    table_of(state, slot).init();
    state.transports[slot] = .open;
    state.send_outstanding[slot] = false;
    state.failed[slot] = false;
    state.space[slot] = 0;
    // A slot keeps no address of the connection before it.
    state.client_addresses[slot] = socket.client_address orelse .{};
    state.accepted_user_data[slot] = socket.user_data;
    engine_state.touch(state, slot);
    return handle;
}

/// Hands bytes a socket read to the slot's connection, and returns what it consumed and whether
/// it wrote an event into the engine's `event`. The program's own cancels, then the `send` of
/// bytes the output holds, come first, with nothing consumed. Bytes of a handle that names no
/// connection, or of a connection that reads no more, are consumed and dropped, as a read that
/// finished after `close` is.
pub fn take_stream(state: *State, input: StreamBytes, now_ns: u64) Taken {
    const dropped: Taken = .{ .consumed = input.bytes.len, .reported = false };
    // A program may hold one loop for each handle that an event named. A QUIC connection has no
    // socket of its own, so its handle names no TCP connection here.
    if (input.connection.slot >= state.slots.tcp_count) return dropped;
    const slot = state.slots.resolve(input.connection) orelse return dropped;
    if (state.transports[slot] != .open) return dropped;
    const table = table_of(state, slot);
    // INV-30: the program's own cancel is reported before the input that might name its request
    // again, and the input waits for the next call.
    if (engine_state_events.next_unreported_cancelled(table)) |number| {
        engine_state.touch(state, slot);
        state.event = engine_state_events.ending(input.connection, table, number, .program);
        return .{ .consumed = 0, .reported = true };
    }
    if (send_first(state, slot)) return .{ .consumed = 0, .reported = true };
    // No bytes, and nothing changed the connection since it read nothing at this instant: the
    // call would read nothing again, and the slot's last poll asked it everything else.
    if (input.bytes.len == 0 and reads_nothing(state, slot, now_ns)) return .{ .consumed = 0, .reported = false };
    const connection = &state.tcp[slot];
    // Decision 196: the poll after this call reports the `writable` once a send gave space.
    if (holds_tunnel(table, connection)) return .{ .consumed = 0, .reported = false };
    engine_state.touch(state, slot);
    const received = connection.receive(input.bytes, now_ns) catch {
        // The connection reads nothing more, and `ended` says it failed.
        state.failed[slot] = true;
        return dropped;
    };
    note_read(state, slot, &received, now_ns);
    // A read may carry the peer's WINDOW_UPDATE, which gives a waiting response space.
    if (received.consumed > 0 or connection.plain_in_read > 0) state.space[slot] +%= 1;
    const consumed = if (connection_queries.reads_no_input(connection)) input.bytes.len else received.consumed;
    const reported = if (received.event) |*reported| reported else return .{ .consumed = consumed, .reported = false };
    return .{ .consumed = consumed, .reported = engine_state_events.pass(state, slot, table, reported, @This()) };
}

/// Whether the connection carries a tunnel whose response waits for space, which reads no byte
/// until the response waits no more (decision 196). The test of the table comes first, so each
/// other read pays one compare.
inline fn holds_tunnel(table: *const TcpTable, connection: *const Connection) bool {
    return table.waiting > 0 and connection_queries.tunnels(connection);
}

/// Writes the next event TCP slot `slot` has for the program into the engine's `event`, and returns
/// whether it has one: the program's own cancels first, then the `send` of bytes its output holds,
/// then what its connection reports, then a `cancelled` for each request a stopped connection left
/// open, then a `timer`, a `wake` and a `writable`, then `send` or `close`, and last its `ended`.
pub fn poll(state: *State, slot: u32, now_ns: u64) bool {
    // Decision 176 as amended a second time: `output_stream` found at this instant that the
    // poll would report nothing, and no call changed the connection since.
    if (state.empty_poll_ns[slot] == now_ns) return false;
    // INV-31: the connection's `receive` fires and observes its deadlines (decision 110).
    engine_state.changed(state, slot);
    const handle = state.slots.handle_of(slot);
    const table = table_of(state, slot);
    if (engine_state_events.next_unreported_cancelled(table)) |number| {
        state.event = engine_state_events.ending(handle, table, number, .program);
        return true;
    }
    if (send_first(state, slot)) return true;
    const connection = &state.tcp[slot];
    // A connection whose transport closed reads nothing more, and reports only the endings of
    // the requests its table still holds. With none left, it is asked nothing.
    const silent = state.transports[slot] != .open and table.len() == 0;
    if (!silent and connection_event(state, slot, connection, table, now_ns)) return true;
    if (connection_queries.stops_requests(connection)) {
        // INV-30: a request the connection ended without an ending of its own ends here.
        if (table.first()) |entry| {
            state.event = engine_state_events.ending(handle, table, entry.number, .closed);
            return true;
        }
    }
    if (engine_state_events.timer_of(state, slot, table, now_ns)) return true;
    if (engine_state_events.wake_of(state, slot, table)) return true;
    if (engine_state_events.writable_of(state, slot, table, @This())) return true;
    return transport_event(state, slot, connection, now_ns);
}

/// Writes the next event of the connection in `slot` that a request of its table owns into the
/// engine's `event`, and returns whether one came. A connection whose transport closed still
/// reports the `done` of each response it wrote whole.
fn connection_event(state: *State, slot: u32, connection: *Connection, table: *TcpTable, now_ns: u64) bool {
    // Bounded: every event ends a request, or reads a frame the plaintext holds.
    for (0..constants.limits.tcp_events_per_poll_max) |_| {
        if (reads_nothing(state, slot, now_ns)) return false;
        const received = connection.receive(&.{}, now_ns) catch {
            state.failed[slot] = true;
            continue;
        };
        note_read(state, slot, &received, now_ns);
        if (connection.plain_in_read > 0) state.space[slot] +%= 1;
        const reported = if (received.event) |*reported| reported else return false;
        if (engine_state_events.pass(state, slot, table, reported, @This())) return true;
    }
    // More events than one call reads: the slot comes back for the rest.
    state.ready.touch(slot);
    return false;
}

/// The `send` of bytes the output of the connection in `slot` holds, which the engine reports
/// before it reads the connection. A read observes the connection's deadlines, and an h2 stream's
/// send meter waits while the output holds bytes (decision 110 as amended), so bytes a write left
/// there for the program would pause the meter after each write, which then starts again with a
/// grace period, and a peer that opens its window a byte at a time would never be cut.
fn send_first(state: *State, slot: u32) bool {
    if (state.transports[slot] != .open or state.send_outstanding[slot]) return false;
    // Decision 176: bytes in flight are not bytes a new `send` has to write.
    if (connection_output.queued_len(&state.tcp[slot]) == 0) return false;
    state.send_outstanding[slot] = true;
    state.event = .{ .send = state.slots.handle_of(slot) };
    return true;
}

/// The slot's `send`, once each time its connection has unsent bytes, while the socket is open; its
/// `half_close` at `now_ns` once the response of a staged close is out; its `close` once the
/// connection has finished; and its `ended` once the socket closed and every request ended.
fn transport_event(state: *State, slot: u32, connection: *Connection, now_ns: u64) bool {
    const handle = state.slots.handle_of(slot);
    if (state.transports[slot] != .open) {
        // Decision 176: a send still reads the connection's bytes in flight, so the slot holds it.
        if (connection.in_flight_len > 0) return false;
        state.event = end(state, slot, connection);
        return true;
    }
    if (!state.send_outstanding[slot] and connection_queries.should_send(connection)) {
        state.send_outstanding[slot] = true;
        state.event = .{ .send = handle };
        return true;
    }
    // RFC 9112 §9.6: the write side closes first, and the bound runs from the event.
    if (connection_close.should_half_close(connection)) {
        connection_close.half_close(connection, now_ns);
        state.event = .{ .half_close = handle };
        return true;
    }
    if (!connection.should_close()) return false;
    state.transports[slot] = .closed_by_engine;
    connection_internal.close_transport(connection);
    // A connection whose transport closed reports each response it wrote whole.
    state.empty_read_ns[slot] = null;
    state.event = .{ .close = handle };
    return true;
}

/// Ends the connection in `slot`, whose socket closed and whose requests have all ended: the slot
/// frees, its generation advancing.
fn end(state: *State, slot: u32, connection: *Connection) Event {
    // INV-30: a connection whose transport closed stopped, and gave each request an ending first.
    assert(connection.phase == .closed and table_of(state, slot).len() == 0);
    const handle = state.slots.handle_of(slot);
    const reason = connection.close_reason();
    const failed = (state.failed[slot] or connection_queries.record_failed(connection)) and reason == null;
    state.heap.forget(slot);
    state.ready.remove(slot);
    state.failed[slot] = false;
    state.send_outstanding[slot] = false;
    state.transports[slot] = .open;
    // Decision 167: the slot gives its TLS session back. `close_transport` ran when the transport
    // closed, and its close wiped every secret, so none waits for the next connection.
    if (connection.tls_session) |session| state.tls_sessions.put(session);
    connection.tls_session = null;
    state.slots.release(handle);
    return .{ .ended = .{ .connection = handle, .reason = reason, .failed = failed } };
}

/// Writes into `output` the unsent bytes of the connection `handle` names, and returns the bytes
/// written: 0 for a handle that names none, or a socket that closed. A call that leaves space in
/// `output` ends the `send`, and the next poll reports another while more is unsent.
pub fn send_stream(state: *State, handle: ConnectionHandle, output: []u8, now_ns: u64) usize {
    if (handle.slot >= state.slots.tcp_count) return 0;
    const slot = state.slots.resolve(handle) orelse return 0;
    if (state.transports[slot] != .open) return 0;
    // Decision 176: a socket sends from the output in place or from a copy, never from both, so
    // a call between `output_stream` and its `sent_stream` takes nothing.
    if (state.tcp[slot].in_flight_len != 0) return 0;
    const written = state.tcp[slot].send(output, now_ns);
    // A send writes a coded ring's bytes out, which frees space for more of the response.
    state.space[slot] +%= 1;
    if (written < output.len) state.send_outstanding[slot] = false;
    engine_state.touch(state, slot);
    return written;
}

/// Returns the unsent bytes of the connection `handle` names, where the connection holds them, for
/// a send from there (decision 176): empty for a handle that names none, or a socket that closed.
/// The bytes are in flight, and stay in place until `sent_stream`. Every unsent byte is in flight
/// now, so the next poll reports a `send` for the bytes written after this call, as for a
/// `send_stream` that left space.
pub fn output_stream(state: *State, handle: ConnectionHandle, now_ns: u64) []const u8 {
    if (handle.slot >= state.slots.tcp_count) return &.{};
    const slot = state.slots.resolve(handle) orelse return &.{};
    if (state.transports[slot] != .open) return &.{};
    const connection = &state.tcp[slot];
    const coded = connection.coding.used > 0;
    const held_len = connection.output_len;
    const output = connection_output.begin_send(connection, now_ns);
    state.send_outstanding[slot] = false;
    engine_state.changed(state, slot);
    // A call that wrote a coded response's bytes out, or sealed the output into records, freed
    // space. A response that waits may then write, and a `receive` with no bytes reports a coded
    // response that the call wrote whole. A call that returns the output in place frees no space,
    // and leaves such a `receive` nothing to read that it had not read at this instant.
    if (coded or connection.output_len < held_len) {
        state.space[slot] +%= 1;
        state.empty_read_ns[slot] = null;
    }
    // The slot's poll reports what the call brought: the `half_close` or the `close` of a
    // connection whose last bytes are now in flight (decision 176 as amended).
    state.ready.touch(slot);
    // A poll that would report nothing at this instant is skipped. A poll at a later instant
    // runs, and fires the deadlines that instant reached (decision 176 as amended a second time).
    // A note from an earlier call at this instant holds: a call that changed the connection
    // since dropped it.
    if (poll_finds_nothing(state, slot, connection, now_ns)) state.empty_poll_ns[slot] = now_ns;
    return output;
}

/// Whether `poll` would report nothing for the connection in `slot` at `now_ns`, straight after
/// `output_stream` began its send. Each test answers one step of `poll`. `begin_send` fired and
/// observed the deadlines at this instant, so a `receive` with no bytes fires none. An h11
/// connection in cleartext whose `receive` reads nothing with no input then reports nothing, and
/// its protocol holds no plaintext, so the read frees no space. The first test is the one h2 and
/// TLS fail, at one compare (design §8 step 140).
fn poll_finds_nothing(state: *State, slot: u32, connection: *Connection, now_ns: u64) bool {
    assert(connection.clock.checked_ns == now_ns);
    if (connection_queries.reads_with_no_input(connection)) return false;
    const table = table_of(state, slot);
    if (table.timers > 0 or table.waiting > 0) return false;
    // Decision 199: a request that the program woke before the send brings its `wake`.
    if (table.wakes > 0) return false;
    // A `half_close`, a `close` and the endings of a stopped connection's requests each need the
    // connection finished, or bytes its protocol has yet to write.
    if (connection_close.finished(connection)) return false;
    // Decision 176: bytes that no call returned bring a `send`, here as in `send_first`, since
    // the connection is open.
    if (connection_queries.should_send(connection)) return false;
    // An unreported `cancelled` of the program's own `cancel` stopped the current request, or
    // names one whose `done` is unreported. A linger runs only once the connection stopped, closed
    // or finished. Each leaves the connection finished, or with bytes its protocol has yet to
    // write, or with an unreported `done`.
    assert(table.unreported_cancelled_count == 0 and !connection.clock.lingered);
    return true;
}

/// Sets the timer of request `number` of the connection in `slot` to pass at `at_ns`, or drops it
/// with null (decision 192). A timer that passed already passes at the slot's next poll, which
/// `output_stream` may have found empty at this instant (design §8 step 140).
pub fn set_timer(state: *State, slot: u32, number: event.Number, at_ns: ?u64) void {
    table_of(state, slot).set_timer(number, at_ns);
    state.empty_poll_ns[slot] = null;
}

/// Whether a poll of the connection in `slot` can report an event once a send freed space in its
/// output: a `receive` with no bytes reads again, as h2's does, or a response waits to write.
fn space_brings_event(state: *State, slot: u32, connection: *const Connection) bool {
    return connection_queries.reads_with_no_input(connection) or table_of(state, slot).waiting > 0;
}

/// The send of the bytes in flight took their first `sent` bytes. The rest stays unsent, and the
/// next poll reports a `send` while the connection has unsent bytes. After the socket closed, the
/// slot frees once this call came (decision 176).
pub fn sent_stream(state: *State, handle: ConnectionHandle, sent: usize, now_ns: u64) void {
    // `output_stream` returned nothing for the handle of a QUIC connection, so nothing was sent.
    if (handle.slot >= state.slots.tcp_count) return;
    // The slot of a connection with bytes in flight frees only after this call, so only a call
    // for no bytes can name a connection that has ended.
    const slot = state.slots.resolve(handle) orelse return assert(sent == 0);
    const connection = &state.tcp[slot];
    assert(sent <= connection.in_flight_len);
    // Decision 176 as amended: bytes in flight were out since their send began, so a send that
    // took them all starts no deadline. Bytes written since were reported with a `send` of
    // their own.
    if (state.transports[slot] == .open and sent > 0 and sent == connection.in_flight_len) {
        connection_output.end_send_whole(connection);
        // INV-31: a send that empties the output stops the send meter.
        engine_state.changed(state, slot);
        // What the send took frees space in the output for a response that waits: the protocol's
        // bytes in cleartext, and over TLS the records sealed where they lay (decision 182).
        state.space[slot] +%= 1;
        if (space_brings_event(state, slot, connection)) engine_state.touch(state, slot);
        return;
    }
    if (state.transports[slot] == .open) {
        connection_output.end_send(connection, sent, now_ns);
        // What the send took frees space in the output for a response that waits.
        state.space[slot] +%= 1;
    } else connection.in_flight_len = 0;
    state.send_outstanding[slot] = false;
    engine_state.touch(state, slot);
}

/// The program closed the socket of the connection `handle` names, or it failed: nothing more is
/// read or written. The `done` of each response written whole, the `cancelled` of each other
/// request and the connection's `ended` follow, and no `close`.
pub fn transport_closed(state: *State, handle: ConnectionHandle) void {
    if (handle.slot >= state.slots.tcp_count) return;
    const slot = state.slots.resolve(handle) orelse return;
    if (state.transports[slot] != .open) return;
    connection_internal.close_transport(&state.tcp[slot]);
    state.transports[slot] = .closed_by_program;
    engine_state.touch(state, slot);
}

/// Whether the connection in `slot` now takes what request `entry` waits to write.
pub fn takes(state: *State, slot: u32, entry: *const Entry) bool {
    const connection = &state.tcp[slot];
    return switch (entry.waiting_for) {
        .empty => connection_queries.takes_empty(connection),
        .content => connection_queries.takes_content(connection, entry.number, entry.waiting_len),
        .trailers => connection_queries.takes_trailers(connection, entry.number),
        // A TCP connection writes a head into its output alone, which an empty output takes.
        .head => unreachable,
        // A TCP connection copies the content inside `write_body`, so it holds none to release.
        .release => unreachable,
    };
}

/// Refuses a request the slot's table has no space for.
pub fn refuse(state: *State, slot: u32, number: event.Number) void {
    // The request comes from a read that reported it, so no note says the connection read
    // nothing, and the cancel changes the connection before any `receive` that note would skip.
    assert(state.empty_read_ns[slot] == null);
    state.tcp[slot].cancel(number);
}

/// Whether the connection in `slot` read nothing at `now_ns`, and no call changed it since: a
/// `receive` with no bytes now would read nothing again. Its deadlines fired and were observed at
/// that instant (decision 110), so the call would change none of them.
fn reads_nothing(state: *const State, slot: u32, now_ns: u64) bool {
    const read_ns = state.empty_read_ns[slot] orelse return false;
    return read_ns == now_ns;
}

/// Notes whether the `receive` the connection in `slot` just made read nothing: it took no byte,
/// reported no event, and its protocol read none of the plaintext the connection holds. A call
/// that read something may leave more to read, such as h2 frames past `frames_per_receive_max`.
fn note_read(state: *State, slot: u32, received: *const event.ConnectionResult, now_ns: u64) void {
    const read_nothing = received.consumed == 0 and received.event == null and state.tcp[slot].plain_in_read == 0;
    state.empty_read_ns[slot] = if (read_nothing) now_ns else null;
}

pub fn table_of(state: *State, slot: u32) *TcpTable {
    assert(state.slots.kind_of(slot) == .tcp);
    return &state.tcp_tables[slot];
}
