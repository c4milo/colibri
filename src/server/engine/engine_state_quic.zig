//! The QUIC slots of the server's engine (`engine_state.zig`, decision 119): what the engine
//! does with a datagram, the event a QUIC slot has for the program and in what order, how a QUIC
//! connection ends, and the datagrams the slots have to send. Split out of `engine_state.zig` for
//! length; `server.zig` does not export this file.
const std = @import("std");
const assert = std.debug.assert;
const quic = @import("quic");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const quic_connection = @import("../quic/quic_connection.zig");
const internal = @import("../quic/quic_connection_internal.zig");
const quic_connection_h3_space = @import("../quic/quic_connection_h3_space.zig");
const engine_requests = @import("engine_requests.zig");
const engine_state = @import("engine_state.zig");
const engine_state_events = @import("engine_state_events.zig");

const State = engine_state.State;
const QuicConnection = quic_connection.QuicConnection;
const PeerAddress = quic_connection.PeerAddress;
const Sent = quic_connection.Sent;
const Ecn = quic.connection_receive.Datagram.Ecn;
const Event = event.Event;
const Entry = engine_requests.Entry;
const Wait = engine_requests.Wait;

/// A QUIC slot's open requests: as many as a QUIC connection holds at once.
pub const QuicTable = engine_requests.Table(constants.limits.quic_requests_max, constants.protocol.quic_request_number_step);

/// A datagram the UDP socket read, which the suite opens in place, with its ECN codepoint and the
/// address it came from (decision 72).
pub const Datagram = struct {
    bytes: []u8,
    ecn: Ecn = .not_ect,
    from: PeerAddress,
};

/// Takes a datagram, which the connection its first packet names takes, or which starts one. A
/// datagram is taken whole.
pub fn take_datagram(state: *State, datagram: Datagram, now_ns: u64) usize {
    assert(state.quic_tables.len > 0);
    // An engine with no identity, or with h3 turned off, serves no QUIC connection.
    if (!state.served.quic) return datagram.bytes.len;
    const accepting = !state.shutting_down;
    const slot = state.connections.receive(datagram.bytes, datagram.ecn, datagram.from, now_ns, accepting) orelse return datagram.bytes.len;
    state.space[slot] +%= 1;
    engine_state.touch(state, slot);
    return datagram.bytes.len;
}

/// Writes the next event QUIC slot `slot` has for the program into the engine's `event`, and
/// returns whether it has one: the program's own cancels first, then what its connection reports,
/// then a `cancelled` for each request a stopped connection left open, then a `timer`,
/// a `wake` and a `writable`, and last its `ended`.
pub fn poll(state: *State, slot: u32, now_ns: u64) bool {
    // INV-31: the connection's `receive` fires and observes its deadlines (decision 110), which
    // can move them, and a read can give the connection more credit to send.
    engine_state.changed(state, slot);
    const handle = state.slots.handle_of(slot);
    const table = table_of(state, slot);
    if (engine_state_events.next_unreported_cancelled(table)) |number| {
        state.event = engine_state_events.ending(handle, table, number, .program);
        return true;
    }
    const connection = state.connections.at(slot);
    if (connection_event(state, slot, connection, table, now_ns)) return true;
    if (connection.stopped) {
        // INV-30: a request the connection ended without an ending of its own ends here.
        if (table.first()) |entry| {
            state.event = engine_state_events.ending(handle, table, entry.number, .closed);
            return true;
        }
    }
    if (engine_state_events.timer_of(state, slot, table, now_ns)) return true;
    if (engine_state_events.wake_of(state, slot, table)) return true;
    if (engine_state_events.writable_of(state, slot, table, @This())) return true;
    if (!internal.ended(connection)) return false;
    state.event = end(state, slot, connection, now_ns);
    return true;
}

/// Writes the next event of the connection in `slot` that a request of its table owns into the
/// engine's `event`, and returns whether one came.
fn connection_event(state: *State, slot: u32, connection: *QuicConnection, table: *QuicTable, now_ns: u64) bool {
    // Bounded: every event reads a byte the pool holds, or ends a request.
    for (0..constants.limits.quic_events_per_read_max) |_| {
        const received = connection.receive(now_ns) catch {
            state.failed[slot] = true;
            continue;
        };
        const reported = if (received.event) |*reported| reported else return false;
        if (engine_state_events.pass(state, slot, table, reported, @This())) return true;
    }
    // More events than one call reads: the slot comes back for the rest.
    state.ready.touch(slot);
    return false;
}

/// Ends the connection in `slot`, whose requests have all ended: its secrets are wiped, its log
/// and what it observed for Careful Resume go back, and the slot frees, its generation
/// advancing.
fn end(state: *State, slot: u32, connection: *QuicConnection, now_ns: u64) Event {
    // INV-30: a connection stops before it ends, and a stopped one gave each of its requests an
    // ending first.
    assert(connection.stopped and table_of(state, slot).len() == 0);
    const handle = state.slots.handle_of(slot);
    const reason = connection.close_reason();
    const ended: event.Ended = .{ .connection = handle, .reason = reason, .failed = state.failed[slot] and reason == null };
    internal.transport_closed(connection);
    state.connections.close_log(connection);
    state.connections.close_resume(connection, now_ns);
    state.heap.forget(slot);
    state.ready.remove(slot);
    state.sendable.remove(slot);
    state.failed[slot] = false;
    state.connections.release_routes(slot);
    state.slots.release(handle);
    return .{ .ended = ended };
}

/// Writes into `output` the next datagram the engine has to send: a Version Negotiation or Retry
/// packet first, then those of the connections a call changed, in turn. Null when it has none.
pub fn send_datagram(state: *State, output: []u8, now_ns: u64) ?Sent {
    if (state.connections.replies.take(output)) |reply| return reply;
    // Bounded: each slot queued now is asked once.
    for (0..state.sendable.len) |_| {
        const slot = state.sendable.take() orelse break;
        // A slot leaves the ring when its connection ends.
        assert(state.slots.live[slot]);
        const connection = state.connections.at(slot);
        const sent = internal.send(connection, output, now_ns);
        // INV-31: a send moves the connection's timers, and may write an unsent 100 (Continue)
        // even when it sends nothing. One that failed has its endings to report.
        state.heap.mark_stale(slot);
        if (connection.stopped) state.ready.touch(slot);
        const datagram = sent orelse continue;
        // A connection that sent may have more to send: it is asked again after the others.
        state.sendable.touch(slot);
        return datagram;
    }
    return null;
}

/// What a head or a trailer section that found no space waits for: a run, when its response held
/// as many as it can, or else every run acknowledged, when the section was larger than the space
/// its kept frames left, so that it either fits or is refused as too large.
pub fn wait_for_head(state: *State, slot: u32, number: event.Number, wait: Wait) Wait {
    return if (quic_connection_h3_space.takes_head(state.connections.at(slot), number)) .empty else wait;
}

/// Whether the connection in `slot` now takes what request `entry` waits to write.
pub fn takes(state: *State, slot: u32, entry: *const Entry) bool {
    const connection = state.connections.at(slot);
    return switch (entry.waiting_for) {
        .head => quic_connection_h3_space.takes_head(connection, entry.number),
        .content => quic_connection_h3_space.takes_content(connection, entry.number),
        .trailers => quic_connection_h3_space.takes_trailers(connection, entry.number),
        .empty => quic_connection_h3_space.takes_any(connection, entry.number),
        // Design §8 step 46: the peer acknowledged some of the bytes held when the wait began.
        .release => quic_connection_h3_space.held_len(connection, entry.number) < entry.waiting_len,
    };
}

/// Refuses a request the slot's table has no space for.
pub fn refuse(state: *State, slot: u32, number: event.Number) void {
    state.connections.at(slot).cancel(number);
}

pub fn table_of(state: *State, slot: u32) *QuicTable {
    assert(state.slots.kind_of(slot) == .quic);
    return &state.quic_tables[slot - state.slots.tcp_count];
}
