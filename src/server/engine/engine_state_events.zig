//! What every kind of slot does with its connection's events (decision 119): an event of a
//! request the slot's table holds is passed on with its id naming the connection and with the
//! request's word, an ending takes the request out of the table, and a request waiting for space is
//! reported `writable` once its connection takes the write. Each function takes the kind of slot
//! as `Side`, whose `refuse` and `takes` ask that kind's connection. Split out of
//! `engine_state.zig` for length; `server.zig` does not export this file.
const event = @import("../event.zig");
const engine_state = @import("engine_state.zig");
const engine_state_tcp = @import("engine_state_tcp.zig");
const engine_state_quic = @import("engine_state_quic.zig");

const State = engine_state.State;
const Event = event.Event;
const ConnectionEvent = event.ConnectionEvent;
const RequestId = event.RequestId;
const ConnectionHandle = event.ConnectionHandle;

/// Writes `reported`, as the program reads it, into the engine's `event`, and returns false for
/// an event of no request `table` holds. A connection's `done` and `cancelled` each become the
/// request's one `finished` (decision 126).
pub fn pass(state: *State, slot: u32, table: anytype, reported: *const ConnectionEvent, comptime Side: type) bool {
    const handle = state.slots.handle_of(slot);
    switch (reported.*) {
        .request => |*request| {
            if (table.find(request.id.number) != null) return false;
            _ = table.add(request.id.number) orelse {
                // The table holds as many requests as the connection, so this fails closed for a
                // connection that held more: the request is refused, and never reported.
                Side.refuse(state, slot, request.id.number);
                return false;
            };
            state.event = .{ .request = request.* };
            state.event.request.id.connection = handle;
        },
        .body => |*body| {
            const entry = table.find(body.id.number) orelse return false;
            state.event = .{ .body = .{ .id = id_on(handle, body.id), .user_data = entry.user_data, .bytes = body.bytes, .end = body.end } };
        },
        .trailers => |*trailers| {
            const entry = table.find(trailers.id.number) orelse return false;
            state.event = .{ .trailers = .{ .id = id_on(handle, trailers.id), .user_data = entry.user_data, .headers = trailers.headers } };
        },
        .done => |*done| {
            const entry = table.find(done.id.number) orelse return false;
            const user_data = entry.user_data;
            table.remove(done.id.number);
            state.event = .{ .finished = .{ .id = id_on(handle, done.id), .user_data = user_data, .result = .sent } };
        },
        .cancelled => |*cancelled| {
            if (table.find(cancelled.id.number) == null) return false;
            state.event = ending(handle, table, cancelled.id.number, cancelled.reason);
        },
    }
    return true;
}

/// Writes the `writable` of the first request of `slot` whose wait the connection now takes, which
/// waits no more, into the engine's `event`, and returns whether one did. A request whose space
/// counter moved and which the connection still cannot take waits for the next move, so
/// `writable` comes once for each move of space at most.
pub fn writable_of(state: *State, slot: u32, table: anytype, comptime Side: type) bool {
    if (table.waiting == 0) return false;
    const space = state.space[slot];
    var open = table.in_use.iterator(.{});
    // Bounded by the table's capacity.
    while (open.next()) |index| {
        const entry = &table.entries[index];
        const since = entry.waiting_since orelse continue;
        if (since == space) continue;
        if (!Side.takes(state, slot, entry)) {
            entry.waiting_since = space;
            continue;
        }
        table.stop_waiting(entry);
        const id: RequestId = .{ .connection = state.slots.handle_of(slot), .number = entry.number };
        state.event = .{ .writable = .{ .id = id, .user_data = entry.user_data } };
        return true;
    }
    return false;
}

/// Writes the `timer` of the first request of `slot` whose timer has passed at `now_ns` into the
/// engine's `event`, and returns whether one had (decision 192). The timer is dropped: it passes
/// once.
pub fn timer_of(state: *State, slot: u32, table: anytype, now_ns: u64) bool {
    if (table.timers == 0) return false;
    var open = table.in_use.iterator(.{});
    // Bounded by the table's capacity.
    while (open.next()) |index| {
        const entry = &table.entries[index];
        // Decision 110: a deadline passes at its instant, not a nanosecond later. An entry with
        // no timer holds the last instant of the clock, which no call reaches (design §4.2).
        if (now_ns < entry.timer_ns) continue;
        table.drop_timer(entry);
        const id: RequestId = .{ .connection = state.slots.handle_of(slot), .number = entry.number };
        state.event = .{ .timer = .{ .id = id, .user_data = entry.user_data } };
        return true;
    }
    return false;
}

/// Writes the `wake` of the first request of `slot` that the program woke into the engine's
/// `event`, and returns whether one had (decision 199). It comes once for the calls before it.
pub fn wake_of(state: *State, slot: u32, table: anytype) bool {
    if (table.wakes == 0) return false;
    var open = table.in_use.iterator(.{});
    // Bounded by the table's capacity.
    while (open.next()) |index| {
        const entry = &table.entries[index];
        if (!entry.wake_unreported) continue;
        table.drop_wake(entry);
        const id: RequestId = .{ .connection = state.slots.handle_of(slot), .number = entry.number };
        state.event = .{ .wake = .{ .id = id, .user_data = entry.user_data } };
        return true;
    }
    return false;
}

/// Wakes request `id`: a later `receive` reports its `wake` (decision 199).
pub fn wake(state: *State, id: RequestId) error{RequestUnknown}!void {
    const slot = try state.request_slot(id);
    if (state.is_tcp(slot)) engine_state_tcp.table_of(state, slot).queue_wake(id.number) else engine_state_quic.table_of(state, slot).queue_wake(id.number);
    engine_state.touch(state, slot);
}

/// The sooner of a connection's deadline and the instant the first timer of `table` passes at,
/// or null with neither (decision 192).
pub fn sooner(connection_ns: ?u64, table: anytype) ?u64 {
    if (table.timers == 0) return connection_ns;
    var soonest = connection_ns;
    var open = table.in_use.iterator(.{});
    // Bounded by the table's capacity.
    while (open.next()) |index| {
        // An entry with no timer holds the last instant of the clock, and the table counts one
        // timer or more, so the least instant is a timer's.
        const at_ns = table.entries[index].timer_ns;
        soonest = @min(soonest orelse at_ns, at_ns);
    }
    return soonest;
}

/// The number of a request with an unreported cancelled `finished` from the program's own
/// `cancel`, or null.
pub fn next_unreported_cancelled(table: anytype) ?event.Number {
    if (table.unreported_cancelled_count == 0) return null;
    var open = table.in_use.iterator(.{});
    // Bounded by the table's capacity.
    while (open.next()) |index| {
        if (table.entries[index].cancelled_unreported) return table.entries[index].number;
    }
    return null;
}

/// Request `number`'s `finished`, cancelled for `reason`, which ends it: it leaves the table.
pub fn ending(handle: ConnectionHandle, table: anytype, number: event.Number, reason: event.CancelReason) Event {
    const user_data = table.find(number).?.user_data;
    table.remove(number);
    return .{ .finished = .{ .id = .{ .connection = handle, .number = number }, .user_data = user_data, .result = .{ .cancelled = reason } } };
}

/// `id`, naming the connection `handle` holds.
fn id_on(handle: ConnectionHandle, id: RequestId) RequestId {
    return .{ .connection = handle, .number = id.number };
}
