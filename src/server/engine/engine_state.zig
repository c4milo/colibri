//! What the engine holds and the events it has for its program (decision 119): the slots and their
//! connections, the slots a call changed, the soonest deadline, and each open request's word.
//! `receive` asks the slots in the ready ring for one event at a time, and each call by id finds
//! its connection through the slot's generation and its request through the slot's table. Every
//! request ends with one `done` or `cancelled` before its connection's `ended` (INV-30). What a
//! TCP slot does is in `engine_state_tcp.zig`, what a QUIC slot does in `engine_state_quic.zig`,
//! what every slot does with its connection's events in `engine_state_events.zig`, and which address
//! a connection's client has in `engine_client_address.zig`. `server.zig` exports none of these files.
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const quic = @import("quic");
const tls = @import("tls");
const event = @import("../event.zig");
const deadline = @import("../deadline.zig");
const quic_connection = @import("../quic/quic_connection.zig");
const connection_module = @import("../connection/connection.zig");
const internal = @import("../quic/quic_connection_internal.zig");
const connection_errors = @import("../connection/connection_errors.zig");
const engine_client_address = @import("engine_client_address.zig");
const engine_connections = @import("engine_connections.zig");
const engine_routes = @import("engine_routes.zig");
const engine_config = @import("engine_config.zig");
const engine_slots = @import("engine_slots.zig");
const engine_state_events = @import("engine_state_events.zig");
const engine_ready = @import("engine_ready.zig");
const engine_deadline_heap = @import("engine_deadline_heap.zig");
const engine_requests = @import("engine_requests.zig");
const engine_state_quic = @import("engine_state_quic.zig");
const engine_state_tcp = @import("engine_state_tcp.zig");
const engine_tls_sessions = @import("engine_tls_sessions.zig");
const engine_state_response = @import("engine_state_response.zig");

const QuicConnection = quic_connection.QuicConnection;
const Connection = connection_module.Connection;
const ReceiveStorage = quic_connection.ReceiveStorage;
const Event = event.Event;
const RequestId = event.RequestId;
const ConnectionHandle = event.ConnectionHandle;
const SendError = connection_errors.SendError;
const Entry = engine_requests.Entry;
const Wait = engine_requests.Wait;

pub const QuicTable = engine_state_quic.QuicTable;
pub const Datagram = engine_state_quic.Datagram;
pub const TcpTable = engine_state_tcp.TcpTable;
pub const Transport = engine_state_tcp.Transport;
pub const Accepted = engine_state_tcp.Accepted;
pub const StreamBytes = engine_state_tcp.StreamBytes;

/// What `receive` takes: nothing new, to read what the engine has to report, bytes a TCP
/// connection's socket read, or a datagram.
pub const Input = union(enum) {
    none,
    stream: StreamBytes,
    datagram: Datagram,
};

/// The arrays `Engine` places, which the engine borrows: one entry for each slot, or for
/// each TCP or QUIC slot.
pub const Storage = struct {
    tcp: []Connection,
    tcp_tables: []TcpTable,
    transports: []Transport,
    send_outstanding: []bool,
    empty_read_ns: []?u64,
    empty_poll_ns: []?u64,
    client_addresses: []quic.PeerAddress,
    accepted_user_data: []?u64,
    /// One entry for each TCP slot: the numbers of the TLS sessions no connection holds.
    tls_free: []u32,
    quic: []QuicConnection,
    pools: []const ReceiveStorage,
    quic_tables: []QuicTable,
    route_entries: []engine_routes.Entry,
    route_held: []engine_routes.Held,
    generations: []u32,
    live: []bool,
    free: []u32,
    failed: []bool,
    space: []u32,
    ready_numbers: []u32,
    ready_queued: []bool,
    send_numbers: []u32,
    send_queued: []bool,
    cached: []u64,
    position: []u32,
    order: []u32,
    stale_numbers: []u32,
    stale_queued: []bool,
};

pub const State = struct {
    connections: engine_connections.Connections,
    slots: engine_slots.Slots,
    ready: engine_ready.Ready,
    /// The slots a call changed since `send_datagram` last found them with no datagram to send:
    /// only a call changes what a connection has to send.
    sendable: engine_ready.Ready,
    heap: engine_deadline_heap.DeadlineHeap,
    /// Each TCP slot's connection, open requests, socket, and whether its `send` waits for the
    /// program's `send_stream`, at the slot's number.
    tcp: []Connection,
    tcp_tables: []TcpTable,
    transports: []Transport,
    send_outstanding: []bool,
    /// For each TCP slot, the instant of its connection's last `receive` when that call took no
    /// byte, reported nothing and left the protocol nothing read. A `receive` with no bytes at
    /// that instant reads nothing again, so the engine does not make it. Null once a call
    /// changed the connection (`touch`).
    empty_read_ns: []?u64,
    /// For each TCP slot, the instant at which `output_stream` found that a poll of the slot
    /// would report nothing. The poll at that instant is skipped. Null once a call changed the
    /// connection (`touch`, design §8 step 140).
    empty_poll_ns: []?u64,
    /// The address that `accept` got for each TCP slot's client, with no bytes for none (decision 200).
    client_addresses: []quic.PeerAddress,
    /// The number that `accept` got for each TCP slot's connection, or null (decision 209).
    accepted_user_data: []?u64,
    /// The TLS sessions of the TCP connections over TLS, from the program's buffer (decision 167).
    tls_sessions: engine_tls_sessions.TlsSessions,
    /// The configurations a TCP connection borrows, and the transports the engine serves.
    tcp_configs: *const engine_config.TcpConfigs,
    served: engine_config.Served,
    quic_tables: []QuicTable,
    /// Whether colibri closed each slot's connection because its peer broke a protocol rule.
    failed: []bool,
    /// Each slot's space counter, which moves with each call that may free space in its connection: a
    /// datagram, whose acknowledgments alone free a QUIC response's runs and ring (RFC 9000 §3.1),
    /// and a TCP read, which may carry a WINDOW_UPDATE, or send. A request that found no space
    /// waits for the counter to move (`writable`).
    space: []u32,
    /// The program asked every connection to end, so no new one starts.
    shutting_down: bool,
    /// `closed` was reported once every connection had ended.
    closed_reported: bool,
    /// The event the last call found, which `receive` reports. The engine's layers write it here
    /// once, and pass no copy of it to each other (design §8 step 58).
    event: Event,
    /// The instant of the last `receive`, which a timer set from here counts from (decision 192).
    /// A request's id comes from a `receive`, so no `set_timer` reads it before one wrote it.
    received_ns: u64,

    /// Holds no connection. The engine stays where it is: the slots' table and the connections
    /// hold pointers into it.
    pub fn init(state: *State, config: *const engine_config.Config, built: Built, storage: Storage, now_seconds: u64, now_ns: u64) void {
        assert(storage.tcp.len + storage.quic.len == storage.generations.len);
        assert(storage.tcp.len == storage.tcp_tables.len and storage.tcp.len == storage.transports.len);
        assert(storage.quic.len == storage.quic_tables.len and storage.tcp.len == storage.send_outstanding.len);
        assert(storage.generations.len == storage.failed.len and storage.failed.len == storage.space.len);
        assert(storage.tcp.len == storage.empty_read_ns.len and storage.tcp.len == storage.tls_free.len);
        assert(storage.tcp.len == storage.empty_poll_ns.len);
        assert(storage.tcp.len == storage.client_addresses.len and storage.tcp.len == storage.accepted_user_data.len);
        // Decision 167: a buffer of TLS sessions with no identity to serve them is a programmer
        // error.
        assert(config.tls != null or config.tls_buffer.len == 0);
        state.slots.init(storage.generations, storage.live, storage.free, @intCast(storage.tcp.len));
        state.tcp = storage.tcp;
        state.tcp_tables = storage.tcp_tables;
        state.transports = storage.transports;
        state.send_outstanding = storage.send_outstanding;
        state.empty_read_ns = storage.empty_read_ns;
        @memset(storage.empty_read_ns, null);
        state.empty_poll_ns = storage.empty_poll_ns;
        @memset(storage.empty_poll_ns, null);
        state.client_addresses = storage.client_addresses;
        state.accepted_user_data = storage.accepted_user_data;
        state.tls_sessions.init(config.tls_buffer, storage.tls_free);
        state.tcp_configs = built.tcp;
        state.served = built.served;
        const quic_config = built.quic;
        state.connections.init(config, quic_config, .{ .connections = storage.quic, .pools = storage.pools, .route_entries = storage.route_entries, .route_held = storage.route_held }, &state.slots, now_seconds, now_ns);
        state.ready.init(storage.ready_numbers, storage.ready_queued);
        state.sendable.init(storage.send_numbers, storage.send_queued);
        state.heap.init(storage.cached, storage.position, storage.order, storage.stale_numbers, storage.stale_queued);
        state.quic_tables = storage.quic_tables;
        state.failed = storage.failed;
        state.space = storage.space;
        @memset(storage.space, 0);
        state.shutting_down = false;
        state.closed_reported = false;
        state.event = .closed;
        @memset(storage.failed, false);
    }

    /// Takes what `input` brings, then writes into `result` the bytes it took and the next
    /// unreported event of any connection, or null (decision 165). Each field is written in
    /// place, so a call that reports nothing writes no event.
    pub fn receive(state: *State, input: Input, now_ns: u64, result: *event.ReceiveResult) void {
        state.received_ns = now_ns;
        result.consumed = switch (input) {
            .none => 0,
            // The event `take_stream` reports comes first: the slot's own, or one its bytes bring.
            .stream => |octets| taken: {
                const taken = engine_state_tcp.take_stream(state, octets, now_ns);
                if (taken.reported) {
                    result.consumed = taken.consumed;
                    result.event = state.event;
                    return;
                }
                break :taken taken.consumed;
            },
            .datagram => |datagram| engine_state_quic.take_datagram(state, datagram, now_ns),
        };
        if (!state.next_event(now_ns)) {
            result.event = null;
            return;
        }
        result.event = state.event;
    }

    /// Starts a connection on a TCP socket the program accepted, or returns null.
    pub const accept = engine_state_tcp.accept;

    /// Writes the bytes a TCP connection has for its socket into `output`.
    pub const send_stream = engine_state_tcp.send_stream;

    /// Returns a TCP connection's unsent bytes, for a send from where they are (decision 176).
    pub const output_stream = engine_state_tcp.output_stream;

    /// The send of what `output_stream` returned took `sent` bytes.
    pub const sent_stream = engine_state_tcp.sent_stream;

    /// A TCP connection's socket closed.
    pub const transport_closed = engine_state_tcp.transport_closed;

    /// Asks each slot in the ready ring for an event, the front first, writes the first one a
    /// slot gives into `event`, and returns whether one did. A slot that gives one goes to the
    /// back; one that gives none leaves the ring.
    fn next_event(state: *State, now_ns: u64) bool {
        const queued = state.ready.len;
        // Bounded: each slot queued now is asked once.
        for (0..queued) |_| {
            const slot = state.ready.take() orelse break;
            if (!state.poll(slot, now_ns)) continue;
            if (state.slots.live[slot]) state.ready.touch(slot);
            return true;
        }
        return state.closed_event();
    }

    /// `closed`, once, when the program shut the engine down and no connection is left.
    fn closed_event(state: *State) bool {
        if (!state.shutting_down or state.closed_reported) return false;
        if (state.slots.holding() > 0) return false;
        state.closed_reported = true;
        state.event = .closed;
        return true;
    }

    /// Writes the next event slot `slot` has for the program into `event`, asked of its kind of
    /// slot, and returns whether it has one.
    fn poll(state: *State, slot: u32, now_ns: u64) bool {
        assert(state.slots.live[slot]);
        if (state.is_tcp(slot)) return engine_state_tcp.poll(state, slot, now_ns);
        // Design §8 step 29d.7: a QUIC poll inlined here changed how LLVM laid out the TCP path
        // it shares this function with, and h2-many ran 97 more instructions a request.
        return @call(.never_inline, engine_state_quic.poll, .{ state, slot, now_ns });
    }

    /// Writes the head of the response to request `id`. One with no space waits for `writable`.
    pub fn respond(state: *State, id: RequestId, response: event.ResponseHeader) SendError!void {
        const slot = try state.request_slot(id);
        defer touch(state, slot);
        const answered = if (state.is_tcp(slot)) state.tcp[slot].respond(id.number, response) else state.connections.at(slot).respond(id.number, response);
        answered catch |failure| {
            if (failure == error.NoSpaceLeft) state.arm(slot, id.number, state.wait_for_head(slot, id.number, .head), 0);
            return failure;
        };
        state.unarm(slot, id.number);
    }

    /// Takes content of the response to request `id`. A take of less than the whole waits for
    /// `writable`.
    pub fn write_body(state: *State, id: RequestId, content: event.ResponseBody) SendError!usize {
        const slot = try state.request_slot(id);
        defer touch(state, slot);
        const written = if (state.is_tcp(slot)) state.tcp[slot].write_body(id.number, content) else state.connections.at(slot).write_body(id.number, content);
        const taken = written catch |failure| {
            if (failure == error.Blocked) state.arm(slot, id.number, .content, content.bytes.len);
            // h2's end of content alone, with no space for its frame.
            if (failure == error.NoSpaceLeft) state.arm(slot, id.number, state.wait_for_head(slot, id.number, .content), 0);
            return failure;
        };
        if (taken < content.bytes.len) state.arm(slot, id.number, .content, content.bytes.len - taken) else state.unarm(slot, id.number);
        return taken;
    }

    /// Ends the response to request `id` with a trailer section (RFC 9110 §6.5). One with no space
    /// for its frame, or that waits for a coded response's last bytes, waits for `writable`.
    pub fn write_trailers(state: *State, id: RequestId, fields: []const http.Field) SendError!void {
        const slot = try state.request_slot(id);
        defer touch(state, slot);
        const ended = if (state.is_tcp(slot)) state.tcp[slot].write_trailers(id.number, fields) else state.connections.at(slot).write_trailers(id.number, fields);
        ended catch |failure| {
            if (failure == error.Blocked) state.arm(slot, id.number, .trailers, 0);
            if (failure == error.NoSpaceLeft) state.arm(slot, id.number, state.wait_for_head(slot, id.number, .trailers), 0);
            return failure;
        };
        state.unarm(slot, id.number);
    }

    /// What the router's response asks, with no call of `Engine` (`engine_state_response.zig`):
    /// the bytes that the engine still reads in place and the wait for their release (design §8
    /// step 46), and space in a TCP connection's output for content written there (decision 195).
    pub const held_len = engine_state_response.held_len;
    pub const wait_release = engine_state_response.wait_release;
    pub const place_body = engine_state_response.place_body;
    pub const placed_body = engine_state_response.placed_body;

    /// Notes that request `number` found no space for `wait`: its `writable` comes once the slot's
    /// space counter moves and the connection takes it.
    pub fn arm(state: *State, slot: u32, number: event.Number, wait: Wait, waiting_len: usize) void {
        const len = std.math.cast(u32, waiting_len) orelse std.math.maxInt(u32);
        const since = state.space[slot];
        if (state.is_tcp(slot)) {
            engine_state_tcp.table_of(state, slot).wait(number, since, wait, len);
        } else {
            engine_state_quic.table_of(state, slot).wait(number, since, wait, len);
        }
    }

    /// What a head or a trailer section that found no space waits for. A TCP connection writes it
    /// into its output alone, which takes it once empty; a QUIC slot's kind says.
    fn wait_for_head(state: *State, slot: u32, number: event.Number, wait: Wait) Wait {
        if (state.is_tcp(slot)) return .empty;
        return engine_state_quic.wait_for_head(state, slot, number, wait);
    }

    /// A write of request `number` found space, so the request waits for none.
    fn unarm(state: *State, slot: u32, number: event.Number) void {
        if (state.is_tcp(slot)) {
            const table = engine_state_tcp.table_of(state, slot);
            table.stop_waiting(table.find(number).?);
        } else {
            const table = engine_state_quic.table_of(state, slot);
            table.stop_waiting(table.find(number).?);
        }
    }

    /// Ends request `id` before its response is whole. Its `cancelled` follows, and nothing more of
    /// it. An id that names no open request is ignored.
    pub fn cancel(state: *State, id: RequestId) void {
        const slot = state.request_slot(id) catch return;
        if (state.is_tcp(slot)) state.tcp[slot].cancel(id.number) else state.connections.at(slot).cancel(id.number);
        if (state.is_tcp(slot)) engine_state_tcp.table_of(state, slot).queue_cancelled(id.number) else engine_state_quic.table_of(state, slot).queue_cancelled(id.number);
        touch(state, slot);
    }

    /// Widens the h2 stream of request `id` to take `len` bytes of its body (decision 179 as
    /// amended). A QUIC connection's windows grow on their own, and an id that names no open
    /// request is ignored.
    pub fn expect_body(state: *State, id: RequestId, len: u64) void {
        const slot = state.request_slot(id) catch return;
        if (!state.is_tcp(slot)) return;
        state.tcp[slot].expect_body(id.number, len);
        // The WINDOW_UPDATE is due, so the engine reports the connection's send: the client may
        // wait for this credit, and send nothing more until it comes.
        touch(state, slot);
    }

    /// Sets the word each later event of request `id` carries.
    pub fn set_user_data(state: *State, id: RequestId, user_data: usize) error{RequestUnknown}!void {
        const slot = try state.request_slot(id);
        state.entry_of(slot, id.number).?.user_data = user_data;
    }

    /// Sets request `id`'s timer `after_ns` past the last `receive`, or drops it with null
    /// (decision 192). The sum saturates, and the heap reads the slot's deadline again (INV-31).
    pub fn set_timer(state: *State, id: RequestId, after_ns: ?u64) error{RequestUnknown}!void {
        const slot = try state.request_slot(id);
        const at_ns: ?u64 = if (after_ns) |span_ns| state.received_ns +| span_ns else null;
        if (state.is_tcp(slot)) engine_state_tcp.set_timer(state, slot, id.number, at_ns) else engine_state_quic.table_of(state, slot).set_timer(id.number, at_ns);
        state.heap.mark_stale(slot);
    }

    /// Decision 199: the program's call for a request that waits.
    pub const wake = engine_state_events.wake;

    /// Replaces one connection's limits (decision 110).
    pub fn set_timeouts(state: *State, connection: ConnectionHandle, deadlines: deadline.Timeouts) error{ TimeoutInvalid, ConnectionUnknown }!void {
        // RFC 9000 §10.2: "Once its closing or draining state ends, an endpoint SHOULD discard all
        // connection state", so the handle of a connection that ended names none.
        const slot = state.slots.resolve(connection) orelse return error.ConnectionUnknown;
        defer touch(state, slot);
        if (state.is_tcp(slot)) return state.tcp[slot].set_timeouts(deadlines);
        return state.connections.at(slot).set_timeouts(deadlines);
    }

    /// The server_name the connection's client sent (RFC 9846 §9.2), or null.
    pub fn server_name(state: *State, connection: ConnectionHandle) ?[]const u8 {
        const slot = state.slots.resolve(connection) orelse return null;
        if (state.is_tcp(slot)) return state.tcp[slot].server_name();
        return state.connections.at(slot).server_name();
    }

    /// The address of the connection's client (decision 200), or null.
    pub const client_address = engine_client_address.client_address;
    pub const user_data_of_connection = engine_client_address.user_data_of_connection;

    /// Ends every connection once the requests it holds are answered, and starts no new one.
    /// `closed` follows once every connection has ended.
    pub fn shutdown(state: *State, now_ns: u64) void {
        state.shutting_down = true;
        // Bounded by the slots, once for the engine's life.
        for (state.slots.live, 0..) |live, slot| {
            if (!live) continue;
            const index: u32 = @intCast(slot);
            if (state.is_tcp(index)) {
                // A TCP connection's shutdown takes no instant, and observes it at the next call.
                state.tcp[index].shutdown();
                state.tcp[index].on_instant(now_ns);
            } else {
                state.connections.at(index).shutdown(now_ns);
            }
            touch(state, index);
        }
    }

    /// Writes into `output` the next datagram the engine has to send, and names where it goes.
    pub const send_datagram = engine_state_quic.send_datagram;

    /// The soonest instant any connection wants `on_instant` at, or null for none.
    pub fn deadline_ns(state: *State) ?u64 {
        state.heap.flush(state);
        return state.heap.soonest();
    }

    /// Fires the deadlines `now_ns` has reached, in the connections whose deadline it reached.
    pub fn on_instant(state: *State, now_ns: u64) void {
        state.heap.flush(state);
        // Bounded: each slot is taken once, and a slot fired is stale, which the heap holds no
        // more until the next flush.
        for (0..state.slots.live.len) |_| {
            const slot = state.heap.take_due(now_ns) orelse break;
            // INV-31: no call changed the slot since the flush, so it wants the instant the heap
            // held for it.
            assert(state.deadline_of(slot) == state.heap.cached[slot]);
            if (state.is_tcp(slot)) state.tcp[slot].on_instant(now_ns) else internal.on_instant(state.connections.at(slot), now_ns);
            touch(state, slot);
        }
    }

    /// The deadline of the connection in `slot`, read from that connection alone: what the heap
    /// recomputes a stale slot from.
    pub fn deadline_of(state: *State, slot: u32) ?u64 {
        if (!state.slots.live[slot]) return null;
        // Decision 192: a slot's deadline is its connection's, or a request's timer when sooner.
        if (state.is_tcp(slot)) return engine_state_events.sooner(state.tcp[slot].deadline_ns(), engine_state_tcp.table_of(state, slot));
        return engine_state_events.sooner(internal.deadline_ns(state.connections.at(slot)), engine_state_quic.table_of(state, slot));
    }

    /// The slot of the connection that holds request `id`, when the request is open and not
    /// cancelled by the program.
    pub fn request_slot(state: *State, id: RequestId) error{RequestUnknown}!u32 {
        // RFC 9110 §3.4: a response answers a request, so `id` names one still open.
        return state.open_slot(id) orelse error.RequestUnknown;
    }

    pub fn open_slot(state: *State, id: RequestId) ?u32 {
        const slot = state.slots.resolve(id.connection) orelse return null;
        const entry = state.entry_of(slot, id.number) orelse return null;
        if (entry.cancelled_unreported) return null;
        return slot;
    }

    /// The table entry of request `number` on `slot`, or null.
    pub fn entry_of(state: *State, slot: u32, number: event.Number) ?*Entry {
        if (state.is_tcp(slot)) return engine_state_tcp.table_of(state, slot).find(number);
        return engine_state_quic.table_of(state, slot).find(number);
    }

    pub fn is_tcp(state: *const State, slot: u32) bool {
        return state.slots.kind_of(slot) == .tcp;
    }
};

/// Notes that a call changed `slot`: it may have an event to report or a datagram to send, and its
/// deadline may have moved. A TCP connection's `receive` and poll may find something again.
pub fn touch(state: *State, slot: u32) void {
    state.ready.touch(slot);
    changed(state, slot);
    if (state.slots.kind_of(slot) != .tcp) return;
    state.empty_read_ns[slot] = null;
    state.empty_poll_ns[slot] = null;
}

/// Notes that the connection in `slot` may have unsent bytes, and that its deadline may have moved.
/// A QUIC slot goes in the ring `send_datagram` asks; a TCP slot's bytes bring a `send` event.
pub fn changed(state: *State, slot: u32) void {
    state.heap.mark_stale(slot);
    if (state.slots.kind_of(slot) == .quic) state.sendable.touch(slot);
}

/// What `engine_config.build` filled, which the engine's connections borrow.
pub const Built = struct {
    quic: *const quic_connection.Config,
    tcp: *const engine_config.TcpConfigs,
    served: engine_config.Served,
};
