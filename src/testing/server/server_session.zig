//! One worker's connections in design §9's server, with no socket in them (design §8 step 21b.6):
//! one `server.Engine` serves every connection the worker holds, and this file is the program
//! around it. The bytes a socket read go in, the bytes it sends come out, and every request is
//! answered once it is read whole (`server_session_answer.zig`). `../server.zig` is the socket
//! side.
//!
//! The program keeps one entry for each socket, and the entry outlives the engine's slot: the
//! engine frees a slot when it reports the connection's `ended`, while the socket still waits for
//! the final event of its operations. So `entry_of` maps each slot to the entry of the connection
//! the slot holds now, every event is routed through it, and an entry keeps its connection's whole
//! handle, whose generation a later connection in the slot does not share.
//!
//! `step` serves one socket. It repeats four things until none of them moves:
//!   1. passes the socket's unread bytes to the engine and routes every event it reports;
//!   2. writes as much of the unwritten responses as the connection takes, oldest first;
//!   3. in cleartext, begins a send of the connection's unsent bytes, which the engine returns
//!      where it holds them (decision 176), when the entry has unsent bytes and its socket has
//!      no send in flight;
//!   4. reads the engine's events until it reports none.
//! A socket with no unread bytes passes none, so the engine is not asked to read nothing, and
//! the fourth thing reads what its connection reports. That may be a request, so a pass follows
//! each pass whose fourth thing reported an event. h11 reads a pipelined request only once the
//! response before it is done (decision 92), which the fourth thing reports, so the next pass
//! reads it.
//!
//! In cleartext the send begins before the read of the events, as the copy of `send_stream` did
//! (design §8 step 80). An entry's `has_unsent` says that its connection may hold bytes that no
//! send took yet. The step sets it when the engine takes bytes of a response, and when the router
//! takes an event at which a route may write: the end of a request, a `writable` and, in cleartext,
//! each part of a body. The engine's `send` sets it too. A response that the step wrote is in
//! flight before the engine is asked for an event, so the engine reports no `send` for it, and an
//! entry with no unsent bytes asks the engine for nothing. Bytes in flight are out (decision 176 as
//! amended). So the fourth thing reads the `close` of a connection whose last bytes the third thing
//! put in flight, and the caller arms no receive on its socket.
//!
//! Over TLS `output_stream` seals what the output holds into records, and the engine may hold
//! requests of a record after it consumed the record's bytes, which it reports with its events.
//! So a step begins no send over TLS. The worker calls `begin_send_sealed` when it arms the
//! socket, once every entry of the turn was stepped, and the responses to the requests one read
//! carried leave in one record and one send (decision 119 as amended). The call also frees the
//! output's space, and the engine then reports what the space brings, such as a `writable`. A
//! call inside a step let the steps of other entries read those events in the same turn. With
//! 16 connections the server then tried to write each 256 KiB response 17 times, where 8
//! tries write it (design §8 step 80). A read of the turn that finds a response not in flight
//! yet pauses an h2 stream's send meter, and the send that begins at the same instant takes the
//! meter's window back (decision 110 as amended on 2026-11-27). The `close` that such a send
//! brings is read in the entry's next step.
//!
//! An entry begins one send a turn at most, and only for a socket with no bytes in flight: a
//! socket's send takes what one `output_stream` returned. After the call the engine may report a
//! `send` at once, for bytes that the call had no space for, such as records that the TLS session's
//! buffer did not hold. A second call would return no more of them before the send ends, and the
//! engine would report its `send` again. So the entry keeps `has_unsent` until `sent`, and begins a
//! send in the turn after it. The step returns the bytes in flight, and the caller's socket sends
//! them. `sent` hands back what each send took.
//!
//! An event may name another connection than the one `step` serves: a deadline fired there, or
//! its turn came in the engine's ring. The event changes that connection's entry, and `pending`
//! names the entry so the worker steps it too.
//!
//! The caller hands each call the instant it runs at, and wakes at `deadline_ns` to call
//! `on_instant`, so decision 110's deadlines run on the caller's clock. The engine runs TLS
//! itself when its configuration names an identity, so this file holds no record and no protocol
//! rule.
const std = @import("std");
const assert = std.debug.assert;
pub const server = @import("server");
const constants = @import("../constants.zig");
const h11_echo = @import("../h11/h11_echo.zig");
const server_session_answer = @import("server_session_answer.zig");
const server_routes = @import("server_routes.zig");
const server_forms = @import("server_forms.zig");
const server_websocket = @import("server_websocket.zig");

/// The pool of the route table that answers every request, by the table `--routes` names.
pub const Routes = union(enum) {
    none,
    github: *server_routes.github.Pool,
    kubernetes: *server_routes.kubernetes.Pool,
    forms: *server_forms.Pool,
    websocket: *server_websocket.Pool,
};

/// What one step did.
pub const Step = struct {
    /// Bytes of the caller's input the connection consumed.
    consumed: usize,
    /// Whether the engine has reported the connection's `close`: the socket closes once its
    /// send of the bytes in flight ends.
    done: bool,
    /// The bytes that the step's one `output_stream` returned, or none (decision 176).
    to_send: []const u8,
};

/// What the program holds for one socket: its connection in the engine, and what it has to send.
pub const Entry = struct {
    /// The connection the entry was given last. The entry keeps it after the connection ended,
    /// when it names nothing, so a late call for the socket reaches no later connection.
    handle: server.ConnectionHandle,
    /// Whether the engine holds that connection: it has not reported its `ended`.
    attached: bool,
    /// The engine reported the connection's `close`: the program closes the socket once the
    /// bytes it holds are out. A connection whose peer closed first gets none.
    closing: bool,
    /// The engine reported the connection's `half_close`: the program closes the socket's write
    /// side once the bytes it holds are out, and reads on (decision 160).
    half_closing: bool = false,
    /// The connection may hold bytes for its socket that no send took yet: the engine took bytes
    /// of a response, the router took an event it may write at, or the engine reported a `send`.
    has_unsent: bool,
    /// Whether the connection runs TLS, where `output_stream` seals records: its entry begins
    /// a send when the worker arms its socket, and never in a step.
    tls: bool = false,
    answers: server_session_answer.Answers,
};

/// The handle of an entry no socket has taken yet. Generation 0 names no connection (decision
/// 119).
const no_connection: server.ConnectionHandle = .{ .slot = 0, .generation = 0 };

/// Events one loop of a step reads at most, and passes one step makes. A loop that reaches the
/// bound leaves the entry in `pending` or the session `undrained`, so the worker comes back. A
/// session starts with this bound in `events_max`, which a test lowers to reach it.
const events_per_step_max: usize = 1024;

/// The session of a worker of the server.
pub const WorkerSession = Session(constants.connections_per_worker_max);

/// A session that holds `connections_max` sockets' connections, in an engine of as many slots.
/// What its functions do is below the type, in functions that take a session of any size.
pub fn Session(comptime connections_max: usize) type {
    return struct {
        const Self = @This();
        pub const Engine = server.Engine(.{ .tcp_connections = connections_max, .quic_connections = 0 });
        const Pending = std.bit_set.IntegerBitSet(connections_max);

        /// It stays where `init` found it: the engine keeps pointers into itself.
        engine: Engine,
        entries: [connections_max]Entry,
        /// The entry of the connection each slot of the engine holds now, or null for a free
        /// slot.
        entry_of: [connections_max]?u32,
        /// The entries an event named since their last step.
        pending: Pending,
        /// Whether a read of the engine's events stopped at its bound.
        undrained: bool,
        /// The bound of each loop: `events_per_step_max`.
        events_max: usize,
        /// The instant of the last call (design §4.2).
        now_ns: u64,
        /// Where each `receive` writes what it took and the event it reports (decision 165). The
        /// session holds it, so no call copies an event out of a returned value.
        received: server.ReceiveResult,
        /// The router that answers every request in the `--routes` mode, or none, when each
        /// connection's `answers` do (design §8 steps 13f and 13l).
        routes: Routes,

        /// Prepares a session that holds no connection, under `config`, which the engine reads
        /// while it runs. `now.unix_seconds` dates the session tickets, or is 0 when the server
        /// issues none (decision 161).
        pub fn init(session: *Self, config: *const server.Config, now: server.Timestamp) server.StartError!void {
            for (&session.entries) |*entry| {
                entry.handle = no_connection;
                entry.attached = false;
                entry.closing = false;
                entry.half_closing = false;
                entry.has_unsent = false;
                entry.answers.reset(null);
            }
            session.events_max = events_per_step_max;
            session.routes = .none;
            session.entry_of = @splat(null);
            session.pending = Pending.initEmpty();
            session.undrained = false;
            session.now_ns = now.monotonic_ns;
            try session.engine.init(config, now);
        }

        /// Starts the connection of a socket the listener accepted at `now_ns`, in the free entry
        /// `index`. False when the engine starts none: the caller closes the socket. The caller
        /// marks the entry, so its first step runs.
        pub fn accept(session: *Self, index: usize, tls: bool, echo: ?*h11_echo.Echo, now_ns: u64) bool {
            return accept_into(session, index, tls, echo, now_ns);
        }

        /// Serves the socket of entry `index` at `now_ns`: consumes what it can of `input`, and
        /// in cleartext begins a send of its connection's unsent bytes, when `socket_free` says the
        /// socket has no bytes in flight. See the header.
        pub fn step(session: *Self, index: usize, input: []u8, socket_free: bool, now_ns: u64) Step {
            return step_entry(session, index, input, socket_free, now_ns);
        }

        /// Begins a send of the unsent bytes of entry `index`'s TLS connection, which the engine
        /// seals and returns in place (decision 176). Empty for an entry with no unsent bytes,
        /// and for one in cleartext, whose step begins its send. The caller calls it
        /// once every entry of the turn was stepped, for a socket with no bytes in flight.
        pub fn begin_send_sealed(session: *Self, index: usize) []const u8 {
            return begin_send_sealed_entry(session, index);
        }

        /// The socket of entry `index` sent `sent_len` of the bytes in flight, at
        /// `now_ns`: 0 for a send that failed or never went (decision 176). The engine ends a
        /// connection whose socket closed only after this call. The caller marks the entry.
        pub fn sent(session: *Self, index: usize, sent_len: usize, now_ns: u64) void {
            session.now_ns = now_ns;
            session.engine.sent_stream(session.entries[index].handle, sent_len, now_ns);
        }

        /// The socket of entry `index` closed before the engine asked: its peer closed it, or a
        /// read or a send failed. The engine ends the connection, and its slot frees.
        pub fn peer_closed(session: *Self, index: usize, now_ns: u64) void {
            return end_entry(session, index, now_ns);
        }

        /// The soonest instant a connection's deadline passes, or null (decision 110).
        pub fn deadline_ns(session: *Self) ?u64 {
            return session.engine.deadline_ns();
        }

        /// Hands the engine `now_ns`, which a deadline has passed at, and routes what its
        /// connections then report. `next_pending` names each entry to step.
        pub fn on_instant(session: *Self, now_ns: u64) void {
            session.now_ns = now_ns;
            session.engine.on_instant(now_ns);
            _ = drain(session);
        }

        /// An entry an event named since its last step, which is no longer pending, or null.
        pub fn next_pending(session: *Self) ?usize {
            return session.pending.toggleFirstSet();
        }

        /// Names entry `index` for a step: its socket was accepted, read bytes or has space again.
        pub fn mark(session: *Self, index: usize) void {
            session.pending.set(index);
        }

        /// Whether nothing waits for the worker: no entry is pending, and the engine reported
        /// its last event.
        pub fn settled(session: *const Self) bool {
            return !session.undrained and session.pending.count() == 0;
        }
    };
}

/// `accept` of a session of any size. Public for the tests of a step's calls, which pass a
/// session whose engine counts them.
pub fn accept_into(session: anytype, index: usize, tls: bool, echo: ?*h11_echo.Echo, now_ns: u64) bool {
    const entry = &session.entries[index];
    assert(!entry.attached);
    session.now_ns = now_ns;
    const handle = session.engine.accept(.{ .tls = tls }, now_ns) orelse return false;
    // A slot the engine hands out is one whose last connection it reported `ended`.
    assert(session.entry_of[handle.slot] == null);
    session.entry_of[handle.slot] = @intCast(index);
    entry.handle = handle;
    entry.attached = true;
    entry.closing = false;
    entry.half_closing = false;
    entry.has_unsent = false;
    entry.tls = tls;
    entry.answers.reset(echo);
    return true;
}

/// `begin_send_sealed` of a session of any size. Public for the tests of a step's calls.
pub fn begin_send_sealed_entry(session: anytype, index: usize) []const u8 {
    const entry = &session.entries[index];
    if (!entry.tls) return &.{};
    return begin_send(session, entry);
}

/// `step` of a session of any size. Public for the tests of a step's calls, which pass a session
/// whose engine counts them.
pub fn step_entry(session: anytype, index: usize, input: []u8, socket_free: bool, now_ns: u64) Step {
    const entry = &session.entries[index];
    session.now_ns = now_ns;
    var consumed: usize = 0;
    var to_send: []const u8 = &.{};
    // Bounded: a pass in which nothing moves ends the loop.
    for (0..session.events_max) |_| {
        const taken = read(session, entry, input[consumed..]);
        consumed += taken.consumed;
        const finished = answer(session, entry);
        // In cleartext the send begins before the read of the events. See the header.
        if (socket_free and !entry.tls and to_send.len == 0) to_send = begin_send(session, entry);
        const reported = drain(session);
        if (taken.moved or finished > 0 or reported) continue;
        // See the header for what the drain above may have read for this entry.
        session.pending.unset(index);
        break;
    } else session.pending.set(index);
    // A pass follows each `send` that a drain read, so a cleartext entry has no unsent bytes
    // here that its socket could take. A TLS entry begins its send once the turn's steps are over.
    return .{ .consumed = consumed, .done = entry.closing, .to_send = to_send };
}

/// `peer_closed` of a session of any size.
fn end_entry(session: anytype, index: usize, now_ns: u64) void {
    session.now_ns = now_ns;
    // The handle of a connection that ended names nothing, so a socket that fails after its
    // connection ended reaches no later connection in the slot.
    session.engine.transport_closed(session.entries[index].handle);
    _ = drain(session);
}

const Read = struct { consumed: usize, moved: bool };

/// Passes `input` to the entry's connection until the engine consumes nothing and reports
/// nothing, or no byte is left, routing each event. A connection the engine closed or ended reads
/// nothing: the engine would consume and drop the bytes. With no byte to pass, the engine is not
/// asked, and `drain` reads what the connection reports.
fn read(session: anytype, entry: *Entry, input: []u8) Read {
    var taken: Read = .{ .consumed = 0, .moved = false };
    for (0..session.events_max) |_| {
        if (entry.closing or !entry.attached) break;
        if (taken.consumed == input.len) break;
        const octets: server.StreamBytes = .{ .connection = entry.handle, .bytes = input[taken.consumed..] };
        const received = &session.received;
        session.engine.receive(.{ .stream = octets }, session.now_ns, received);
        taken.consumed += received.consumed;
        if (received.event) |*reported| on_event(session, reported);
        if (received.consumed == 0 and received.event == null) break;
        taken.moved = true;
    }
    return taken;
}

/// Writes what the entry's connection takes of its unwritten responses, and returns how many it
/// finished. What the engine took, the connection has not sent yet. A connection that ended
/// has none to write: each of its requests ended first (INV-30).
fn answer(session: anytype, entry: *Entry) usize {
    const written = entry.answers.write(&session.engine, entry.handle);
    if (written.wrote) entry.has_unsent = true;
    return written.finished;
}

/// Begins a send of the entry's unsent bytes, which the engine returns where it holds them
/// (decision 176). An entry with no unsent bytes asks the engine for nothing. The
/// engine returns no byte for a connection it closed or ended.
fn begin_send(session: anytype, entry: *Entry) []const u8 {
    if (!entry.has_unsent) return &.{};
    entry.has_unsent = false;
    return session.engine.output_stream(entry.handle, session.now_ns);
}

/// Reads the engine's events until it reports none, routing each, and returns whether it
/// reported one.
fn drain(session: anytype) bool {
    for (0..session.events_max) |count| {
        session.engine.receive(.none, session.now_ns, &session.received);
        const reported = if (session.received.event) |*event| event else {
            session.undrained = false;
            return count > 0;
        };
        on_event(session, reported);
    }
    session.undrained = true;
    return true;
}

/// Notes what one event says in the entry of the connection it names. The event's bytes are
/// valid until the engine's next call, so the echo copies them now.
fn on_event(session: anytype, reported: *const server.Event) void {
    switch (session.routes) {
        .none => {},
        inline else => |pool| if (routed(session, pool, reported)) return,
    }
    switch (reported.*) {
        .request => |*request| named(session, request.id.connection).answers.on_request(request),
        .body => |body| named(session, body.id.connection).answers.on_body(body),
        .trailers => |trailers| named(session, trailers.id.connection).answers.finish_reading(trailers.id.number),
        // Every response body is a constant or the echo's own copy, so nothing waits to be freed.
        // The connection may read again, and the entry's next step passes its input. A cancelled
        // request takes no answer.
        .finished => |finished| switch (finished.result) {
            .sent => _ = named(session, finished.id.connection),
            .cancelled => named(session, finished.id.connection).answers.forget(finished.id.number),
        },
        .writable => |writable| _ = named(session, writable.id.connection),
        // Only a route sets a timer or is woken, and the router took its event above (decision 192).
        .timer, .wake => unreachable,
        // The entry's next send takes the bytes, in this step or once the send in flight ended.
        .send => |handle| named(session, handle).has_unsent = true,
        .half_close => |handle| named(session, handle).half_closing = true,
        .close => |handle| named(session, handle).closing = true,
        // The slot takes another connection from here on, and the entry stays its socket's.
        .ended => |over| {
            named(session, over.connection).attached = false;
            session.entry_of[over.connection.slot] = null;
        },
        // The server never shuts its engine down.
        .closed => unreachable,
    }
}

/// Passes a request's event to the router, and returns whether it took it. The router writes the
/// response itself, so the connection's entry is stepped, and its `answers` hold no response to
/// write.
fn routed(session: anytype, pool: anytype, reported: *const server.Event) bool {
    const connection = switch (reported.*) {
        .request => |request| request.id.connection,
        .body => |body| body.id.connection,
        .trailers => |trailers| trailers.id.connection,
        .writable => |writable| writable.id.connection,
        .timer => |timer| timer.id.connection,
        .wake => |woken| woken.id.connection,
        .finished => |finished| finished.id.connection,
        .send, .half_close, .close, .ended, .closed => return false,
    };
    // What the router writes, the connection has not sent yet.
    const entry = named(session, connection);
    if (writes_unsent(reported, entry.tls)) entry.has_unsent = true;
    var context: void = {};
    const handled = pool.handle(&context, &session.engine, reported);
    assert(handled == .taken);
    return true;
}

/// Whether the router may write at `reported`, an event of a request: it answers a request once
/// it read it whole, and writes more of a response at its `writable` and at its `timer`. The
/// engine's `send` reports the bytes of a route that answers sooner, and `writes_unsent` adds each
/// part of a body in cleartext.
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

/// The entry of the connection `handle` names, which an event named: its worker steps it.
fn named(session: anytype, handle: server.ConnectionHandle) *Entry {
    const index = session.entry_of[handle.slot].?;
    const entry = &session.entries[index];
    // The engine reports nothing of a connection after its `ended`, which empties the slot's
    // place in the map, so the entry found is this connection's.
    assert(entry.attached and std.meta.eql(entry.handle, handle));
    session.pending.set(index);
    return entry;
}

test {
    _ = @import("server_session_test.zig");
    _ = @import("server_session_meter_test.zig");
}
