//! The calls a program makes on a pool (decision 100, design §8 step 17d), for a pool of any
//! capacity (decision 124). Each function of `ConnectionPool` in `pool.zig` passes its call here, so
//! the type holds no branch of its own, as `server.Engine` does. A pool with no QUIC holds
//! no QUIC connection, and each step on one is out of its code at build time. The module's root
//! does not export this file.
const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");
const constants = @import("../constants.zig");
const event_internal = @import("../event_internal.zig");
const protocols_module = @import("../protocols.zig");
const connection_module = @import("../connection/connection.zig");
const connection_h11 = @import("../connection/connection_h11.zig");
const quic_connection = @import("../quic/quic_connection.zig");
const quic_streamed = @import("../quic/quic_connection_streamed.zig");
const slots_module = @import("../slots.zig");
const pool_module = @import("pool.zig");
const pool_config = @import("pool_config.zig");
const pool_events = @import("pool_events.zig");
const pool_handle = @import("pool_handle.zig");
const pool_connection = @import("pool_connection.zig");
const pool_links = @import("pool_links.zig");

const Config = pool_module.Config;
const Destination = pool_module.Destination;
const ReceiveStorage = pool_module.ReceiveStorage;
const StartError = pool_module.StartError;
const Request = pool_module.Request;
const Response = pool_module.Response;
const RequestError = pool_module.RequestError;
const RequestId = pool_module.RequestId;
const Input = pool_module.Input;
const ReceiveResult = pool_module.ReceiveResult;
const Sent = pool_module.Sent;
const Event = pool_module.Event;
const Entry = pool_module.Entry;
const Link = pool_module.Link;
const Phase = pool_module.Phase;
const ConnectionHandle = pool_module.ConnectionHandle;

pub fn init(pool: anytype, memory: []align(pool_module.pool_memory_alignment) u8, given: *const Config, values: *const Destination, receive_pool: ?ReceiveStorage) StartError!void {
    assert(values.addresses.len > 0);
    // Decision 158 ruling 2: the pool reads its own copy, and never the program's `Config`.
    pool.config = given.*;
    const config = &pool.config;
    const counts: pool_module.ConnectionPool(.{}).Counts = .{
        .tcp_connections = config.tcp_connections,
        .requests = config.requests,
        .connection_requests = config.connection_requests,
    };
    // Decision 125 ruling 2: memory of another length than the counts need is a programmer
    // error.
    const layout = pool_module.Layout.init(counts, pool.capacity.quic);
    assert(memory.len == layout.len);
    // Decision 124: a pool with no QUIC takes no receive pool.
    assert(pool.capacity.quic or receive_pool == null);
    const offered = try pool_config.offer(config, pool.capacity.quic, receive_pool != null);
    if (pool.capacity.quic and offered.quic) try pool_config.build_quic(config, &pool.quic_tls, &pool.quic_config);
    if (offered.tcp) try pool_config.build_tcp(config, &pool.tcp_tls, &pool.tcp_config);
    // QUIC's connections need the pool, so the pool offers QUIC only with one.
    assert(!offered.quic or receive_pool != null);
    pool.offered = offered;
    if (pool.capacity.quic) pool.receive_pool = receive_pool;
    pool.values = values.*;
    pool.counts = counts;
    pool.tcp = std.mem.bytesAsSlice(connection_module.Connection, memory[0..layout.tcp_len]);
    pool.tcp_links = @alignCast(std.mem.bytesAsSlice(Link, memory[layout.links_offset..layout.entries_offset]));
    pool.entries = @alignCast(std.mem.bytesAsSlice(Entry, memory[layout.entries_offset..layout.entries_end(counts)]));
    pool.slots = @alignCast(std.mem.bytesAsSlice(slots_module.Slot, memory[layout.slots_offset..pool_module.Layout.slots_end(layout, counts, pool.capacity.quic)]));
    pool.streams = @alignCast(std.mem.bytesAsSlice(quic_streamed.RequestStream, memory[layout.streams_offset..layout.len]));
    assert(pool.tcp.len == counts.tcp_connections and pool.tcp_links.len == counts.tcp_connections);
    assert(pool.entries.len == counts.requests);
    // Decision 186: each connection has `connection_requests` slots, and the QUIC connection a
    // request stream for each of its slots.
    assert(pool.slots.len == (@as(usize, counts.tcp_connections) + @intFromBool(pool.capacity.quic)) * counts.connection_requests);
    assert(pool.streams.len == @as(usize, @intFromBool(pool.capacity.quic)) * counts.connection_requests);
    @memset(pool.tcp_links, .{});
    @memset(pool.entries, .{});
    pool.entries_used_end = 0;
    // A connection that has not started holds no exchange: the pool reads its table before a
    // start, as `quic_carries` does, so each has its slots from here on (decision 186).
    for (pool.tcp, 0..) |*connection, index| connection.slots.init(connection_slots(pool, index));
    if (pool.capacity.quic) {
        pool.quic.slots.init(connection_slots(pool, counts.tcp_connections));
        pool.quic.streams = pool.streams;
    }
    pool.quic_link = .{};
    pool.quic_address_index = 0;
    pool.tcp_address_index = 0;
    pool.next_id = 1;
    pool.fallback = false;
    pool.fallback_at_ns = null;
    pool.shut = false;
    pool.closed_reported = false;
    pool.quiet = null;
}

/// The slots of the connection at `index`: a TCP connection's slot in the pool, or the count of
/// TCP connections for the QUIC connection (decision 186).
fn connection_slots(pool: anytype, index: usize) []slots_module.Slot {
    const held: usize = pool.counts.connection_requests;
    assert((index + 1) * held <= pool.slots.len);
    return pool.slots[index * held ..][0..held];
}

pub fn set_destination(pool: anytype, values: *const Destination) void {
    pool.quiet = null;
    assert(values.addresses.len > 0);
    // RFC 9110 §4.3.1: the port is part of the origin, and a pool carries one origin's exchanges.
    assert(values.port == pool.values.port);
    const known = pool.values.alternative;
    pool.values = values.*;
    if (values.alternative == null) pool.values.alternative = known;
    pool.quic_address_index = 0;
    pool.tcp_address_index = 0;
    pool_links.retarget_unreported_opens(pool);
}

pub fn request(pool: anytype, message: *const Request, response: *Response) RequestError!RequestId {
    pool.quiet = null;
    assert(!pool.shut);
    try connection_module.check_request(message);
    // Decision 191: the websocket upgrade is h11's (RFC 6455 §4.1), and the pool chooses the
    // version of each exchange, so a pool that may speak h2 or h3 takes no such request.
    if (message.websocket and !protocols_module.h11_alone(pool.config.protocols)) return error.RequestUnsupported;
    const entry = free_entry(pool) orelse return error.Full;
    event_internal.clear(response);
    entry.* = .{ .stage = .waiting, .id = @enumFromInt(pool.next_id), .request = message, .response = response };
    pool.next_id += 1;
    pool_events.assign_waiting(pool);
    pool_events.unblock_sends(pool);
    return entry.id;
}

pub fn write_body(pool: anytype, id: RequestId, piece: []const u8, end: bool) pool_module.WriteBodyError!void {
    pool.quiet = null;
    // RFC 9110 §3.4: content belongs to a request message, so a piece needs an exchange the pool
    // holds.
    const entry = entry_of(pool, id) orelse return error.UnknownRequest;
    // Decision 153: only a streamed request's body goes in pieces.
    assert(entry.request.streamed.request);
    // RFC 9113 §6.9 and RFC 9000 §13.3: flow control may hold the piece back, and QUIC sends a
    // lost byte again by its offset, so the pool reads the piece until its `body_taken`.
    if (entry.piece_held) return error.PieceHeld;
    // RFC 9112 §7.1, RFC 9113 §8.1 and RFC 9114 §4.1: nothing follows the end of the content.
    if (entry.body_ended) return error.BodyEnded;
    // RFC 6455 §4.1: the client "MUST wait for a response from the server before sending any
    // further data", and the program checks that response before it writes a frame.
    if (entry.request.websocket and !entry.headers_reported) return error.TunnelNotOpen;
    // RFC 9113 §8.7: the pool refused the exchange unprocessed, so no more of it goes out.
    if (entry.stage == .ended) return error.BodyStopped;
    const handed = entry.handed_len + piece.len;
    // RFC 9110 §8.6: the bytes of a body are the length it states, no more and no fewer.
    if (entry.request.streamed.request_len) |stated| assert(handed <= stated and (!end or handed == stated));
    if (entry.stage == .carried) try pool_connection.write_body(pool, entry.carrier, entry.carried_id, piece, end);
    entry.piece = piece;
    entry.piece_end = end;
    entry.piece_held = true;
    entry.body_ended = end;
    entry.handed_len = handed;
    pool_events.unblock_sends(pool);
}

pub fn release_body(pool: anytype, id: RequestId) void {
    pool.quiet = null;
    const entry = entry_of(pool, id) orelse return;
    // Decision 153 ruling 7: a connection reported the piece, and the exchange waits for its
    // release before it ends, so a connection carries it. A release of no piece changes nothing.
    if (!entry.request.streamed.response or entry.stage != .carried) return;
    pool_connection.release_body(pool, entry.carrier, entry.carried_id);
    // Over h2 the connection then has a WINDOW_UPDATE to send (RFC 9113 §6.9).
    pool_events.unblock_sends(pool);
}

pub fn cancel(pool: anytype, id: RequestId, now_ns: u64) void {
    pool.quiet = null;
    const entry = entry_of(pool, id) orelse return;
    if (entry.stage == .carried) pool_connection.cancel(pool, entry.carrier, entry.carried_id, now_ns);
    entry.* = .{};
    pool_events.trim_entries(pool);
    pool_events.unblock_sends(pool);
}

pub fn receive(pool: anytype, input: Input, now_ns: u64) ReceiveResult {
    // Decision 125: a TCP connection's `send` comes in a call that hands it no bytes, once it read
    // what the program held for it, as a program sends once it drained `receive`.
    const sends = input != .stream or input.stream.bytes.len == 0;
    if (report(pool, now_ns, sends)) |reported| return .{ .consumed = 0, .event = reported };
    if (input != .none) pool.quiet = null;
    const fed = pool_events.feed(pool, input, now_ns);
    return .{ .consumed = fed.len, .event = fed.event };
}

pub fn send_datagram(pool: anytype, output: []u8, now_ns: u64) ?Sent {
    if (!pool.capacity.quic or pool.quic_link.state != .running) return null;
    return pool.quic.send(output, now_ns);
}

pub fn send_stream(pool: anytype, connection: ConnectionHandle, output: []u8, now_ns: u64) usize {
    const slot = pool_handle.resolve(pool, connection) orelse return 0;
    // The program sends datagrams through `send_datagram`, so the QUIC connection has no bytes
    // to send here.
    if (pool_handle.transport_of(pool, slot) != .tcp) return 0;
    const link = &pool.tcp_links[slot];
    if (link.state != .running) return 0;
    const tcp = &pool.tcp[slot];
    // Past its handshake, a connection that may write no byte now writes none. It then changes
    // nothing the pool reports, so `quiet` stays. During the handshake, `send` stages the
    // ClientHello itself.
    var written: usize = 0;
    if (tcp.phase == .handshake or tcp.should_send()) {
        pool.quiet = null;
        written = tcp.send(output, now_ns);
    }
    // Decision 125: a call that leaves space in `output` wrote everything the connection could, and
    // one that writes nothing into the least output finds the connection blocked.
    if (written < output.len) link.send_outstanding = false;
    if (written == 0 and output.len >= constants.limits.stream_output_len_min) link.send_blocked = true;
    return written;
}

pub fn has_unreported_end(pool: anytype) bool {
    // A send that ends an exchange drops the record first, so a quiet pool has none.
    if (pool.quiet != null) return false;
    if (pool.capacity.quic and pool.quic_link.state == .running) {
        if (has_unreported(&pool.quic)) return true;
    }
    for (pool.tcp, pool.tcp_links) |*connection, link| {
        if (link.state == .running and has_unreported(connection)) return true;
    }
    return false;
}

fn has_unreported(connection: anytype) bool {
    const slots = &connection.slots;
    if (slots.oldest_reportable() != null or slots.first_unreported(.body_taken_unreported) != null) return true;
    // The connection reported its end to the pool, which closes it in the next `receive`.
    if (connection.should_close()) return true;
    // An exchange whose piece the program holds ends after the release, and the connection after it.
    if (!slots.idle() or slots.count(.ended) > 0) return false;
    return connection.stopped and !connection.unreported_events.closed_reported;
}

pub fn holds_body(pool: anytype, connection: ConnectionHandle) bool {
    const slot = pool_handle.resolve(pool, connection) orelse return false;
    if (pool_handle.transport_of(pool, slot) != .tcp or pool.tcp_links[slot].state != .running) return false;
    return pool.tcp[slot].slots.holding_body();
}

pub fn deadline_ns(pool: anytype) ?u64 {
    var deadline: ?u64 = null;
    if (pool.capacity.quic and pool.quic_link.state == .running) deadline = pool.quic.deadline_ns();
    // Decisions 146, 204 and 206: the end of each h11 drop, of each TLS handshake's time and of each
    // read timeout.
    for (pool.tcp, pool.tcp_links) |*connection, link| {
        if (link.state != .running) continue;
        const until_ns = connection.deadline_ns() orelse continue;
        deadline = @min(deadline orelse until_ns, until_ns);
    }
    if (pool.offered.tcp and !pool.fallback and quic_phase(pool) == .handshake) {
        const fallback_at = pool.fallback_at_ns orelse return deadline;
        deadline = @min(deadline orelse fallback_at, fallback_at);
    }
    return deadline;
}

pub fn on_instant(pool: anytype, now_ns: u64) void {
    pool.quiet = null;
    if (pool.capacity.quic and pool.quic_link.state == .running) pool.quic.on_instant(now_ns);
    for (pool.tcp, pool.tcp_links) |*connection, link| {
        if (link.state == .running) connection.on_instant(now_ns);
    }
}

pub fn start_quic(pool: anytype, now_seconds: u64, now_ns: u64, resumption: ?tls.Resumption) StartError!void {
    pool.quiet = null;
    if (!pool.capacity.quic) @compileError("a pool with no QUIC never asks for QUIC, so it has no start_quic");
    // RFC 9001 §4: QUIC's keys come from a TLS handshake, so a pool offers QUIC only with TLS
    // values, whose context holds the program's source (decision 175).
    assert(pool.config.tls != null);
    const random = pool.config.tls.?.crypto.random;
    const link = &pool.quic_link;
    if (link.state != .opening) return;
    assert(!link.open_unreported);
    pool.quic_config.server_address = link.to;
    // Decision 120: the grease value, then the source ID, then the original destination ID, then
    // the session's draws, in the order the server's engine draws its own.
    var start: quic_connection.Start = undefined;
    // RFC 9114 §7.2.4.1, §8.1: h3's reserved setting and error codes come from this value.
    start.grease = random.int(u64);
    // RFC 9000 §7.2: the client chooses its Source Connection ID, and its first Destination
    // Connection ID is "an unpredictable value".
    random.bytes(&start.source_id);
    random.bytes(&start.original_destination_id);
    // The QUIC connection's slots follow those of the TCP connections.
    const exchanges: quic_streamed.Memory = .{ .slots = connection_slots(pool, pool.counts.tcp_connections), .streams = pool.streams };
    pool.quic.init(&pool.quic_config, pool.receive_pool.?, exchanges, start, now_seconds, now_ns, resumption) catch |failure| {
        // The attempt ended before it began: the model's FailHandshake, then Close.
        pool_links.close_unstarted(pool, pool_handle.quic_slot(pool));
        return failure;
    };
    link.state = .running;
    // Decision 117 as amended: under `.tcp`, QUIC opens once TCP failed, so no TCP opens beside it
    // after a delay.
    if (pool.config.protocols.prefer == .quic) pool.fallback_at_ns = now_ns + pool.config.fallback_delay_ns;
}

pub fn start_tcp(pool: anytype, connection: ConnectionHandle, now_seconds: u64, resumption: ?tls.Resumption) StartError!void {
    pool.quiet = null;
    const slot = pool_handle.resolve(pool, connection) orelse return;
    if (pool_handle.transport_of(pool, slot) != .tcp) return;
    const link = &pool.tcp_links[slot];
    if (link.state != .opening) return;
    assert(!link.open_unreported);
    link.tcp_connected = true;
    pool.tcp[slot].init(&pool.tcp_config, connection_slots(pool, slot), now_seconds, resumption, .{ .retrying = retrying(pool) }) catch |failure| {
        // The pool asks for TCP only while `versions` allows h11 or h2, so the TLS stack alone
        // refuses a start.
        assert(failure == error.TlsRefused);
        pool_links.close_unstarted(pool, slot);
        return failure;
    };
    link.state = .running;
}

pub fn transport_closed(pool: anytype, connection: ConnectionHandle) void {
    pool.quiet = null;
    // The program closed a transport whose `close` the pool had not reported, so that event is
    // not reported (decision 125).
    if (pool_handle.unreported_close_link(pool, connection)) |over| over.close_unreported = false;
    const slot = pool_handle.resolve(pool, connection) orelse return;
    const link = pool_handle.link(pool, slot);
    switch (link.state) {
        .none, .closed => {},
        .opening => pool_links.close_unstarted(pool, slot),
        .running => {
            link.gone = true;
            pool_connection.transport_closed(pool, slot);
        },
    }
}

pub fn transport_failed(pool: anytype, connection: ConnectionHandle) void {
    if (pool_handle.resolve(pool, connection)) |slot| {
        const running = pool_handle.link(pool, slot).state == .running;
        if (running and pool_handle.transport_of(pool, slot) == .tcp) connection_h11.end_cut_body(&pool.tcp[slot]);
    }
    transport_closed(pool, connection);
}

pub fn take_ticket(pool: anytype, connection: ConnectionHandle) ?tls.Ticket {
    const slot = pool_handle.resolve(pool, connection) orelse return null;
    if (pool_handle.link(pool, slot).state != .running) return null;
    return pool_connection.take_ticket(pool, slot);
}

pub fn phase(pool: anytype, slot: u32) Phase {
    const link = pool_handle.link(pool, slot);
    return switch (link.state) {
        .none => .none,
        .closed => .closed,
        .opening => if (link.abandoned) .failed else .handshake,
        .running => running_phase(pool, slot, link.*),
    };
}

fn running_phase(pool: anytype, slot: u32, link: Link) Phase {
    if (pool_connection.failed(pool, slot)) return .failed;
    if (pool_connection.draining(pool, slot)) return .draining;
    return if (link.won) .open else .handshake;
}

/// The QUIC slot's phase, or none in a pool with no QUIC.
fn quic_phase(pool: anytype) Phase {
    if (!pool.capacity.quic) return .none;
    return phase(pool, pool_handle.quic_slot(pool));
}

/// Whether an exchange that waits for the connection starting now went out on a connection that
/// failed. The connection then writes the first request alone (RFC 9112 §9.3.2).
fn retrying(pool: anytype) bool {
    for (pool_events.used_entries(pool)) |*entry| {
        if (entry.stage == .waiting and entry.after_failure) return true;
    }
    return false;
}

/// The first event the pool has not reported, after it has read the unreported events of its
/// connections and chosen what to open, or null.
fn report(pool: anytype, now_ns: u64, sends: bool) ?Event {
    if (still_quiet(pool, now_ns)) return null;
    check_fallback(pool, now_ns);
    // Bounded: each pass reads a connection's event, or plans and stops. Each connection reports
    // at most `pool_events_per_poll_max / 2` events in one call.
    const passes = @as(usize, pool_handle.slots_count(pool)) * constants.limits.pool_events_per_poll_max + 1;
    for (0..passes) |_| {
        pool_events.plan(pool, now_ns);
        if (pool_events.next_unreported_event(pool)) |unreported| return unreported;
        if (pool_events.poll(pool, now_ns)) |read| {
            if (read.event) |reported| return reported;
            continue;
        }
        return last_pass(pool, now_ns, sends);
    }
    unreachable;
}

/// Whether the last `receive` had no input and reported nothing, and since then no call changed
/// the pool and no deadline passed. The steps of `report` then change nothing again, and each
/// connection has read all it could.
fn still_quiet(pool: anytype, now_ns: u64) bool {
    const last = pool.quiet orelse return false;
    // The program's `now_ns` never goes back (docs/usage.md).
    assert(now_ns >= last.now_ns);
    return now_ns < last.until_ns;
}

/// The end of a pass in which no connection reported an event: a `send` the pool has to report, or
/// null. Each step of `plan` either shows in the rest of its pass or gives an event to report, so a
/// pass that reports nothing keeps the call as `quiet`. `receive` drops the record when the call
/// had input. With a running QUIC connection the pool keeps no record, and each `receive` reads the
/// connections again, as before the record existed: design §8 step 103 measured TCP alone.
fn last_pass(pool: anytype, now_ns: u64, sends: bool) ?Event {
    if (sends) {
        if (pool_events.next_send_event(pool)) |send| return send;
    }
    const quic_running = pool.capacity.quic and pool.quic_link.state == .running;
    if (!quic_running) pool.quiet = .{ .now_ns = now_ns, .until_ns = quiet_until(pool, now_ns) };
    return null;
}

/// The instant from which a `receive` after one that reported nothing at `now_ns` reads the
/// connections again. No deadline ends the record, because `on_instant` drops it. An exchange
/// that waits may open a connection once an Alt-Svc alternative goes stale (RFC 7838 §2.2), so
/// with one the next instant reads them again.
fn quiet_until(pool: anytype, now_ns: u64) u64 {
    if (pool_events.any_waiting(pool)) return now_ns + 1;
    return std.math.maxInt(u64);
}

/// The fallback delay passed while QUIC's handshake runs, and TCP may open beside it.
fn check_fallback(pool: anytype, now_ns: u64) void {
    const fallback_at = pool.fallback_at_ns orelse return;
    if (pool.fallback or quic_phase(pool) != .handshake) return;
    if (now_ns >= fallback_at) pool.fallback = true;
}

/// The first free entry, which moves `entries_used_end` up when it is the one at
/// `entries_used_end`, or null when every entry holds an exchange.
fn free_entry(pool: anytype) ?*Entry {
    for (pool_events.used_entries(pool)) |*entry| {
        if (entry.stage == .free) return entry;
    }
    if (pool.entries_used_end == pool.entries.len) return null;
    const entry = &pool.entries[pool.entries_used_end];
    assert(entry.stage == .free);
    pool.entries_used_end += 1;
    return entry;
}

fn entry_of(pool: anytype, id: RequestId) ?*Entry {
    for (pool_events.used_entries(pool)) |*entry| {
        if (entry.stage != .free and entry.id == id) return entry;
    }
    return null;
}
