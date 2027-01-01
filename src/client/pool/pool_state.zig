//! What a pool holds of its own (decision 125): its table of exchanges, a link for each
//! connection slot, the counts set at run time, and where the memory `init` takes holds each of
//! them. Split out of `pool.zig` for length; the module's root exports none of it.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const connection_module = @import("../connection/connection.zig");
const slots_module = @import("../slots.zig");
const quic_streamed = @import("../quic/quic_connection_streamed.zig");
const quic = @import("quic");

const RequestId = event.RequestId;
const Request = event.Request;
const Response = event.Response;
const Address = quic.PeerAddress;
const Slot = slots_module.Slot;
const RequestStream = quic_streamed.RequestStream;

/// Where an exchange is, at the pool.
pub const Stage = enum {
    free,
    /// The pool holds it until a connection with space takes it.
    waiting,
    /// A connection holds it, by `carried_id`.
    carried,
    /// It ended at the pool, refused, and its `finished` event is unreported.
    ended,
};

pub const Entry = struct {
    stage: Stage = .free,
    id: RequestId = @enumFromInt(0),
    /// The request the program placed, and its response (decision 124).
    request: *const Request = undefined,
    response: *Response = undefined,
    /// The slot of the connection that carries it (decision 125).
    carrier: u32 = 0,
    carried_id: RequestId = @enumFromInt(0),
    /// Times it moved to another connection.
    moves: u8 = 0,
    /// The pool sent it again after a connection closed before any of its response arrived
    /// (decision 124), so a server may have processed it.
    resent: bool = false,
    /// It waits to go out again because its connection failed, and not because the server closed
    /// that connection in its last complete response, so h11 writes it alone (RFC 9112 §9.3.2).
    after_failure: bool = false,
    /// A streamed request's piece, which the program keeps until its `body_taken` event, and
    /// whether it ends the body (decision 153). The pool hands it to each connection that carries
    /// the exchange, until it is taken.
    piece: []const u8 = "",
    piece_end: bool = false,
    piece_held: bool = false,
    /// A piece ended the body, a `body_taken` event went out, and the bytes of the pieces handed.
    /// After the first take the pool holds no copy of the request, so it never sends it again
    /// (decision 153 ruling 3).
    body_ended: bool = false,
    taken_any: bool = false,
    handed_len: u64 = 0,
    /// The `headers` event of the exchange's streamed response went out, so the program has some
    /// of the response, and the exchange never moves (decision 153 ruling 7).
    headers_reported: bool = false,
};

/// One slot's connection, as the pool tracks it.
pub const Link = struct {
    state: State = .none,
    /// Connections this slot opened.
    opens: u64 = 0,
    /// The generation of the slot's current connection, which its handle carries, and the
    /// generation of the connection whose `close` is unreported (decision 125).
    generation: u32 = 0,
    close_generation: u32 = 0,
    /// The slot opened in this attempt, as spec/tla/client_exchanges's `tried` names it. An
    /// attempt ends when an exchange leaves the wait, or when the pool gives up on every waiting
    /// one.
    tried: bool = false,
    /// A `send` event went out for the connection, and no `send_stream` wrote all it could yet.
    send_outstanding: bool = false,
    /// A `send_stream` wrote nothing: what the connection holds waits for the peer or for space,
    /// so no `send` goes out until the connection reads bytes or the program makes a call.
    send_blocked: bool = false,
    /// Where the current connection goes.
    to: Address = .{},
    /// The `open` event of the current connection is unreported.
    open_unreported: bool = false,
    /// The `close` event is unreported: of the current connection once it is over, or of the one
    /// before it when the pass that closed that one opened this one. It goes out before the `open`.
    close_unreported: bool = false,
    /// The connection reported `connected` and took exchanges when it did.
    won: bool = false,
    /// The program called `start_tcp`, so the connect of the current connection succeeded.
    tcp_connected: bool = false,
    /// The client abandoned the connection before it was started.
    abandoned: bool = false,
    /// The connection reported `closed`.
    reported_closed: bool = false,
    /// The caller's transport closed on its own, so the pool reports no `close` event.
    gone: bool = false,

    pub const State = enum {
        none,
        /// The `open` event went out or is unreported, and the connection is not started.
        opening,
        /// The connection's memory holds it.
        running,
        closed,
    };
};

/// A `receive` with no input that reported nothing.
pub const Quiet = struct {
    now_ns: u64,
    /// The instant from which a later `receive` reads the connections again.
    until_ns: u64,
};

/// What a pool holds, set at run time (decision 125, decision 35 as amended). `memory_bytes`
/// gives the bytes the counts need, and `init` takes them from the caller.
pub const Counts = struct {
    /// TCP connections the pool holds at most: from 1 to `constants.limits.pool_tcp_connections_max`.
    tcp_connections: u16 = 1,
    /// Requests the pool holds at once, each until its `finished` event: from 1 to `constants.limits.pool_requests_max`.
    requests: u16 = constants.limits.requests_max,
    /// Requests one connection holds at once (decision 186): from 1 to
    /// `constants.limits.connection_requests_max`.
    connection_requests: u16 = constants.limits.requests_max,

    /// Whether each count is inside its limits. A count outside them is a programmer error.
    pub fn valid(counts: Counts) bool {
        if (counts.tcp_connections == 0 or counts.tcp_connections > constants.limits.pool_tcp_connections_max) return false;
        if (counts.connection_requests == 0 or counts.connection_requests > constants.limits.connection_requests_max) return false;
        return counts.requests > 0 and counts.requests <= constants.limits.pool_requests_max;
    }
};

/// The alignment of the memory a pool's `init` takes: that of a TCP connection, of a link, of an
/// entry, of a slot and of a request stream. Each pool type names it `memory_alignment`.
pub const memory_alignment: usize = @max(
    @max(@alignOf(connection_module.Connection), @max(@alignOf(Link), @alignOf(Entry))),
    @max(@alignOf(Slot), @alignOf(RequestStream)),
);

/// Where a pool places what it counts in the memory `init` takes: its TCP connections first, then
/// a link for each, then its table of exchanges, then the slots of each connection, and last the
/// request streams of its QUIC connection (decision 186).
pub const Layout = struct {
    tcp_len: usize,
    links_offset: usize,
    entries_offset: usize,
    /// `connection_requests` slots for each TCP connection, then as many for the QUIC connection
    /// of a pool that holds one.
    slots_offset: usize,
    /// `connection_requests` request streams, in a pool that holds QUIC.
    streams_offset: usize,
    len: usize,

    pub fn init(counts: Counts, holds_quic: bool) Layout {
        // Each part's size keeps the part after it aligned.
        comptime assert(@sizeOf(connection_module.Connection) % @alignOf(Link) == 0);
        comptime assert(@sizeOf(Link) % @alignOf(Entry) == 0);
        assert(counts.valid());
        const tcp_count: usize = counts.tcp_connections;
        const tcp_len = tcp_count * @sizeOf(connection_module.Connection);
        const entries_offset = tcp_len + tcp_count * @sizeOf(Link);
        const table_end = entries_offset + @as(usize, counts.requests) * @sizeOf(Entry);
        assert(table_end > entries_offset and entries_offset > tcp_len);
        const held: usize = counts.connection_requests;
        const slots_offset = std.mem.alignForward(usize, table_end, @alignOf(Slot));
        const slots_last = slots_offset + (tcp_count + @intFromBool(holds_quic)) * held * @sizeOf(Slot);
        const streams_offset = std.mem.alignForward(usize, slots_last, @alignOf(RequestStream));
        const len = streams_offset + @as(usize, @intFromBool(holds_quic)) * held * @sizeOf(RequestStream);
        assert(slots_last > slots_offset and len >= streams_offset);
        return .{
            .tcp_len = tcp_len,
            .links_offset = tcp_len,
            .entries_offset = entries_offset,
            .slots_offset = slots_offset,
            .streams_offset = streams_offset,
            .len = len,
        };
    }

    /// Where the slots end: their bytes are `[slots_offset, slots_end)`.
    pub fn slots_end(layout: Layout, counts: Counts, holds_quic: bool) usize {
        const count = (@as(usize, counts.tcp_connections) + @intFromBool(holds_quic)) * counts.connection_requests;
        const end = layout.slots_offset + count * @sizeOf(Slot);
        assert(end <= layout.streams_offset);
        return end;
    }

    /// Where the table of exchanges ends: its bytes are `[entries_offset, entries_end)`.
    pub fn entries_end(layout: Layout, counts: Counts) usize {
        const end = layout.entries_offset + @as(usize, counts.requests) * @sizeOf(Entry);
        assert(end <= layout.slots_offset);
        return end;
    }
};

/// The most `receive` calls in a row that report an event and take no byte, for a pool of
/// `counts` that holds QUIC or not: `constants.limits.exchange_events_max` for each exchange, one
/// `closed`, and `constants.limits.transport_events_max` for each transport.
pub fn events_without_input_max(counts: Counts, holds_quic: bool) usize {
    assert(counts.valid());
    const transports = @as(usize, counts.tcp_connections) + @intFromBool(holds_quic);
    const exchanges = @as(usize, counts.requests) * constants.limits.exchange_events_max;
    return exchanges + transports * constants.limits.transport_events_max + 1;
}
