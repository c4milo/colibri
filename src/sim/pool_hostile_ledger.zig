//! What the driver of the pool hostile check (`pool_hostile_world.zig`) holds of each exchange
//! and of each server, what it counts, and what it calls a violation. A program holds the same
//! of its own pool: the memory of each request and response, and the socket of each connection.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");

const limits = sim.constants.pool_hostile;

/// The byte after each space, and the byte of each space of an exchange that ended. No call
/// writes either.
pub const guard_byte: u8 = 0xa5;

pub const Violation = error{
    /// `init` refused a configuration the check gives.
    PoolRefused,
    /// `receive` consumed more bytes than it was given.
    ConsumedPastInput,
    /// A call wrote past the space it was given, or reported more bytes than the space holds.
    WrittenPastBuffer,
    /// The pool wrote the response of an exchange after its `finished` event or its cancel.
    WrittenAfterEnding,
    /// An event names a connection the program does not hold: one that never opened, or one
    /// whose `close` came, or that the program reported closed.
    EventUnknownConnection,
    /// An event names an exchange that the program does not hold: one that never started, or
    /// one whose `finished` came, or that the program cancelled.
    EventUnknownExchange,
    /// An `open` names a slot past the configuration's, a slot that holds a connection, a
    /// handle the pool gave before, or another port or transport.
    OpenWrong,
    /// A `connected` came twice for one connection, or names another protocol.
    ConnectedWrong,
    /// A `ticket` came in cleartext.
    TicketUnexpected,
    /// A `body_taken` came with no request piece held.
    BodyTakenUnexpected,
    /// A `headers` came twice, or for a response that is not streamed.
    HeadersUnexpected,
    /// A `body` came before `headers`, with a piece held, for a response that is not streamed,
    /// or with a length past the space or of 0.
    BodyUnexpected,
    /// A `finished` names other memory than the exchange's, a result of `pending`, a streamed
    /// piece still held, or more request bytes than the program handed.
    FinishedWrong,
    /// A `closed` came before `shutdown`, twice, with an exchange live or with a socket held.
    ClosedUnexpected,
    /// An event came after `closed`.
    EventAfterClosed,
    /// More calls with no input reported an event than `receive_events_without_input_max`.
    EventsUnbounded,
    /// A call returned another value than its documentation states.
    ResultWrong,
    /// In an honest seed an exchange ended another way than with its response.
    HonestExchangeFailed,
    /// In an honest seed a response differs from what its server wrote.
    HonestResponseWrong,
    /// In an honest seed a connection ended that no one closed.
    HonestConnectionEnded,
};

/// What a run counts, which the census sums.
pub const Counts = struct {
    lives: u64 = 0,
    closed: u64 = 0,
    opens: u64 = 0,
    recycled: u64 = 0,
    connects_refused: u64 = 0,
    connected: u64 = 0,
    closes: u64 = 0,
    cut: u64 = 0,
    requests: u64 = 0,
    requests_full: u64 = 0,
    requests_refused: u64 = 0,
    pieces: u64 = 0,
    pieces_taken: u64 = 0,
    headers: u64 = 0,
    bodies: u64 = 0,
    finished: u64 = 0,
    responses: u64 = 0,
    failures: u64 = 0,
    cancelled: u64 = 0,
    sends: u64 = 0,
    bytes_out: u64 = 0,
    bytes_in: u64 = 0,
    replies: u64 = 0,
    false_values: u64 = 0,
    calls: u64 = 0,
    calls_refused: u64 = 0,
    stale_calls: u64 = 0,
    shutdowns: u64 = 0,
    upgrades: u64 = 0,
    tunnels: u64 = 0,
    tunnel_waits: u64 = 0,
    tunnel_pieces: u64 = 0,
    tunnel_writes: u64 = 0,
    tunnel_bodies: u64 = 0,
    tunnels_ended: u64 = 0,
    /// The times that `ConnectionPool.holds_body` said that the program holds a piece.
    pieces_held: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// What an honest server wrote for an exchange, which its `finished` event must report.
pub const Expected = struct {
    status: u16,
    len: u32,
    interims: u32,
};

/// One exchange's memory, which the program placed (decision 124), and what the program knows
/// of it.
pub const Exchange = struct {
    /// From `request` until the `finished` event or `cancel`.
    live: bool,
    id: client.RequestId,
    request: client.Request,
    response: client.Response,
    body: [limits.body_space_large + limits.guard_len]u8,
    headers: [limits.lines_space_large + limits.guard_len]u8,
    trailers: [limits.lines_space_large + limits.guard_len]u8,
    body_space: usize,
    headers_space: usize,
    trailers_space: usize,
    /// The bytes of the request body the program handed, whole or in pieces.
    handed: u64,
    /// The program holds a request piece the pool reads, and it handed the last one.
    piece_held: bool,
    pieces_ended: bool,
    /// The `headers` event of a streamed response came, the program holds a piece of it, and
    /// the bytes of the pieces before.
    headers_seen: bool,
    body_held: bool,
    received: u64,
    expected: ?Expected,

    /// Whether the exchange asked the websocket upgrade and its server answered 101, so its
    /// two bodies are a tunnel's bytes (`Request.websocket`).
    pub fn tunnel(exchange: *const Exchange) bool {
        return exchange.request.websocket and exchange.response.status == .switching_protocols;
    }

    /// Sets every field, for a run that reads nothing of the run before it.
    pub fn clear(exchange: *Exchange) void {
        exchange.live = false;
        exchange.id = @enumFromInt(0);
        exchange.request = .{ .method = "", .path = "" };
        exchange.body_space = 0;
        exchange.headers_space = 0;
        exchange.trailers_space = 0;
        exchange.handed = 0;
        exchange.piece_held = false;
        exchange.pieces_ended = false;
        exchange.headers_seen = false;
        exchange.body_held = false;
        exchange.received = 0;
        exchange.expected = null;
        exchange.retire();
    }

    /// The exchange ended: the program fills its response's spaces, which the pool writes no
    /// more, so `untouched` finds a later write.
    pub fn retire(exchange: *Exchange) void {
        exchange.live = false;
        exchange.response = .{};
        exchange.body = @splat(guard_byte);
        exchange.headers = @splat(guard_byte);
        exchange.trailers = @splat(guard_byte);
    }

    /// Whether the pool wrote nothing of the response since `retire`.
    pub fn untouched(exchange: *const Exchange) bool {
        assert(!exchange.live);
        const response = &exchange.response;
        if (response.result != .pending or response.body_len != 0 or response.body_sent != 0) return false;
        if (response.interims != 0 or response.headers.len != 0 or response.trailers.len != 0) return false;
        return all_guard(&exchange.body) and all_guard(&exchange.headers) and all_guard(&exchange.trailers);
    }

    /// Whether the bytes after each space hold what the program wrote there.
    pub fn guards_whole(exchange: *const Exchange) bool {
        if (!all_guard(exchange.body[exchange.body_space..])) return false;
        if (!all_guard(exchange.headers[exchange.headers_space..])) return false;
        return all_guard(exchange.trailers[exchange.trailers_space..]);
    }
};

pub fn all_guard(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, guard_byte);
}

/// One response an h2 server writes in several steps.
pub const Reply = struct {
    open: bool = false,
    stream_id: u32 = 0,
    /// The bytes of content the server still writes, and the bytes it wrote.
    rest: u32 = 0,
    written: u32 = 0,
    trailers: bool = false,
};

/// One server, and the socket the program holds to it. The pool's TCP slot of the same index
/// holds the connection.
pub const Server = struct {
    socket: Socket,
    handle: client.ConnectionHandle,
    /// The `connected` event came.
    connected: bool,
    /// The server reads the bytes the pool writes: the program calls `send_stream` for it.
    reads: bool,
    /// The bytes the server wrote that the pool has not consumed, and how many of them the
    /// program offered the pool, which it offers again (`ConnectionPool.release_body`).
    wire: [limits.wire_len]u8,
    wire_len: usize,
    offered_len: usize,
    /// h2: the server wrote its SETTINGS.
    greeted: bool,
    /// h11: the connection's own id of the last request the server answered. h2: the last
    /// stream it began to answer.
    answered: u64,
    replies: [limits.replies_max]Reply,
    /// h2: the bytes of DATA an honest server may still write.
    data_budget: u32,
    /// h11: the server answered an upgrade with a 101, so each byte it writes after it is the
    /// tunnel's (RFC 6455 §4.1). The exchange that asked, and the bytes of the tunnel so far.
    tunnel: bool,
    tunnel_id: client.RequestId,
    tunnel_written: u64,

    pub const Socket = enum {
        none,
        /// The pool asked for it with `open`, and the program has not started its connection.
        asked,
        open,
    };

    pub fn reset(server: *Server) void {
        server.socket = .none;
        server.handle = .{ .slot = 0, .generation = 0 };
        server.connected = false;
        server.reads = true;
        server.wire_len = 0;
        server.offered_len = 0;
        server.greeted = false;
        server.answered = 0;
        server.replies = @splat(.{});
        server.data_budget = limits.data_budget;
        server.tunnel = false;
        server.tunnel_id = @enumFromInt(0);
        server.tunnel_written = 0;
    }

    /// The space left for the bytes the server writes.
    pub fn free(server: *Server) []u8 {
        return server.wire[server.wire_len..];
    }

    /// Drops the first `len` bytes of the wire, which the pool consumed.
    pub fn consume(server: *Server, len: usize) void {
        assert(len <= server.wire_len);
        const rest = server.wire_len - len;
        @memmove(server.wire[0..rest], server.wire[len..server.wire_len]);
        server.wire_len = rest;
        server.offered_len -|= len;
    }
};
