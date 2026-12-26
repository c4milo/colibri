//! What the pool hostile check requires of each event `ConnectionPool.receive` reports
//! (`pool_hostile_world.zig`). The driver holds a ledger of the connections it was asked to open
//! and of the exchanges it started, as a program does. An event must name one the ledger holds,
//! in the order the pool's documentation gives, and must leave each space and each guard as the
//! documentation says. In an honest seed a `finished` event must also report what the
//! exchange's server wrote. The checks of an exchange's events take their driver as `anytype`, so
//! the pool secure hostile check (`pool_secure_hostile_events.zig`) makes them too.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const pool_hostile_world = @import("pool_hostile_world.zig");

const limits = sim.constants.pool_hostile;
const World = pool_hostile_world.World;
const Violation = pool_hostile_world.Violation;
const Exchange = pool_hostile_world.Exchange;

const tag_event: u8 = 0xe0;
const tag_result: u8 = 0xe1;
const tag_value: u8 = 0xe2;

/// The status codes of an interim response (RFC 9110 §15.2). Each other code of a response is
/// a final one. RFC 9110 §15: a client processes a code outside 100 to 599 as a 5xx, so the
/// client gives the program such a code, 000 to 099 included, as a final status (decision 158
/// ruling 17).
const status_interim_first: u16 = 100;
const status_interim_last: u16 = 199;

/// Whether `status` is the status of a final response.
fn status_final(status: client.Status) bool {
    const code = @intFromEnum(status);
    return code < status_interim_first or code > status_interim_last;
}

/// Whether the exchange's status is the one its response ends the head with: a final status,
/// or the 101 that answers a websocket upgrade (RFC 6455 §4.2.2, `Request.websocket`).
fn head_ended(exchange: *const Exchange) bool {
    return exchange.tunnel() or status_final(exchange.response.status);
}

pub fn on_event(world: *World, reported: *const client.Event) Violation!void {
    if (world.closed) return error.EventAfterClosed;
    world.fold(tag_event, @intFromEnum(std.meta.activeTag(reported.*)));
    switch (reported.*) {
        .open => |open| try on_open(world, &open),
        .send => |handle| try on_send(world, handle),
        .close => |handle| try on_close(world, handle),
        .connected => |connected| try on_connected(world, connected),
        // The pool runs in cleartext, and no server issues a ticket there.
        .ticket => return error.TicketUnexpected,
        .body_taken => |id| try on_body_taken(world, id),
        .headers => |id| try on_headers(world, id),
        .body => |piece| try on_body(world, piece),
        .finished => |finished| try on_finished(world, &finished),
        .closed => try on_closed(world),
    }
}

/// `Event.open`: a slot of the configuration that holds no connection, with a handle the pool
/// never gave in this life, over TCP, to one of the program's addresses at the origin's port.
fn on_open(world: *World, open: *const client.Open) Violation!void {
    const slot = open.connection.slot;
    if (slot >= world.config.tcp_connections) return error.OpenWrong;
    const server = &world.servers[slot];
    if (server.socket != .none or world.handle_ended(open.connection)) return error.OpenWrong;
    if (open.transport != .tcp or open.to.port != limits.port) return error.OpenWrong;
    if (!address_given(world, &open.to)) return error.OpenWrong;
    server.reset();
    server.socket = .asked;
    server.handle = open.connection;
    server.reads = !world.one_in(limits.never_reads_one_in) or world.honest();
    world.counts.opens += 1;
    world.counts.recycled += @intFromBool(world.slot_used[slot]);
    world.slot_used[slot] = true;
    world.fold(tag_value, @as(u64, @bitCast(open.connection)));
}

fn address_given(world: *const World, to: *const client.Address) bool {
    for (&world.addresses) |*address| {
        if (address.same_host(to)) return true;
    }
    return false;
}

/// `Event.send`: a connection the program holds.
fn on_send(world: *World, handle: client.ConnectionHandle) Violation!void {
    if (world.server_of(handle) == null) return error.EventUnknownConnection;
    world.fold(tag_value, @as(u64, @bitCast(handle)));
}

/// `Event.close`: a connection the program holds, which it then holds no more.
fn on_close(world: *World, handle: client.ConnectionHandle) Violation!void {
    const server = world.server_of(handle) orelse return error.EventUnknownConnection;
    // An honest server closes nothing, so a pool closes a connection only once it was shut
    // down, or the program cancelled an exchange over h11 (`ConnectionPool.cancel`), or the
    // connection carried a tunnel, which ends with it (`Request.websocket`).
    if (world.honest() and !world.shut_down and !world.cancel_cut and !server.tunnel) return error.HonestConnectionEnded;
    world.drop_server(server);
    world.counts.closes += 1;
    world.fold(tag_value, @as(u64, @bitCast(handle)));
}

/// `Event.connected`: once for a connection, with the protocol the life speaks in cleartext.
fn on_connected(world: *World, connected: client.Connected) Violation!void {
    const server = world.server_of(connected.connection) orelse return error.EventUnknownConnection;
    if (server.socket != .open or server.connected) return error.ConnectedWrong;
    if (connected.protocol != world.protocol) return error.ConnectedWrong;
    server.connected = true;
    world.counts.connected += 1;
}

/// `Event.body_taken`: the pool reads the piece the program handed no more.
pub fn on_body_taken(world: anytype, id: client.RequestId) Violation!void {
    const exchange = world.exchange_of(id) orelse return error.EventUnknownExchange;
    if (!exchange.piece_held) return error.BodyTakenUnexpected;
    exchange.piece_held = false;
    world.counts.pieces_taken += 1;
}

/// `Event.headers`: once, for a streamed response, with its final status.
pub fn on_headers(world: anytype, id: client.RequestId) Violation!void {
    const exchange = world.exchange_of(id) orelse return error.EventUnknownExchange;
    if (!exchange.request.streamed.response or exchange.headers_seen) return error.HeadersUnexpected;
    if (!head_ended(exchange)) return error.HeadersUnexpected;
    try spaces_kept(exchange);
    if (exchange.expected) |expected| {
        if (@intFromEnum(exchange.response.status) != expected.status) return error.HonestResponseWrong;
    }
    exchange.headers_seen = true;
    world.counts.headers += 1;
    world.counts.tunnels += @intFromBool(exchange.tunnel());
}

/// `Event.body`: a piece of a streamed response, after its `headers`, with no other piece held.
pub fn on_body(world: anytype, piece: client.Event.Piece) Violation!void {
    const exchange = world.exchange_of(piece.id) orelse return error.EventUnknownExchange;
    if (!exchange.request.streamed.response or !exchange.headers_seen) return error.BodyUnexpected;
    if (exchange.body_held or piece.len == 0) return error.BodyUnexpected;
    if (piece.len > exchange.body_space or exchange.response.body_len != piece.len) return error.WrittenPastBuffer;
    try spaces_kept(exchange);
    if (exchange.expected != null and !content_matches(exchange.body[0..piece.len], exchange.received)) return error.HonestResponseWrong;
    exchange.body_held = true;
    exchange.received += piece.len;
    world.counts.bodies += 1;
    world.counts.tunnel_bodies += @intFromBool(exchange.tunnel());
    world.fold(tag_value, piece.len);
}

/// Whether `bytes` is the content's pattern from byte `offset` of the content.
fn content_matches(bytes: []const u8, offset: u64) bool {
    for (bytes, 0..) |byte, index| {
        if (byte != (offset + index) % limits.pattern_modulus) return false;
    }
    return true;
}

/// No length passes its space, and the bytes after each space are the program's.
fn spaces_kept(exchange: *const Exchange) Violation!void {
    const response = &exchange.response;
    if (response.body_len > exchange.body_space) return error.WrittenPastBuffer;
    if (response.headers.len > exchange.headers_space or response.trailers.len > exchange.trailers_space) return error.WrittenPastBuffer;
    if (!exchange.guards_whole()) return error.WrittenPastBuffer;
}

/// `Event.finished`: once for an exchange, with the memory the program placed and a result.
pub fn on_finished(world: anytype, finished: *const client.Finished) Violation!void {
    const exchange = world.exchange_of(finished.id) orelse return error.EventUnknownExchange;
    if (finished.request != &exchange.request or finished.response != &exchange.response) return error.FinishedWrong;
    const response = &exchange.response;
    if (response.result == .pending or response.body_sent > exchange.handed) return error.FinishedWrong;
    try spaces_kept(exchange);
    if (response.result == .response) try finished_response(exchange);
    if (world.honest()) try finished_honest(world, exchange);
    world.counts.finished += 1;
    world.counts.tunnels_ended += @intFromBool(response.result == .response and exchange.tunnel());
    world.counts.responses += @intFromBool(response.result == .response);
    world.counts.failures += @intFromBool(response.result != .response);
    world.fold(tag_result, @intFromEnum(response.result));
    world.fold(tag_value, response.body_len);
    world.end_exchange(exchange);
}

/// A response that arrived whole: a final status, each streamed piece released, and field
/// lines the program can walk.
fn finished_response(exchange: *const Exchange) Violation!void {
    const response = &exchange.response;
    if (!head_ended(exchange)) return error.FinishedWrong;
    if (exchange.request.streamed.response) {
        if (exchange.body_held or response.body_len != 0 or !exchange.headers_seen) return error.FinishedWrong;
    }
    try walk(response.headers.iterator(), response.headers.len);
    try walk(response.trailers.iterator(), response.trailers.len);
}

/// Each line lies in the section's bytes, and the lines end.
fn walk(iterator: client.Headers.Iterator, len: usize) Violation!void {
    var each = iterator;
    var lines: usize = 0;
    while (each.next()) |line| {
        lines += 1;
        if (line.name.len == 0 or lines > len) return error.FinishedWrong;
    }
}

/// An honest server answered the exchange, so it ends with the response the server wrote. The
/// one exception is an exchange that shares an h11 connection with one the program cancelled.
fn finished_honest(world: anytype, exchange: *const Exchange) Violation!void {
    const response = &exchange.response;
    if (response.result != .response) {
        // Only a cancel in a life that speaks h11 sets `cancel_cut`.
        if (world.cancel_cut) return;
        return error.HonestExchangeFailed;
    }
    const expected = exchange.expected orelse return error.HonestResponseWrong;
    if (@intFromEnum(response.status) != expected.status or response.interims != expected.interims) return error.HonestResponseWrong;
    if (exchange.tunnel()) return finished_tunnel(exchange, expected.len);
    if (exchange.request.streamed.response) {
        if (exchange.received != expected.len) return error.HonestResponseWrong;
        return;
    }
    if (response.body_len != expected.len) return error.HonestResponseWrong;
    if (!content_matches(response.body[0..response.body_len], 0)) return error.HonestResponseWrong;
    if (response.body_sent != exchange.handed) return error.HonestResponseWrong;
}

/// An honest server closes no tunnel, so only the program's last piece ends one whole, after
/// each piece before it went out. The pool reads no byte the server wrote after that
/// (`Request.websocket`), so the pieces hold at most what the server wrote.
fn finished_tunnel(exchange: *const Exchange, written: u32) Violation!void {
    if (!exchange.pieces_ended or exchange.response.body_sent != exchange.handed) return error.HonestResponseWrong;
    if (exchange.received > written) return error.HonestResponseWrong;
}

/// `Event.closed`: once, after `shutdown`, with each exchange ended and each socket closed.
fn on_closed(world: *World) Violation!void {
    if (!world.shut_down or world.live_count() != 0 or world.holding() != 0) return error.ClosedUnexpected;
    world.closed = true;
    world.ending_steps = 0;
    world.counts.closed += 1;
}
