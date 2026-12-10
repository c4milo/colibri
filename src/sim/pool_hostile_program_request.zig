//! The requests of the pool hostile check's program (`pool_hostile_program.zig`): `request`
//! with each shape a program gives it, and `write_body` with the pieces of a streamed request.
//!
//! The program keeps the contract of each call. It streams a request body only through
//! `write_body`, it hands no more bytes than the length it stated and ends the body only at
//! that length (`Streamed.request_len`), and it makes no request after `shutdown`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const pool_hostile_world = @import("pool_hostile_world.zig");

const limits = sim.constants.pool_hostile;
const World = pool_hostile_world.World;
const Violation = pool_hostile_world.Violation;
const Exchange = pool_hostile_world.Exchange;
const Header = client.Header;

const tag_request: u8 = 0xc0;
const tag_piece: u8 = 0xc1;

/// What a request names, and the error `request` returns for it, if any.
const Shape = struct {
    method: []const u8,
    path: []const u8 = "/a?b=c",
    headers: []const Header = &.{},
    trailers: []const Header = &.{},
    /// The request has content (RFC 9110 §9.3).
    content: bool = false,
    refusal: ?client.RequestError = null,
};

const header_lines = [_]Header{.{ .name = "x-b", .value = "2" }};
const trailer_lines = [_]Header{.{ .name = "x-r", .value = "1" }};

/// The requests an honest program makes.
const shapes = [_]Shape{
    .{ .method = "GET" },
    .{ .method = "GET", .headers = &header_lines },
    .{ .method = "DELETE", .path = "/" },
    .{ .method = "POST", .content = true },
    .{ .method = "POST", .content = true, .headers = &header_lines },
    .{ .method = "PUT", .content = true, .trailers = &trailer_lines },
};

/// The requests `request` refuses (`connection_request.check_request`), and three that no
/// protocol sends: a method that is no token, and a field name and a field value RFC 9110 §5
/// does not allow.
const shapes_false = [_]Shape{
    .{ .method = "", .refusal = error.RequestUnsupported },
    .{ .method = "GET", .path = "", .refusal = error.RequestUnsupported },
    .{ .method = "CONNECT", .refusal = error.RequestUnsupported },
    .{ .method = "GET", .headers = &.{.{ .name = "Host", .value = "a" }}, .refusal = error.FieldReserved },
    .{ .method = "POST", .headers = &.{.{ .name = "content-length", .value = "1" }}, .refusal = error.FieldReserved },
    .{ .method = "GET", .headers = &.{.{ .name = "connection", .value = "close" }}, .refusal = error.FieldReserved },
    .{ .method = "POST", .trailers = &.{.{ .name = "content-length", .value = "1" }}, .refusal = error.InvalidTrailer },
    .{ .method = "POST", .trailers = &.{.{ .name = "X-Upper", .value = "1" }}, .refusal = error.InvalidTrailer },
    .{ .method = "G T" },
    .{ .method = "GET", .headers = &.{.{ .name = "x y", .value = "1" }} },
    .{ .method = "GET", .headers = &.{.{ .name = "x-v", .value = "1\r\nx-w: 2" }} },
    .{ .method = "HEAD" },
};

/// Starts one exchange in memory no exchange uses. Returns false when the program may make no
/// request: it shut the pool down, or each exchange it placed is live.
pub fn request(world: *World) Violation!bool {
    // `ConnectionPool.request`: the caller makes no request after `shutdown`.
    if (world.shut_down) return false;
    const exchange = world.free_exchange() orelse return false;
    if (!exchange.untouched()) return error.WrittenAfterEnding;
    const shape = draw(world, exchange);
    const full = world.live_count() == world.config.requests;
    const id = world.pool.request(&exchange.request, &exchange.response) catch |refusal| {
        exchange.retire();
        world.called(true);
        world.counts.requests_full += @intFromBool(refusal == error.Full);
        world.counts.requests_refused += @intFromBool(refusal != error.Full);
        const expected: client.RequestError = shape.refusal orelse error.Full;
        if (refusal != expected or (shape.refusal == null and !full)) return error.ResultWrong;
        return true;
    };
    world.called(false);
    // `RequestId`: a pool numbers its requests from 1, in the order `request` took them.
    if (shape.refusal != null or full or @intFromEnum(id) != world.last_id + 1) return error.ResultWrong;
    world.last_id += 1;
    exchange.live = true;
    exchange.id = id;
    world.counts.requests += 1;
    world.fold(tag_request, @intFromEnum(id));
    return true;
}

/// Sets every field of the exchange's request and response from the seed's draws.
fn draw(world: *World, exchange: *Exchange) *const Shape {
    const false_shape = world.one_in(limits.refused_shape_one_in) and !world.honest();
    const shape = if (false_shape) &shapes_false[world.random.below(shapes_false.len)] else &shapes[world.random.below(shapes.len)];
    const pieces = world.one_in(limits.streamed_request_one_in) and shape.content;
    const streams_response = world.one_in(limits.streamed_response_one_in);
    const states = world.one_in(limits.stated_one_in);
    const stated = world.random.between(0, limits.stated_len_max);
    const body_len = world.pick(u32, &limits.request_pieces);
    exchange.request = .{
        .method = shape.method,
        .path = shape.path,
        .headers = shape.headers,
        .trailers = shape.trailers,
        .never_indexed = .{ .path = world.coin() },
        .body = if (shape.content and !pieces) pool_hostile_world.payload[0..body_len] else "",
        .streamed = .{ .request = pieces, .response = streams_response, .request_len = if (pieces and states) stated else null },
    };
    rooms(world, exchange, streams_response);
    exchange.handed = exchange.request.body.len;
    exchange.piece_held = false;
    exchange.pieces_ended = false;
    exchange.headers_seen = false;
    exchange.body_held = false;
    exchange.received = 0;
    exchange.expected = null;
    return shape;
}

/// The rooms of the response. An honest seed gives rooms that hold each response its servers
/// write, or no room for a section, which drops it (`Response.headers`).
fn rooms(world: *World, exchange: *Exchange, streamed: bool) void {
    var body_room = world.pick(usize, if (streamed) &limits.body_rooms_streamed else &limits.body_rooms);
    var headers_room = world.pick(usize, &limits.lines_rooms);
    var trailers_room = world.pick(usize, &limits.lines_rooms);
    if (world.honest()) {
        if (!streamed) body_room = limits.body_room_large;
        if (headers_room != 0) headers_room = limits.lines_room_large;
        if (trailers_room != 0) trailers_room = limits.lines_room_large;
    }
    exchange.body_room = body_room;
    exchange.headers_room = headers_room;
    exchange.trailers_room = trailers_room;
    exchange.response = .{
        .headers = .{ .buffer = exchange.headers[0..headers_room] },
        .trailers = .{ .buffer = exchange.trailers[0..trailers_room] },
        .body = exchange.body[0..body_room],
    };
}

/// The refusal of `write_body` for an exchange the pool holds: it names them in this order.
fn refusal_expected(held: bool, ended: bool) client.WriteBodyError {
    if (held) return error.PieceHeld;
    if (ended) return error.BodyEnded;
    return error.BodyStopped;
}

fn streams_request(exchange: *const Exchange) bool {
    return exchange.request.streamed.request;
}

/// Hands a streamed request its next piece: of any length the stated length allows, none
/// included, the last one or not. Returns false with no streamed request.
pub fn body(world: *World) Violation!bool {
    const exchange = world.live_exchange(streams_request) orelse return false;
    var len: u64 = world.pick(u32, &limits.request_pieces);
    var last = world.one_in(limits.piece_end_one_in);
    if (exchange.request.streamed.request_len) |stated| {
        // `Streamed.request_len`: the pieces add up to the length stated.
        len = @min(len, stated - exchange.handed);
        last = last and exchange.handed + len == stated;
    }
    const piece = pool_hostile_world.payload[0..len];
    const held = exchange.piece_held;
    const ended = exchange.pieces_ended;
    world.pool.write_body(exchange.id, piece, if (last) .last else .more) catch |refusal| {
        world.called(true);
        if (refusal != refusal_expected(held, ended)) return error.ResultWrong;
        return true;
    };
    world.called(false);
    if (held or ended) return error.ResultWrong;
    exchange.handed += len;
    exchange.piece_held = true;
    exchange.pieces_ended = last;
    world.counts.pieces += 1;
    world.fold(tag_piece, len);
    return true;
}
