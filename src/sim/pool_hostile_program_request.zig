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
    /// The request asks the websocket upgrade, with these values of `Request.streamed`
    /// (`Request.websocket`).
    upgrade: ?client.Streamed = null,
    refusal: ?client.RequestError = null,
};

const header_lines = [_]Header{.{ .name = "x-b", .value = "2" }};
const trailer_lines = [_]Header{.{ .name = "x-r", .value = "1" }};
/// RFC 6455 §4.1: the lines of the opening handshake that the program writes.
const handshake_lines = [_]Header{ .{ .name = "sec-websocket-key", .value = "dGhlIHNhbXBsZSBub25jZQ==" }, .{ .name = "sec-websocket-version", .value = "13" } };
/// The values of `Request.streamed` the upgrade has: both bodies in pieces, and no length.
const upgrade_streamed: client.Streamed = .{ .request = true, .response = true };

/// The requests an honest program makes.
const shapes = [_]Shape{
    .{ .method = "GET" },
    .{ .method = "GET", .headers = &header_lines },
    .{ .method = "DELETE", .path = "/" },
    .{ .method = "POST", .content = true },
    .{ .method = "POST", .content = true, .headers = &header_lines },
    .{ .method = "PUT", .content = true, .trailers = &trailer_lines },
    .{ .method = "GET", .path = "/chat", .headers = &handshake_lines, .upgrade = upgrade_streamed },
};

/// The requests `request` refuses (`connection_request.check_request`), the upgrade in each
/// shape it does not have among them, and three that no protocol sends: a method that is no
/// token, and a field name and a field value RFC 9110 §5 does not allow.
const shapes_false = [_]Shape{
    .{ .method = "", .refusal = error.RequestUnsupported },
    .{ .method = "GET", .path = "", .refusal = error.RequestUnsupported },
    .{ .method = "CONNECT", .refusal = error.RequestUnsupported },
    .{ .method = "GET", .headers = &.{.{ .name = "Host", .value = "a" }}, .refusal = error.FieldReserved },
    .{ .method = "POST", .headers = &.{.{ .name = "content-length", .value = "1" }}, .refusal = error.FieldReserved },
    .{ .method = "GET", .headers = &.{.{ .name = "connection", .value = "close" }}, .refusal = error.FieldReserved },
    .{ .method = "POST", .trailers = &.{.{ .name = "content-length", .value = "1" }}, .refusal = error.InvalidTrailer },
    .{ .method = "POST", .trailers = &.{.{ .name = "X-Upper", .value = "1" }}, .refusal = error.InvalidTrailer },
    .{ .method = "POST", .upgrade = upgrade_streamed, .refusal = error.RequestUnsupported },
    .{ .method = "GET", .upgrade = .{ .request = true, .response = false }, .refusal = error.RequestUnsupported },
    .{ .method = "GET", .upgrade = .{ .request = false, .response = true }, .refusal = error.RequestUnsupported },
    .{ .method = "GET", .upgrade = .{ .request = true, .response = true, .request_len = 0 }, .refusal = error.RequestUnsupported },
    .{ .method = "GET", .upgrade = upgrade_streamed, .trailers = &trailer_lines, .refusal = error.RequestUnsupported },
    .{ .method = "GET", .upgrade = upgrade_streamed, .headers = &.{.{ .name = "te", .value = "trailers" }}, .refusal = error.RequestUnsupported },
    .{ .method = "G T" },
    .{ .method = "GET", .headers = &.{.{ .name = "x y", .value = "1" }} },
    .{ .method = "GET", .headers = &.{.{ .name = "x-v", .value = "1\r\nx-w: 2" }} },
    .{ .method = "HEAD" },
};

/// Starts one exchange in memory no exchange uses. Returns false when the program may make no
/// request: it shut the pool down, or each exchange it placed is live.
pub fn request(world: anytype) Violation!bool {
    // `ConnectionPool.request`: the caller makes no request after `shutdown`.
    if (world.shut_down) return false;
    const exchange = world.free_exchange() orelse return false;
    if (!exchange.untouched()) return error.WrittenAfterEnding;
    const shape = draw(world, exchange);
    const refused = refusal_of(world, shape);
    const full = world.live_count() == world.config.requests;
    const id = world.pool.request(&exchange.request, &exchange.response) catch |refusal| {
        exchange.retire();
        world.called(true);
        world.counts.requests_full += @intFromBool(refusal == error.Full);
        world.counts.requests_refused += @intFromBool(refusal != error.Full);
        const expected: client.RequestError = refused orelse error.Full;
        if (refusal != expected or (refused == null and !full)) return error.ResultWrong;
        return true;
    };
    world.called(false);
    // `RequestId`: a pool numbers its requests from 1, in the order `request` took them.
    if (refused != null or full or @intFromEnum(id) != world.last_id + 1) return error.ResultWrong;
    world.last_id += 1;
    exchange.live = true;
    exchange.id = id;
    world.counts.requests += 1;
    world.counts.upgrades += @intFromBool(shape.upgrade != null);
    world.fold(tag_request, @intFromEnum(id));
    return true;
}

/// The error `request` returns for `shape` whatever the pool holds, or null. A pool takes the
/// upgrade only while its protocols allow h11 alone (`Request.websocket`).
fn refusal_of(world: anytype, shape: *const Shape) ?client.RequestError {
    if (shape.refusal) |refusal| return refusal;
    const protocols = &world.config.protocols;
    const h11_alone = protocols.h11 and !protocols.h2 and !protocols.h3;
    if (shape.upgrade != null and !h11_alone) return error.RequestUnsupported;
    return null;
}

/// Sets every field of the exchange's request and response from the seed's draws.
fn draw(world: anytype, exchange: *Exchange) *const Shape {
    const false_shape = world.one_in(limits.refused_shape_one_in) and !world.honest();
    const shape = if (false_shape) &shapes_false[world.random.below(shapes_false.len)] else &shapes[world.random.below(shapes.len)];
    const pieces = world.one_in(limits.streamed_request_one_in) and shape.content;
    const streams_response = world.one_in(limits.streamed_response_one_in);
    const states = world.one_in(limits.stated_one_in);
    const stated = world.random.between(0, limits.stated_len_max);
    const body_len = world.pick(u32, &limits.request_pieces);
    const drawn: client.Streamed = .{ .request = pieces, .response = streams_response, .request_len = if (pieces and states) stated else null };
    const streamed = shape.upgrade orelse drawn;
    exchange.request = .{
        .method = shape.method,
        .path = shape.path,
        .headers = shape.headers,
        .trailers = shape.trailers,
        .never_indexed = .{ .path = world.coin() },
        .body = if (shape.content and !pieces) pool_hostile_world.payload[0..body_len] else "",
        .streamed = streamed,
        .websocket = shape.upgrade != null,
    };
    spaces(world, exchange, streamed.response);
    exchange.handed = exchange.request.body.len;
    exchange.piece_held = false;
    exchange.pieces_ended = false;
    exchange.headers_seen = false;
    exchange.body_held = false;
    exchange.received = 0;
    exchange.expected = null;
    return shape;
}

/// The spaces of the response. An honest seed gives spaces that hold each response its servers
/// write, or no space for a section, which drops it (`Response.headers`).
fn spaces(world: anytype, exchange: *Exchange, streamed: bool) void {
    var body_space = world.pick(usize, if (streamed) &limits.body_spaces_streamed else &limits.body_spaces);
    var headers_space = world.pick(usize, &limits.lines_spaces);
    var trailers_space = world.pick(usize, &limits.lines_spaces);
    if (world.honest()) {
        if (!streamed) body_space = limits.body_space_large;
        if (headers_space != 0) headers_space = limits.lines_space_large;
        if (trailers_space != 0) trailers_space = limits.lines_space_large;
    }
    exchange.body_space = body_space;
    exchange.headers_space = headers_space;
    exchange.trailers_space = trailers_space;
    exchange.response = .{
        .headers = .{ .buffer = exchange.headers[0..headers_space] },
        .trailers = .{ .buffer = exchange.trailers[0..trailers_space] },
        .body = exchange.body[0..body_space],
    };
}

/// The refusal of `write_body` for an exchange the pool holds: it names them in this order.
fn refusal_expected(held: bool, ended: bool, waits: bool) client.WriteBodyError {
    if (held) return error.PieceHeld;
    if (ended) return error.BodyEnded;
    if (waits) return error.TunnelNotOpen;
    return error.BodyStopped;
}

fn streams_request(exchange: *const Exchange) bool {
    return exchange.request.streamed.request;
}

/// Hands a streamed request its next piece: of any length the stated length allows, none
/// included, the last one or not. Returns false with no streamed request.
pub fn body(world: anytype) Violation!bool {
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
    // `WriteBodyError.TunnelNotOpen`: an upgrade takes no piece before its `headers` event, and
    // `Request.websocket`: none after a final status other than 101.
    const upgrade = exchange.request.websocket;
    const waits = upgrade and !exchange.headers_seen;
    const stopped = upgrade and exchange.headers_seen and !exchange.tunnel();
    world.pool.write_body(exchange.id, piece, if (last) .last else .more) catch |refusal| {
        world.called(true);
        if (refusal != refusal_expected(held, ended, waits)) return error.ResultWrong;
        world.counts.tunnel_waits += @intFromBool(refusal == error.TunnelNotOpen);
        return true;
    };
    world.called(false);
    if (held or ended or waits or stopped) return error.ResultWrong;
    exchange.handed += len;
    exchange.piece_held = true;
    exchange.pieces_ended = last;
    world.counts.pieces += 1;
    world.counts.tunnel_pieces += @intFromBool(upgrade);
    world.fold(tag_piece, len);
    return true;
}

/// Requires that the pool names `handle` as holding a piece only while the program does
/// (`ConnectionPool.holds_body`, decision 208), once `receive` reported each piece. It draws nothing.
pub fn expect_piece_known(world: anytype, handle: client.ConnectionHandle) Violation!void {
    if (!world.pool.holds_body(handle)) return;
    world.counts.pieces_held += 1;
    for (&world.exchanges) |*exchange| if (exchange.live and exchange.body_held) return;
    return error.ResultWrong;
}

/// Tells the pool that the transport of `handle` ended: closed and failed in turn. It draws nothing.
pub fn end_transport(world: anytype, handle: client.ConnectionHandle) void {
    if (world.counts.cut & 1 == 0) world.pool.transport_closed(handle) else world.pool.transport_failed(handle);
    world.counts.cut += 1;
}
