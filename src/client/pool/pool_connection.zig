//! The calls a pool makes on the connection of one of its slots (decision 125): the QUIC
//! connection in the QUIC slot, and a TCP connection in each TCP slot. A pool with no QUIC
//! (decision 124) holds no QUIC connection, so each step on one is out of its code at build time.
//! The module's root does not export this file.
const tls = @import("tls");
const event = @import("../event.zig");
const pool_handle = @import("pool_handle.zig");

const RequestId = event.RequestId;
const Request = event.Request;
const Response = event.Response;
const Protocol = event.Protocol;

/// Whether `slot` is the QUIC slot of a pool that holds QUIC.
inline fn is_quic(pool: anytype, slot: u32) bool {
    return pool.capacity.quic and slot == pool_handle.quic_slot(pool);
}

/// The connection of `slot` takes `message` and `response`, and returns its own id for them.
pub fn request(pool: anytype, slot: u32, message: *const Request, response: *Response) !RequestId {
    if (is_quic(pool, slot)) return pool.quic.request(message, response);
    return pool.tcp[slot].request(message, response);
}

/// The connection of `slot` takes the next piece of its exchange `carried_id` (decision 153).
pub fn write_body(pool: anytype, slot: u32, carried_id: RequestId, piece: []const u8, end: bool) error{BodyStopped}!void {
    if (is_quic(pool, slot)) return pool.quic.write_body(carried_id, piece, end);
    return pool.tcp[slot].write_body(carried_id, piece, end);
}

/// The connection of `slot` gets back the piece of its exchange `carried_id`'s response that the
/// caller held (decision 153).
pub fn release_body(pool: anytype, slot: u32, carried_id: RequestId) void {
    if (is_quic(pool, slot)) return pool.quic.release_body(carried_id);
    pool.tcp[slot].release_body(carried_id);
}

pub fn cancel(pool: anytype, slot: u32, carried_id: RequestId, now_ns: u64) void {
    if (is_quic(pool, slot)) return pool.quic.cancel(carried_id);
    pool.tcp[slot].cancel(carried_id, now_ns);
}

/// The next event the connection of `slot` has not reported, read with no bytes.
pub fn poll(pool: anytype, slot: u32, now_ns: u64) event.ReceiveResult {
    var none: [0]u8 = .{};
    if (is_quic(pool, slot)) return pool.quic.receive(&none, .not_ect, .{}, now_ns);
    return pool.tcp[slot].receive(&none, now_ns);
}

pub fn shutdown(pool: anytype, slot: u32) void {
    if (is_quic(pool, slot)) return pool.quic.shutdown();
    pool.tcp[slot].shutdown();
}

pub fn transport_closed(pool: anytype, slot: u32) void {
    if (is_quic(pool, slot)) return pool.quic.transport_closed();
    pool.tcp[slot].transport_closed();
}

/// Whether the connection of `slot` is over and its transport may close.
pub fn should_close(pool: anytype, slot: u32) bool {
    if (is_quic(pool, slot)) return pool.quic.closed or pool.quic.should_close();
    return pool.tcp[slot].should_close();
}

pub fn take_ticket(pool: anytype, slot: u32) ?tls.Ticket {
    if (is_quic(pool, slot)) return pool.quic.take_ticket();
    return pool.tcp[slot].take_ticket();
}

pub fn failed(pool: anytype, slot: u32) bool {
    if (is_quic(pool, slot)) return pool.quic.failed;
    return pool.tcp[slot].failed;
}

pub fn draining(pool: anytype, slot: u32) bool {
    if (is_quic(pool, slot)) return pool.quic.draining;
    return pool.tcp[slot].draining;
}

/// Whether the QUIC connection still carries an exchange: one queued, or sent and awaiting its
/// response. A draining connection whose exchanges all ended closes at once, and then only waits
/// out its closing period (RFC 9000 §10.2).
pub fn quic_carries(pool: anytype) bool {
    return !pool.quic.slots.idle();
}

/// Whether the open connection of `slot` takes another exchange now (decision 125). A QUIC
/// connection and an h2 one take exchanges until their slots are full, which `request` says, and
/// the pool never counts them full: so it opens no other connection beside them, and RFC 9113 §9.1
/// asks that a client "SHOULD NOT open more than one HTTP/2 connection to a given host". An h11
/// connection pipelines in a pool of one TCP slot (decision 88), and in a pool of more it takes
/// one exchange at a time.
pub fn space(pool: anytype, slot: u32) bool {
    if (is_quic(pool, slot)) return true;
    const connection = &pool.tcp[slot];
    if (pool.tcp.len == 1 or connection.protocol() != Protocol.h11) return true;
    return connection.slots.idle();
}

/// Whether the open connection of `slot` takes an exchange now: it has space, a free slot of its
/// own, and no request that asks the websocket upgrade. A connection with space and no free slot
/// holds the waiting exchanges back until one of its exchanges ends, and one that holds such a
/// request holds them back until that exchange ends.
pub fn takes(pool: anytype, slot: u32) bool {
    if (!space(pool, slot)) return false;
    if (is_quic(pool, slot)) return !pool.quic.slots.full();
    const connection = &pool.tcp[slot];
    return !connection.slots.full() and !holds_upgrade(connection);
}

/// Whether `connection` holds a request that asks the websocket upgrade and has not ended. RFC
/// 6455 §4.1: the client sends nothing after that request until its response, and after a 101
/// the connection carries the tunnel alone (decision 191). An exchange queued behind the request
/// would gain nothing, and a 101 would refuse it. After two such refusals it would reach the
/// program `refused`, past `moves_max` (design §8 step 141).
fn holds_upgrade(connection: anytype) bool {
    for (connection.slots.used()) |*held| {
        const live = held.stage == .queued or held.stage == .sent;
        if (live and held.request.websocket) return true;
    }
    return false;
}
