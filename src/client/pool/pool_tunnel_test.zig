//! The tests of the websocket upgrade through a pool (decision 191, design §8 step 124): the pool
//! takes the request while it speaks h11 alone, `write_body` waits for the head of the response,
//! a written request goes on no second connection, the 101 leaves the connection to the tunnel,
//! and the tunnel's end closes the connection. A request after the upgrade waits in the pool until
//! the upgrade's exchange ends (design §8 step 141). The peer is h11's server side in the same
//! process.
const std = @import("std");
const support = @import("../connection/connection_test_support.zig");
const pool_module = @import("pool.zig");
const pool_support = @import("pool_test_support.zig");
const protocols_module = @import("../protocols.zig");
const event = @import("../event.zig");

const testing = std.testing;
const Exchange = support.Exchange;
const Event = pool_module.Event;
const Protocols = protocols_module.Protocols;

/// The pool's configuration and the events it reported, outside any stack frame. Test-only.
var config: pool_module.Config align(@alignOf(pool_module.Config)) = undefined;
var events: [support.events_max]Event align(@alignOf(Event)) = undefined;
var events_len: usize = 0;
var bodies: [bodies_count][body_len]u8 = undefined;
var lines: [lines_len]u8 = undefined;
const bodies_count: usize = 3;
const body_len: usize = 64;
const lines_len: usize = 256;

/// RFC 9110 §4.2.1: the port of an "http" origin whose URI names none.
const http_port: u16 = 80;
/// An IPv4 host, its four bytes alike. Test-only.
const ipv4_len: usize = 4;
const host_octet: u8 = 0x7f;
const loopback: [ipv4_len]u8 = @splat(host_octet);
const addresses = [_]pool_module.Address{pool_module.Address.init(&loopback, 0)};

/// A pool of two TCP connections, so a request made beside a tunnel has another connection, and
/// a pool of one, whose h11 connection pipelines (decision 88).
const Counts = pool_module.ConnectionPool(.{}).Counts;
const two: Counts = .{ .tcp_connections = connections_count, .requests = requests_count };
const one: Counts = .{ .tcp_connections = 1, .requests = requests_count };
const connections_count: u16 = 2;
const requests_count: u16 = 4;

/// The versions of a pool that takes the upgrade: h11 and no other.
const h11_alone: Protocols = .{ .h2 = false, .h3 = false };

/// The key and the accept value of RFC 6455 §1.3's example.
const handshake = [_]support.Header{
    .{ .name = "Sec-WebSocket-Key", .value = "dGhlIHNhbXBsZSBub25jZQ==" },
    .{ .name = "Sec-WebSocket-Version", .value = "13" },
};
const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
const forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno";
const answered = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
/// A request that asks the upgrade, whose response's pieces go to `body`.
fn upgrade(body: []u8) Exchange {
    return .{
        .request = .{ .method = "GET", .path = "/chat", .headers = &handshake, .streamed = .{ .request = true, .response = true }, .websocket = true },
        .response = .{ .headers = .{ .buffer = &lines }, .body = body },
    };
}

fn get(body: []u8) Exchange {
    return .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = body } };
}

/// A request whose body goes in pieces, which the pool sends again while it took none of them.
fn streamed_put(body: []u8) Exchange {
    return .{ .request = .{ .method = "PUT", .path = "/", .streamed = .{ .request = true } }, .response = .{ .body = body } };
}

/// Passes the pool what the peer sent, in calls until one takes nothing and reports nothing,
/// with `.none` once no byte is left. Starts the connection an `open` event asks for, and keeps
/// the events.
fn collect(pool: anytype) !void {
    // Bounded: each pass consumes a byte or reports an event, and both are finite.
    for (0..support.buffer_len + support.events_max) |_| {
        const input: pool_module.Input = if (support.to_client_len > 0) .{ .stream = .{ .connection = pool_support.connection_of(pool, .tcp), .bytes = support.to_client[0..support.to_client_len] } } else .none;
        const received = pool.receive(input, support.now_ns);
        @memmove(support.to_client[0 .. support.to_client_len - received.consumed], support.to_client[received.consumed..support.to_client_len]);
        support.to_client_len -= received.consumed;
        const reported = received.event orelse {
            if (received.consumed == 0) return;
            continue;
        };
        if (events_len == events.len) return error.TestUnexpectedResult;
        events[events_len] = reported;
        events_len += 1;
        if (reported == .open) try pool.start_tcp(reported.open.connection, 0, null);
    }
    return error.TestUnexpectedResult;
}

/// The first event of `tag` the pool reported, or null.
fn find(tag: std.meta.Tag(Event)) ?Event {
    for (events[0..events_len]) |reported| {
        if (reported == tag) return reported;
    }
    return null;
}

fn count(tag: std.meta.Tag(Event)) usize {
    var counted: usize = 0;
    for (events[0..events_len]) |reported| counted += @intFromBool(reported == tag);
    return counted;
}

/// How many `body_taken` events the pool reported for exchange `id`.
fn taken_count(id: event.RequestId) usize {
    var counted: usize = 0;
    for (events[0..events_len]) |reported| counted += @intFromBool(reported == .body_taken and reported.body_taken == id);
    return counted;
}

test {
    // Decision 124: each test below runs on the default pool and on one with no QUIC.
    inline for (pool_support.pools) |Pool| _ = Tests(Pool);
}

/// The tests over a pool of type `ConnectionPool`, and the helpers that name the pool itself.
fn Tests(comptime Pool: type) type {
    return struct {
        /// The pool the tests drive, outside any stack frame. Test-only.
        var pool: Pool align(@alignOf(Pool)) = undefined;
        var pool_memory: [Pool.memory_bytes(two)]u8 align(Pool.memory_alignment) = undefined;
        var single_memory: [Pool.memory_bytes(one)]u8 align(Pool.memory_alignment) = undefined;

        /// A pool of two connections in cleartext that speaks `protocols`, with no exchange.
        fn init(protocols: Protocols) !void {
            try init_counts(protocols, two, &pool_memory);
        }

        fn init_counts(protocols: Protocols, counts: Counts, memory: []align(Pool.memory_alignment) u8) !void {
            config = .{ .cpu_features = .none(), .authority = support.authority, .protocols = protocols, .tcp_connections = counts.tcp_connections, .requests = counts.requests };
            try pool.init(memory, &config, &.{ .addresses = &addresses, .port = http_port }, null);
            support.peer_h11.init(.{ .cpu_features = .none(), .role = .server });
            support.peer_requests = 0;
            support.to_peer_len = 0;
            support.to_client_len = 0;
            events_len = 0;
        }

        /// A pool that speaks h11 alone, with the request of `exchange` written to the peer's
        /// buffer. Returns the exchange's id.
        fn start(exchange: *Exchange) !event.RequestId {
            try init(h11_alone);
            const id = try pool.request(&exchange.request, &exchange.response);
            try collect(&pool);
            try testing.expectEqual(event.Protocol.h11, find(.connected).?.connected.protocol);
            send();
            return id;
        }

        /// Writes what the pool's connection has to send into the peer's buffer.
        fn send() void {
            support.to_peer_len += pool.send_stream(pool_support.connection_of(&pool, .tcp), support.to_peer[support.to_peer_len..], support.now_ns);
        }

        /// Passes the pool `octets` as what its socket holds.
        fn give(octets: []const u8) !void {
            @memcpy(support.to_client[support.to_client_len..][0..octets.len], octets);
            support.to_client_len += octets.len;
            try collect(&pool);
        }

        test "decision 191: a pool takes the upgrade only while it speaks h11 alone" {
            var exchange = upgrade(&bodies[0]);
            // RFC 9113 §8.6 has no Upgrade, and colibri builds no WebSocket over h2 or h3
            // (decision 19). The pool chooses the version, so it refuses what one cannot carry.
            try init(pool_support.versions_for(&pool, .{}));
            try testing.expectError(error.RequestUnsupported, pool.request(&exchange.request, &exchange.response));
            try init(.{ .h3 = false });
            try testing.expectError(error.RequestUnsupported, pool.request(&exchange.request, &exchange.response));
            if (pool.capacity.quic) {
                try init(.{ .h2 = false });
                try testing.expectError(error.RequestUnsupported, pool.request(&exchange.request, &exchange.response));
            }
            try collect(&pool);
            try testing.expectEqual(0, count(.open));
            try init(h11_alone);
            _ = try pool.request(&exchange.request, &exchange.response);
            // A request that asks no upgrade goes to a pool of any version.
            try init(pool_support.versions_for(&pool, .{}));
            var plain = get(&bodies[1]);
            _ = try pool.request(&plain.request, &plain.response);
        }

        test "RFC 6455 §4.1: write_body waits for the head of the response, and a 101 opens the tunnel" {
            var exchange = upgrade(&bodies[0]);
            try init(h11_alone);
            const id = try pool.request(&exchange.request, &exchange.response);
            // No connection carries the exchange yet.
            try testing.expectError(error.TunnelNotOpen, pool.write_body(id, "frame", .more));
            try collect(&pool);
            send();
            // The request went out, and the server has not answered.
            try testing.expectError(error.TunnelNotOpen, pool.write_body(id, "frame", .more));
            try support.peer_h11_read();
            try testing.expectEqual(1, support.peer_requests);
            try give(switching ++ "hello");
            try testing.expectEqual(id, find(.headers).?.headers);
            try testing.expectEqual(.switching_protocols, exchange.response.status);
            try testing.expectEqualStrings("hello", exchange.response.body[0..find(.body).?.body.len]);
            pool.release_body(id);
            // The program has the head, so its pieces go out as they are.
            try pool.write_body(id, "frame", .more);
            support.to_peer_len = 0;
            send();
            try testing.expectEqualStrings("frame", support.to_peer[0..support.to_peer_len]);
            try collect(&pool);
            try testing.expectEqual(id, find(.body_taken).?.body_taken);
            try testing.expectError(error.UnknownRequest, pool.write_body(@enumFromInt(@intFromEnum(id) + 1), "frame", .more));
        }

        test "RFC 6455 §4.1: after a status that is not 101, write_body sends nothing" {
            var exchange = upgrade(&bodies[0]);
            const id = try start(&exchange);
            // A response with content, so the exchange has not ended at its head.
            try give(forbidden);
            try testing.expectEqual(id, find(.headers).?.headers);
            try testing.expectError(error.BodyStopped, pool.write_body(id, "frame", .more));
            pool.release_body(id);
            try collect(&pool);
            try testing.expectEqual(.response, exchange.response.result);
            try testing.expectEqual(0, count(.close));
            // The connection stays in HTTP/1.1, and carries the next request.
            var next = get(&bodies[1]);
            _ = try pool.request(&next.request, &next.response);
            try collect(&pool);
            try testing.expectEqual(1, count(.open));
        }

        test "RFC 6455 §4.1: an upgrade whose connection closed with no answer goes on no second connection" {
            var exchange = upgrade(&bodies[0]);
            const id = try start(&exchange);
            try support.peer_h11_read();
            try testing.expectEqual(1, support.peer_requests);
            // The key of the handshake is one connection's, so the request is not sent again, as
            // a GET that asks no upgrade is (RFC 9110 §9.2.2).
            pool.transport_closed(pool_support.connection_of(&pool, .tcp));
            // No head came, so a piece still names the tunnel that did not open.
            try testing.expectError(error.TunnelNotOpen, pool.write_body(id, "x", .more));
            try collect(&pool);
            try testing.expectEqual(.closed, exchange.response.result);
            try testing.expectEqual(1, count(.finished));
            try testing.expectEqual(1, count(.open));
        }

        test "RFC 6455 §4.1: a piece of an upgrade that no connection took names the tunnel that did not open" {
            try init_counts(h11_alone, one, &single_memory);
            var first = upgrade(&bodies[0]);
            var second = upgrade(&bodies[1]);
            _ = try pool.request(&first.request, &first.response);
            const id = try pool.request(&second.request, &second.response);
            // The program's connect fails, and the pool has no other address to try.
            const opened = pool.receive(.none, support.now_ns).event.?.open;
            pool.transport_closed(opened.connection);
            // The pool ended both, and reports one at a call. The second one's end is still
            // unreported.
            try testing.expectEqual(&first.response, pool.receive(.none, support.now_ns).event.?.finished.response);
            try testing.expectError(error.TunnelNotOpen, pool.write_body(id, "x", .more));
            try testing.expectEqual(&second.response, pool.receive(.none, support.now_ns).event.?.finished.response);
            try testing.expectEqual(.refused, second.response.result);
        }

        test "RFC 9110 §15.2.2: the 101 leaves the connection to the tunnel, and the next request opens another" {
            var exchange = upgrade(&bodies[0]);
            const id = try start(&exchange);
            try give(switching);
            try testing.expectEqual(id, find(.headers).?.headers);
            try testing.expectEqual(1, count(.open));
            // The connection speaks WebSocket from here on, so the pool gives it no request.
            var next = get(&bodies[1]);
            _ = try pool.request(&next.request, &next.response);
            try collect(&pool);
            try testing.expectEqual(2, count(.open));
            try testing.expectEqual(0, count(.finished));
            try testing.expectEqual(0, count(.close));
            try testing.expectEqual(.pending, exchange.response.result);
        }

        test "decision 88: in a pool of one connection, a request behind the upgrade waits for the tunnel's end" {
            var exchange = upgrade(&bodies[0]);
            var waiting = get(&bodies[1]);
            try init_counts(h11_alone, one, &single_memory);
            const id = try pool.request(&exchange.request, &exchange.response);
            _ = try pool.request(&waiting.request, &waiting.response);
            try collect(&pool);
            send();
            // RFC 6455 §4.1: the client sends nothing after the handshake until the answer.
            try support.peer_h11_read();
            try testing.expectEqual(1, support.peer_requests);
            // Design §8 step 141: the request waits in the pool, and not on the connection that
            // holds the upgrade.
            try testing.expectEqual(1, pool.tcp[0].slots.count(.sent));
            try testing.expectEqual(0, pool.tcp[0].slots.count(.queued));
            try give(switching);
            // The connection is the tunnel's, so the request waits for the next one.
            try testing.expectEqual(0, count(.finished));
            try testing.expectEqual(1, count(.open));
            try testing.expectEqual(.pending, waiting.response.result);
            try pool.write_body(id, "", .last);
            send();
            try collect(&pool);
            try testing.expectEqual(.response, exchange.response.result);
            try testing.expectEqual(1, count(.close));
            try testing.expectEqual(2, count(.open));
            try testing.expectEqual(.pending, waiting.response.result);
        }

        test "design §8 step 141: in a pool of one connection, a request behind two upgrades is answered" {
            var first = upgrade(&bodies[0]);
            var second = upgrade(&bodies[1]);
            var plain = get(&bodies[2]);
            try init_counts(h11_alone, one, &single_memory);
            const first_id = try pool.request(&first.request, &first.response);
            const second_id = try pool.request(&second.request, &second.response);
            _ = try pool.request(&plain.request, &plain.response);
            try collect(&pool);
            // Each upgrade opens a tunnel on a connection of its own, and its last piece ends it.
            // A request queued behind both would meet two 101s, and the second would end it
            // `refused`, past `moves_max`.
            for ([_]event.RequestId{ first_id, second_id }) |id| {
                support.to_peer_len = 0;
                send();
                try testing.expect(std.mem.startsWith(u8, support.to_peer[0..support.to_peer_len], "GET /chat HTTP/1.1\r\n"));
                try give(switching);
                try testing.expectEqual(.pending, plain.response.result);
                try pool.write_body(id, "", .last);
                send();
                try collect(&pool);
            }
            try testing.expectEqual(.response, first.response.result);
            try testing.expectEqual(.response, second.response.result);
            try testing.expectEqual(.pending, plain.response.result);
            support.to_peer_len = 0;
            send();
            try testing.expect(std.mem.startsWith(u8, support.to_peer[0..support.to_peer_len], "GET / HTTP/1.1\r\n"));
            try give(answered);
            try testing.expectEqual(.response, plain.response.result);
            try testing.expectEqualStrings("ok", plain.response.body[0..plain.response.body_len]);
            try testing.expectEqual(3, count(.open));
        }

        test "design §8 step 141: in a pool of one connection, a request behind a refused upgrade waits for its end" {
            var exchange = upgrade(&bodies[0]);
            var waiting = get(&bodies[1]);
            try init_counts(h11_alone, one, &single_memory);
            const id = try pool.request(&exchange.request, &exchange.response);
            _ = try pool.request(&waiting.request, &waiting.response);
            try collect(&pool);
            send();
            try give(forbidden);
            try testing.expectEqual(id, find(.headers).?.headers);
            // The upgrade's exchange has not ended, so the connection holds the request back.
            support.to_peer_len = 0;
            send();
            try testing.expectEqual(0, support.to_peer_len);
            pool.release_body(id);
            try collect(&pool);
            try testing.expectEqual(.response, exchange.response.result);
            // The connection stays in HTTP/1.1, and carries the request next.
            send();
            try testing.expect(std.mem.startsWith(u8, support.to_peer[0..support.to_peer_len], "GET / HTTP/1.1\r\n"));
            try give(answered);
            try testing.expectEqual(.response, waiting.response.result);
            try testing.expectEqual(1, count(.open));
        }

        test "design §8 step 141: in a pool of one connection, a request behind a queued upgrade waits in the pool" {
            // Decision 88 pipelines nothing after a POST until its final status, so the upgrade
            // waits its turn on the connection.
            var post: Exchange = .{ .request = .{ .method = "POST", .path = "/", .body = "x" }, .response = .{ .body = &bodies[0] } };
            var exchange = upgrade(&bodies[1]);
            var waiting = get(&bodies[2]);
            try init_counts(h11_alone, one, &single_memory);
            _ = try pool.request(&post.request, &post.response);
            _ = try pool.request(&exchange.request, &exchange.response);
            _ = try pool.request(&waiting.request, &waiting.response);
            try collect(&pool);
            send();
            try testing.expectEqual(1, pool.tcp[0].slots.count(.sent));
            try testing.expectEqual(1, pool.tcp[0].slots.count(.queued));
            try give(answered);
            try testing.expectEqual(.response, post.response.result);
            // The upgrade went out, and the request still waits in the pool.
            support.to_peer_len = 0;
            send();
            try testing.expect(std.mem.startsWith(u8, support.to_peer[0..support.to_peer_len], "GET /chat HTTP/1.1\r\n"));
            try testing.expectEqual(1, pool.tcp[0].slots.count(.sent));
            try testing.expectEqual(0, pool.tcp[0].slots.count(.queued));
            try testing.expectEqual(.pending, waiting.response.result);
        }

        test "decision 153 ruling 3: a streamed request behind the upgrade keeps its empty piece, and goes on the next connection" {
            var exchange = upgrade(&bodies[0]);
            var waiting = streamed_put(&bodies[1]);
            try init_counts(h11_alone, one, &single_memory);
            const id = try pool.request(&exchange.request, &exchange.response);
            const behind = try pool.request(&waiting.request, &waiting.response);
            try collect(&pool);
            send();
            // No byte of the request that waits went out, so the pool reports no piece taken:
            // after a `body_taken` event it sends the request on no other connection.
            try pool.write_body(behind, "", .more);
            try collect(&pool);
            try testing.expectEqual(0, taken_count(behind));
            try give(switching);
            // The pool keeps the request that waits with its piece (design §8 step 141).
            try testing.expectEqual(0, count(.finished));
            try testing.expectEqual(0, taken_count(behind));
            try testing.expectEqual(.pending, waiting.response.result);
            try testing.expectError(error.PieceHeld, pool.write_body(behind, "x", .more));
            // The tunnel ends, and the request goes out on the connection the pool then opens.
            try pool.write_body(id, "", .last);
            send();
            try collect(&pool);
            try testing.expectEqual(.response, exchange.response.result);
            try testing.expectEqual(2, count(.open));
            support.to_peer_len = 0;
            send();
            try testing.expect(std.mem.startsWith(u8, support.to_peer[0..support.to_peer_len], "PUT / HTTP/1.1\r\n"));
            try collect(&pool);
            try testing.expectEqual(1, taken_count(behind));
            try testing.expectEqual(.pending, waiting.response.result);
        }

        test "RFC 9112 §9.6: the last piece of a tunnel ends the exchange, and the pool closes its connection" {
            var exchange = upgrade(&bodies[0]);
            const id = try start(&exchange);
            try give(switching);
            const tunnel = pool_support.connection_of(&pool, .tcp);
            try pool.write_body(id, "bye", .last);
            support.to_peer_len = 0;
            send();
            try testing.expectEqualStrings("bye", support.to_peer[0..support.to_peer_len]);
            const taken = pool.receive(.none, support.now_ns).event.?;
            try testing.expectEqual(id, taken.body_taken);
            try testing.expectError(error.BodyEnded, pool.write_body(id, "more", .more));
            try collect(&pool);
            try testing.expectEqual(&exchange.response, find(.finished).?.finished.response);
            try testing.expectEqual(.response, exchange.response.result);
            try testing.expectEqual(tunnel, find(.close).?.close);
        }

        test "RFC 9112 §9.6: the close of the transport ends a tunnel as a response that is whole" {
            var exchange = upgrade(&bodies[0]);
            _ = try start(&exchange);
            try give(switching);
            pool.transport_closed(pool_support.connection_of(&pool, .tcp));
            try collect(&pool);
            try testing.expectEqual(.response, exchange.response.result);
            try testing.expectEqual(1, count(.finished));
            // The program closed the transport itself, so the pool asks for no close.
            try testing.expectEqual(0, count(.close));
            try testing.expectEqual(1, count(.open));
        }
    };
}
