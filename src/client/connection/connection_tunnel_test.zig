//! The tests of the websocket upgrade on a client connection (decision 191, design §8 step 124):
//! the request names the upgrade, a 101 is the head of its streamed response, the bytes after it
//! are the tunnel's in each direction, and the tunnel ends with its connection. Any other status
//! is a response as any other. The peer is h11's server side in the same process.
const std = @import("std");
const tls_provider = @import("tls_provider");
const support = @import("connection_test_support.zig");
const tls_support = @import("connection_tls_test_support.zig");

const testing = std.testing;
const connection_h11 = @import("connection_h11.zig");
const connection = &support.connection;
const Exchange = support.Exchange;

/// Where the pieces of each response go, and where its header lines go. Test-only.
var bodies: [bodies_count][body_len]u8 = undefined;
var lines: [lines_len]u8 = undefined;
var trailer_lines: [lines_len]u8 = undefined;
const bodies_count: usize = 2;
const body_len: usize = 64;
const lines_len: usize = 256;
/// A space of four bytes, which holds less than one run of the tunnel's bytes. Test-only.
const small_len: usize = 4;

/// RFC 9110 §15.2.2, §15.3.1 and §15.5.21: the statuses the peer answers with.
const switching: u16 = 101;
const ok: u16 = 200;
const upgrade_required: u16 = 426;

/// The key and the accept value of RFC 6455 §1.3's example.
const key = "dGhlIHNhbXBsZSBub25jZQ==";
const accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const handshake = [_]support.Header{
    .{ .name = "Sec-WebSocket-Key", .value = key },
    .{ .name = "Sec-WebSocket-Version", .value = "13" },
};
/// The lines of the peer's 101: h11 writes the ones its caller names (RFC 6455 §4.2.2).
const accept_lines = [_]support.Header{
    .{ .name = "Upgrade", .value = "websocket" },
    .{ .name = "Connection", .value = "Upgrade" },
    .{ .name = "Sec-WebSocket-Accept", .value = accept },
};
/// RFC 6455 §4.1's request as the client writes it: the program's lines, then the upgrade's.
const request_octets = "GET /chat HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Key: " ++ key ++
    "\r\nSec-WebSocket-Version: 13\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";

/// A request that asks the upgrade, whose response's pieces go to `body`.
fn upgrade(body: []u8) Exchange {
    return .{
        .request = .{ .method = "GET", .path = "/chat", .headers = &handshake, .streamed = .{ .request = true, .response = true }, .websocket = true },
        .response = .{ .headers = .{ .buffer = &lines }, .body = body },
    };
}

/// A cleartext connection that speaks h11 alone, as a pool that takes the upgrade makes it.
fn start() !void {
    try support.start_configured(.{ .cpu_features = .none(), .authority = support.authority, .protocols = .{ .h2 = false, .h3 = false } });
    support.peer_requests = 0;
}

/// Sends the request of `exchange`, which the peer reads, and returns its id.
fn ask(exchange: *Exchange) !@import("connection.zig").RequestId {
    const id = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try support.peer_h11_read();
    return id;
}

/// The peer answers the upgrade with a 101, and the client reads it.
fn open(exchange: *Exchange) !@import("connection.zig").RequestId {
    const id = try ask(exchange);
    support.to_client_len += try support.peer_h11.write_response(support.to_client[support.to_client_len..], switching, "", &accept_lines);
    try support.client_receive();
    return id;
}

/// The peer writes `octets` into the tunnel.
fn peer_write(octets: []const u8) !void {
    support.to_client_len += try support.peer_h11.write_body(support.to_client[support.to_client_len..], octets);
}

/// The piece of the response that `exchange`'s `Response.body` holds, or none.
fn held(exchange: *const Exchange) []const u8 {
    return exchange.response.body[0..exchange.response.body_len];
}

/// Drops the events of the last `client_receive`.
fn forget() void {
    support.events_len = 0;
}

test "RFC 6455 §4.1: a request that asks the upgrade names it, and frames no content" {
    try start();
    var exchange = upgrade(&bodies[0]);
    // RFC 9110 §10.1.4: a buffer for trailers adds TE to another request, and none to this one.
    exchange.response.trailers = .{ .buffer = &trailer_lines };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try testing.expectEqualStrings(request_octets, support.to_peer[0..support.to_peer_len]);
    const received = try support.peer_h11.receive(support.to_peer[0..support.to_peer_len], &.{});
    try testing.expect(received.event.?.request.websocket);
    try testing.expectEqual(support.to_peer_len, received.consumed);
}

test "decision 191: a request that asks the upgrade in another shape is refused before it takes a slot" {
    try start();
    const te = [_]support.Header{.{ .name = "TE", .value = "trailers" }};
    const trailers = [_]support.Header{.{ .name = "x-end", .value = "1" }};
    var shapes = [_]Exchange{ upgrade(&bodies[0]), upgrade(&bodies[0]), upgrade(&bodies[0]), upgrade(&bodies[0]), upgrade(&bodies[0]), upgrade(&bodies[0]) };
    // RFC 6455 §4.1: the method of the request MUST be GET.
    shapes[0].request.method = "POST";
    // The tunnel's bytes go and come in pieces, in each direction.
    shapes[1].request.streamed.request = false;
    shapes[2].request.streamed.response = false;
    // RFC 9931 §7.1: the request has no content, so it states no length and ends no body.
    shapes[3].request.streamed.request_len = 0;
    shapes[4].request.trailers = &trailers;
    // RFC 9110 §10.1.4: TE needs its option in Connection, which names the upgrade alone.
    shapes[5].request.headers = &te;
    for (&shapes) |*shape| {
        try testing.expectError(error.RequestUnsupported, connection.request(&shape.request, &shape.response));
    }
    try testing.expectEqual(0, connection.slots.used().len);
    // The same request with none of them is taken.
    var taken = upgrade(&bodies[0]);
    _ = try connection.request(&taken.request, &taken.response);
}

test "RFC 9110 §15.2.2: a 101 is the head of the streamed response, and the bytes after it are its pieces" {
    try start();
    var exchange = upgrade(&bodies[0]);
    const id = try ask(&exchange);
    // The head and the tunnel's first bytes arrive together.
    support.to_client_len += try support.peer_h11.write_response(support.to_client[support.to_client_len..], switching, "", &accept_lines);
    try peer_write("frame one");
    try support.client_receive();
    try testing.expectEqual(id, support.find(.headers).?.headers);
    try testing.expectEqual(.switching_protocols, exchange.response.status);
    try testing.expectEqualStrings(accept, exchange.response.headers.get("sec-websocket-accept").?);
    try testing.expectEqual(id, support.find(.body).?.body.id);
    try testing.expectEqualStrings("frame one", held(&exchange));
    try testing.expectEqual(.pending, exchange.response.result);
    // The connection reads on once the program gave the piece back.
    forget();
    try peer_write("frame two");
    try support.client_receive();
    try testing.expectEqual(null, support.find(.body));
    connection.release_body(id);
    try support.client_receive();
    try testing.expectEqualStrings("frame two", held(&exchange));
    try testing.expectEqual(null, support.find(.finished));
}

test "decision 153: a run of the tunnel longer than Response.body comes in pieces" {
    try start();
    var exchange = upgrade(bodies[0][0..small_len]);
    const id = try open(&exchange);
    forget();
    try peer_write("abcdefghij");
    var read: [body_len]u8 = undefined;
    var read_len: usize = 0;
    for (0..small_len) |_| {
        try support.client_receive();
        const piece = held(&exchange);
        if (piece.len == 0) break;
        @memcpy(read[read_len..][0..piece.len], piece);
        read_len += piece.len;
        connection.release_body(id);
    }
    try testing.expectEqualStrings("abcdefghij", read[0..read_len]);
    try testing.expectEqual(3, support.count(.body));
}

test "decision 191: the program's pieces go out as they are after the 101" {
    try start();
    var exchange = upgrade(&bodies[0]);
    const id = try open(&exchange);
    forget();
    try connection.write_body(id, "ping", false);
    support.client_send();
    try testing.expectEqualStrings("ping", support.to_peer[0..support.to_peer_len]);
    const received = try support.peer_h11.receive(support.to_peer[0..support.to_peer_len], &.{});
    try testing.expectEqualStrings("ping", received.event.?.tunnel);
    try support.client_receive();
    try testing.expectEqual(id, support.find(.body_taken).?.body_taken);
    // A second piece follows the first, with no chunk and no end between them.
    try connection.write_body(id, "pong", false);
    support.client_send();
    try testing.expectEqualStrings("pingpong", support.to_peer[0..support.to_peer_len]);
    try testing.expectEqual(8, exchange.response.body_sent);
    try testing.expectEqual(null, support.find(.finished));
}

test "RFC 6455 §4.1: no request follows the upgrade, and the 101 refuses each one that waited" {
    try start();
    var exchange = upgrade(&bodies[0]);
    var waiting: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[1] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    _ = try connection.request(&waiting.request, &waiting.response);
    support.client_send();
    // The client waits for the server's answer before it sends more.
    try testing.expectEqualStrings(request_octets, support.to_peer[0..support.to_peer_len]);
    try support.peer_h11_read();
    try testing.expectEqual(1, support.peer_requests);
    support.to_client_len += try support.peer_h11.write_response(support.to_client[support.to_client_len..], switching, "", &accept_lines);
    try support.client_receive();
    // RFC 9110 §15.2.2: the connection speaks WebSocket from here on, so it takes no request.
    try testing.expectEqual(.refused, waiting.response.result);
    try testing.expectEqual(&waiting.response, support.find(.finished).?.finished.response);
    try testing.expect(support.find(.draining) != null);
    try testing.expectEqual(.pending, exchange.response.result);
    var late: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[1] } };
    try testing.expectError(error.Draining, connection.request(&late.request, &late.response));
    support.to_peer_len = 0;
    support.client_send();
    try testing.expectEqual(0, support.to_peer_len);
}

test "RFC 6455 §4.1: a status that is not 101 is a response as any other, and the connection goes on" {
    try start();
    var exchange = upgrade(&bodies[0]);
    var next: Exchange = .{ .request = .{ .method = "GET", .path = "/next" }, .response = .{ .body = &bodies[1] } };
    const id = try ask(&exchange);
    _ = try connection.request(&next.request, &next.response);
    try support.peer_h11_answer(upgrade_required, &.{.{ .name = "Content-Length", .value = "4" }}, "nope");
    try support.client_receive();
    try testing.expectEqual(id, support.find(.headers).?.headers);
    try testing.expectEqual(upgrade_required, @intFromEnum(exchange.response.status));
    try testing.expectEqualStrings("nope", held(&exchange));
    // The exchange has no tunnel, so no piece of the program's goes out.
    try testing.expectError(error.BodyStopped, connection.write_body(id, "frame", false));
    connection.release_body(id);
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(null, support.find(.draining));
    // The request that waited goes out on the same connection.
    support.client_send();
    try support.peer_h11_read();
    try testing.expectEqual(2, support.peer_requests);
    try support.peer_h11_answer(ok, &.{.{ .name = "Content-Length", .value = "2" }}, "ok");
    try support.client_receive();
    try testing.expectEqual(.response, next.response.result);
    try testing.expectEqualStrings("ok", next.response.body_received());
}

test "RFC 9112 §9.6: the program's last piece ends the tunnel, and the connection closes" {
    try start();
    var exchange = upgrade(&bodies[0]);
    const id = try open(&exchange);
    forget();
    try connection.write_body(id, "bye", true);
    try testing.expect(!connection.should_close());
    support.client_send();
    try testing.expectEqualStrings("bye", support.to_peer[0..support.to_peer_len]);
    // Bytes of the server that arrive after the end are not read.
    try peer_write("late");
    try support.client_receive();
    try testing.expectEqual(support.to_client_len, "late".len);
    try testing.expectEqual(id, support.find(.body_taken).?.body_taken);
    try testing.expectEqual(&exchange.response, support.find(.finished).?.finished.response);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(null, support.find(.body));
    try testing.expect(support.find(.closed) != null);
    try testing.expect(connection.should_close());
}

test "decision 153: the end of a tunnel waits for the piece that the program holds" {
    try start();
    var exchange = upgrade(&bodies[0]);
    const id = try open(&exchange);
    try peer_write("held");
    try support.client_receive();
    try testing.expectEqualStrings("held", held(&exchange));
    forget();
    try connection.write_body(id, "", true);
    support.client_send();
    try support.client_receive();
    try testing.expectEqual(null, support.find(.finished));
    try testing.expectEqual(null, support.find(.closed));
    connection.release_body(id);
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expect(support.find(.closed) != null);
}

test "RFC 9112 §9.6: after the program's last piece, the rest of a run that it held is not read" {
    try start();
    var exchange = upgrade(bodies[0][0..small_len]);
    const id = try open(&exchange);
    // The run is longer than the space: the program holds its first piece, and the rest waits.
    try peer_write("abcdefgh");
    try support.client_receive();
    try testing.expectEqualStrings("abcd", held(&exchange));
    forget();
    try connection.write_body(id, "", true);
    support.client_send();
    connection.release_body(id);
    try support.client_receive();
    try testing.expectEqual(null, support.find(.body));
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expect(support.find(.closed) != null);
}

test "RFC 9112 §9.6: the close of the transport ends a tunnel whole in cleartext, and its failure does not" {
    try start();
    var exchange = upgrade(&bodies[0]);
    _ = try open(&exchange);
    forget();
    connection.transport_closed();
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(&exchange.response, support.find(.finished).?.finished.response);
    // A transport that failed cut the tunnel short (RFC 9112 §8).
    try start();
    var cut = upgrade(&bodies[0]);
    _ = try open(&cut);
    connection_h11.end_cut_body(connection);
    connection.transport_closed();
    try support.client_receive();
    try testing.expectEqual(.closed, cut.response.result);
    // A request that got no answer ends `closed` at the close, as before.
    try start();
    var unanswered = upgrade(&bodies[0]);
    _ = try ask(&unanswered);
    connection.transport_closed();
    try support.client_receive();
    try testing.expectEqual(.closed, unanswered.response.result);
}

test "decision 191: a cancel of the exchange closes the tunnel's connection, and reports nothing for it" {
    try start();
    var exchange = upgrade(&bodies[0]);
    const id = try open(&exchange);
    forget();
    connection.cancel(id, support.now_ns);
    try support.client_receive();
    try testing.expectEqual(null, support.find(.finished));
    try testing.expect(support.find(.closed) != null);
    try testing.expect(connection.should_close());
    // A cancel before the answer closes the connection too: the server may still answer 101.
    try start();
    var early = upgrade(&bodies[0]);
    const early_id = try ask(&early);
    connection.cancel(early_id, support.now_ns);
    try support.client_receive();
    try testing.expect(support.find(.closed) != null);
}

/// A connection over TLS that speaks h11, with the upgrade asked and answered with a 101, and
/// the server's bytes `octets` in the tunnel after it.
fn open_tls(exchange: *Exchange, octets: []const u8) !@import("connection.zig").RequestId {
    try tls_support.prepare_tls(&support.protocols_h11, &support.protocols_h11, "localhost", false);
    try tls_support.run_handshake();
    support.peer_h11.init(.{ .cpu_features = .none(), .role = .server });
    const id = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try tls_support.server_open();
    const received = try support.peer_h11.receive(tls_support.peer_plain[0..tls_support.peer_plain_len], &.{});
    try testing.expect(received.event.?.request.websocket);
    var written = try support.peer_h11.write_response(&tls_support.peer_out, switching, "", &accept_lines);
    written += try support.peer_h11.write_body(tls_support.peer_out[written..], octets);
    try tls_support.server_seal(tls_support.peer_out[0..written]);
    try support.client_receive();
    return id;
}

test "RFC 9846 §6.1: over TLS a tunnel is whole at the close only after the server's close_notify" {
    var whole = upgrade(&bodies[0]);
    const id = try open_tls(&whole, "frame");
    try testing.expectEqualStrings("frame", held(&whole));
    connection.release_body(id);
    try tls_support.server_close_notify();
    try support.client_receive();
    try testing.expectEqual(.response, whole.response.result);
    // With no close_notify, somebody may have cut the connection.
    var cut = upgrade(&bodies[1]);
    const cut_id = try open_tls(&cut, "frame");
    connection.release_body(cut_id);
    try support.client_receive();
    connection.transport_closed();
    try support.client_receive();
    try testing.expectEqual(.closed, cut.response.result);
}

test "RFC 9846 §6.1: over TLS a tunnel is whole when close_notify comes while the program holds a piece" {
    var exchange = upgrade(&bodies[0]);
    const id = try open_tls(&exchange, "frame");
    try testing.expectEqualStrings("frame", held(&exchange));
    try tls_support.server_close_notify();
    try support.client_receive();
    try testing.expectEqual(null, support.find(.finished));
    connection.release_body(id);
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
}

test "RFC 9112 §9.6: over TLS no record is opened after the program's last piece" {
    var exchange = upgrade(&bodies[0]);
    const id = try open_tls(&exchange, "frame");
    try testing.expectEqualStrings("frame", held(&exchange));
    try connection.write_body(id, "bye", true);
    support.client_send();
    // The program still holds a piece, so the exchange's end waits for its release. A record
    // that arrives now stays in the program's buffer.
    const written = try support.peer_h11.write_body(&tls_support.peer_out, "late");
    try tls_support.server_seal(tls_support.peer_out[0..written]);
    const sealed_len = support.to_client_len;
    try testing.expect(sealed_len > 0);
    try support.client_receive();
    try testing.expectEqual(sealed_len, support.to_client_len);
    connection.release_body(id);
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(sealed_len, support.to_client_len);
}

test "RFC 9846 §6.1: over TLS the client's close_notify follows the last piece of a tunnel" {
    var exchange = upgrade(&bodies[0]);
    const id = try open_tls(&exchange, "frame");
    connection.release_body(id);
    try connection.write_body(id, "bye", true);
    support.to_peer_len = 0;
    tls_support.peer_plain_len = 0;
    support.client_send();
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expect(support.find(.closed) != null);
    try testing.expect(!connection.should_close());
    support.client_send();
    // The piece is one record of data, and the alert is the next record (RFC 9846 §5.2).
    const provider = tls_support.server.provider();
    const data = try provider.decrypt_record(support.to_peer[0..support.to_peer_len], &tls_support.peer_plain);
    try testing.expectEqual(tls_provider.Content.application_data, data.content);
    try testing.expectEqualStrings("bye", tls_support.peer_plain[0..data.plaintext_len]);
    const alert = try provider.decrypt_record(support.to_peer[data.consumed..support.to_peer_len], &tls_support.peer_plain);
    try testing.expectEqual(tls_provider.Content.alert, alert.content);
    try testing.expect(connection.should_close());
}
