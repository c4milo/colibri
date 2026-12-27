//! The tests of a streamed response whose connection closes while the program holds a piece, or before
//! it read each byte (`connection_h11.zig`, decision 208, design §8 step 160). A body that runs until
//! the close (RFC 9112 §6.3 rule 8) is whole only when no byte of it waits unread.
const support = @import("connection_test_support.zig");
const tls_support = @import("connection_tls_test_support.zig");
const testing = @import("std").testing;

const connection_h11 = @import("connection_h11.zig");
const connection = &support.connection;
const Exchange = support.Exchange;
const RequestId = @import("connection.zig").RequestId;
const Header = support.Header;

/// Where each piece lands: four bytes, so most runs of content leave a tail. Test-only.
var piece: [piece_len]u8 = undefined;
const piece_len: usize = 4;

const ok: u16 = 200;
const alphabet = "abcdefghijklmnopqrstuvwxyz";
/// A head with neither Content-Length nor chunked: the close ends the body (RFC 9112 §6.3 rule 8).
const head_until_close = "HTTP/1.1 200 OK\r\n\r\n";

/// A GET whose response comes in pieces of `body`'s length.
fn streamed_get(body: []u8) Exchange {
    return .{
        .request = .{ .method = "GET", .path = "/stream", .streamed = .{ .response = true } },
        .response = .{ .body = body },
    };
}

/// Reads until the client reports the piece of exchange `id`, which it holds. Test-only.
fn read_held(id: RequestId) !void {
    support.events_len = 0;
    try support.client_receive();
    try testing.expectEqual(id, support.find(.body).?.body.id);
}

/// Releases the held piece of exchange `id`, and requires the exchange to finish only after the
/// release. Test-only.
fn finish_at_release(id: RequestId) !void {
    try testing.expectEqual(null, support.find(.finished));
    connection.release_body(id);
    support.events_len = 0;
    try support.client_receive();
    try testing.expectEqual(id, support.find(.finished).?.finished.id);
}

/// An h11 answer whose body fits one piece. RFC 9112 §9.6: with the "close" option the server
/// closes the connection after it.
const closing_answer = [_]Header{
    .{ .name = "Content-Length", .value = "3" },
    .{ .name = "Connection", .value = "close" },
};

test "RFC 9112 §6.3: an h11 response read whole ends `response` when the transport closes while its last piece is held" {
    try support.start_cleartext(.h11);
    var get = streamed_get(&piece);
    const id = try connection.request(&get.request, &get.response);
    support.client_send();
    try support.peer_h11_read();
    try support.peer_h11_answer(ok, &closing_answer, "abc");
    try read_held(id);
    connection.transport_closed();
    try finish_at_release(id);
    try testing.expectEqual(.response, get.response.result);
}

test "RFC 9112 §8: an h11 response whose bytes wait in the caller's input ends `closed` when the transport closes" {
    try support.start_cleartext(.h11);
    var get = streamed_get(&piece);
    const id = try connection.request(&get.request, &get.response);
    support.client_send();
    try support.peer_h11_read();
    try support.peer_h11_answer(ok, &.{.{ .name = "Content-Length", .value = "26" }}, alphabet);
    try read_held(id);
    // The rest of the body is in the caller's input, which the connection reads no more.
    connection.transport_closed();
    try finish_at_release(id);
    try testing.expectEqual(.closed, get.response.result);
}

/// Opens h11 in cleartext, sends the request of `get`, and has the server answer with `answer`. Test-only.
fn answer_in_cleartext(get: *Exchange, answer: []const u8) !RequestId {
    try support.start_cleartext(.h11);
    const id = try connection.request(&get.request, &get.response);
    support.client_send();
    @memcpy(support.to_client[0..answer.len], answer);
    support.to_client_len = answer.len;
    return id;
}

test "decision 208: a body that runs until the close ends `closed` at a close with only the last piece held" {
    var get = streamed_get(&piece);
    const id = try answer_in_cleartext(&get, head_until_close ++ "abc");
    try read_held(id);
    // The caller's socket reads nothing while the piece is held, so more bytes may wait in it.
    connection.transport_closed();
    try finish_at_release(id);
    try testing.expectEqual(.closed, get.response.result);
}

test "decision 208: a body that runs until the close ends `closed` when bytes wait after a release" {
    var get = streamed_get(&piece);
    const id = try answer_in_cleartext(&get, head_until_close ++ alphabet);
    try read_held(id);
    // The program gave the piece back, and the caller has not passed the rest again.
    connection.release_body(id);
    connection.transport_closed();
    support.events_len = 0;
    try support.client_receive();
    try testing.expectEqual(.closed, get.response.result);
}

test "RFC 9112 §6.3: a body that runs until the close ends `response` when each byte was read before it" {
    var get = streamed_get(&piece);
    const id = try answer_in_cleartext(&get, head_until_close ++ "abc");
    try read_held(id);
    connection.release_body(id);
    connection.transport_closed();
    support.events_len = 0;
    try support.client_receive();
    try testing.expectEqual(.response, get.response.result);
}

test "RFC 9112 §8: a body that runs until the close ends `closed` when the transport fails after each byte was read" {
    var get = streamed_get(&piece);
    const id = try answer_in_cleartext(&get, head_until_close ++ "abc");
    try read_held(id);
    connection.release_body(id);
    connection_h11.end_cut_body(connection);
    connection.transport_closed();
    support.events_len = 0;
    try support.client_receive();
    try testing.expectEqual(.closed, get.response.result);
}

test "RFC 9112 §8: a response with its stated length read ends `response` when the transport fails" {
    var get = streamed_get(&piece);
    const id = try answer_in_cleartext(&get, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
    try read_held(id);
    connection_h11.end_cut_body(connection);
    connection.transport_closed();
    try finish_at_release(id);
    try testing.expectEqual(.response, get.response.result);
}

/// Opens h11 over TLS, sends the request of `get`, and has the server answer with `answer` and its
/// close_notify in one input. Test-only.
fn answer_and_close(get: *Exchange, answer: []const u8) !RequestId {
    try tls_support.prepare_tls(&support.protocols_h11, &support.protocols_h11, "localhost", false);
    try tls_support.run_handshake();
    const id = try connection.request(&get.request, &get.response);
    support.client_send();
    try tls_support.server_open();
    try tls_support.server_seal(answer);
    // RFC 9846 §6.1: nothing follows the close_notify.
    try tls_support.server_close_notify();
    return id;
}

test "RFC 9846 §6.1: over TLS an h11 response read whole ends `response` when close_notify comes with its last piece" {
    var get = streamed_get(&piece);
    const id = try answer_and_close(&get, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
    try read_held(id);
    try finish_at_release(id);
    try testing.expectEqual(.response, get.response.result);
}

test "RFC 9112 §9.8: over TLS a body that runs until the close ends `response` when close_notify comes with its last piece" {
    var get = streamed_get(&piece);
    const id = try answer_and_close(&get, head_until_close ++ "abc");
    try read_held(id);
    try finish_at_release(id);
    try testing.expectEqual(.response, get.response.result);
}

test "RFC 9112 §9.8: over TLS each piece of a body that runs until the close comes before its end" {
    var get = streamed_get(&piece);
    const id = try answer_and_close(&get, head_until_close ++ alphabet);
    // RFC 9112 §6.3: 26 bytes in pieces of 4.
    for (0..6) |index| {
        try read_held(id);
        try testing.expectEqualStrings(alphabet[index * piece_len ..][0..piece_len], get.response.body[0..get.response.body_len]);
        connection.release_body(id);
    }
    try read_held(id);
    try testing.expectEqualStrings("yz", get.response.body[0..get.response.body_len]);
    try finish_at_release(id);
    try testing.expectEqual(.response, get.response.result);
}

test "decision 208: over TLS a body that runs until the close ends `closed` when opened bytes wait at the transport's end" {
    var get = streamed_get(&piece);
    const id = try answer_and_close(&get, head_until_close ++ alphabet);
    try read_held(id);
    // The close_notify arrived, but the program did not read each byte before it.
    connection.release_body(id);
    connection.transport_closed();
    support.events_len = 0;
    try support.client_receive();
    try testing.expectEqual(.closed, get.response.result);
}
