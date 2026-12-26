//! The tests of the client's TLS half (`connection_tls.zig`): the handshake runs against a colibri
//! TLS server in memory, ALPN's choice serves h2 or h11, and the server's records carry the
//! answers, a resumption ticket and its close_notify.
const std = @import("std");
const h11 = @import("h11");
const h2 = @import("h2");
const tls = @import("tls");
const tls_provider = @import("tls_provider");
const support = @import("connection_test_support.zig");
const tls_support = @import("connection_tls_test_support.zig");
const event = @import("../event.zig");
const client_alt_svc = @import("../alt_svc.zig");

const testing = std.testing;
const connection = &support.connection;
const Exchange = support.Exchange;

const ok: u16 = 200;

/// The server the tests run against and what it opened and writes, in
/// `connection_tls_test_support.zig`, which the pool's tests share.
const server = &tls_support.server;
const client_config = &tls_support.client_config;
const peer_plain = &tls_support.peer_plain;
const peer_out = &tls_support.peer_out;
const forged_record = tls_support.forged_record;
const prepare_tls = tls_support.prepare_tls;
const run_handshake = tls_support.run_handshake;
const server_open = tls_support.server_open;
const server_seal = tls_support.server_seal;
var bodies: [bodies_count][body_len]u8 = undefined;
const bodies_count: usize = 2;
const body_len: usize = 1024;

/// RFC 9846 §5.1: the content type of a plaintext handshake record. Test-only.
const content_handshake: u8 = 22;

/// A TLS connection whose client offers `client_protocols` to a server selecting from
/// `server_protocols`, trusting the root for `server_name`, with the handshake run until both
/// sides stop. With `tickets` the server issues resumption tickets (RFC 9846 §4.7.1).
fn start_tls(server_protocols: []const []const u8, client_protocols: []const []const u8, server_name: []const u8, tickets: bool) !void {
    try prepare_tls(server_protocols, client_protocols, server_name, tickets);
    try run_handshake();
}

/// The h2 peer reads what the server opened, and answers stream 1 with `content`.
fn peer_h2_answer(content: []const u8) !?h2.Connection.Request {
    return peer_h2_answer_with(&.{}, content);
}

/// `peer_h2_answer`, with `fields` in the response's header section.
fn peer_h2_answer_with(fields: []const h2.hpack.Field, content: []const u8) !?h2.Connection.Request {
    return peer_h2_answer_after("", fields, content);
}

/// `peer_h2_answer_with`, with the frames `before` written ahead of the response.
fn peer_h2_answer_after(before: []const u8, fields: []const h2.hpack.Field, content: []const u8) !?h2.Connection.Request {
    var consumed: usize = 0;
    var request: ?h2.Connection.Request = null;
    for (0..tls_support.peer_plain_len + 1) |_| {
        const received = try support.peer_h2.receive(peer_plain[consumed..tls_support.peer_plain_len], support.now_ns);
        if (received.consumed == 0) break;
        consumed += received.consumed;
        const peer_event = received.event orelse continue;
        if (peer_event == .request) request = peer_event.request;
    }
    var written = support.peer_h2.write_pending(peer_out, support.now_ns);
    @memcpy(peer_out[written..][0..before.len], before);
    written += before.len;
    written += try support.peer_h2.write_response(peer_out[written..], 1, ok, fields, false);
    written += (try support.peer_h2.write_data(peer_out[written..], 1, content, true)).written;
    try server_seal(peer_out[0..written]);
    return request;
}

test "RFC 7301 §3.2: ALPN's h2 serves the connection, and an exchange goes out sealed" {
    try start_tls(&support.protocols_h2, &support.protocols_both, "localhost", false);
    try testing.expectEqual(event.Protocol.h2, support.find(.connected).?.connected);
    support.peer_h2.init(.{ .role = .server });
    try support.peer_h2.attach_tls(server.provider());
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try server_open();
    const request = (try peer_h2_answer("hello")).?;
    // RFC 9110 §4.2.2: a request over TLS names the https scheme.
    try testing.expectEqualStrings("https", request.request.scheme.?);
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqualStrings("hello", exchange.response.body_received());
}

test "decision 88: ALPN's http/1.1 serves h11, and the client's close_notify follows the close" {
    try start_tls(&support.protocols_h11, &support.protocols_both, "localhost", false);
    try testing.expectEqual(event.Protocol.h11, support.find(.connected).?.connected);
    support.peer_h11.init(.{ .cpu_features = .none(), .role = .server });
    try support.peer_h11.attach_tls(server.provider());
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try server_open();
    const received = try support.peer_h11.receive(peer_plain[0..tls_support.peer_plain_len], &.{});
    try testing.expect(received.event.? == .request);
    const fields = [_]support.Header{ .{ .name = "Content-Length", .value = "2" }, .{ .name = "Connection", .value = "close" } };
    var written = try support.peer_h11.write_response(peer_out, ok, "", &fields);
    written += try support.peer_h11.write_body(peer_out[written..], "hi");
    written += try support.peer_h11.write_end(peer_out[written..], &.{});
    try server_seal(peer_out[0..written]);
    try support.client_receive();
    try testing.expectEqualStrings("hi", exchange.response.body_received());
    try testing.expect(support.find(.closed) != null);
    support.to_peer_len = 0;
    support.client_send();
    // RFC 9846 §6.1: the client's close_notify goes out before it closes. RFC 9846 §5.2: the
    // record hides its type, so the server opens it to see an alert.
    const provider = server.provider();
    const record = try provider.decrypt_record(support.to_peer[0..support.to_peer_len], peer_plain);
    try testing.expectEqual(tls_provider.Content.alert, record.content);
    try testing.expect(connection.should_close());
}

test "RFC 7838 §3: a final response's Alt-Svc over TLS names h3 once, for take_alt_svc" {
    try start_tls(&support.protocols_h11, &support.protocols_both, "localhost", false);
    support.peer_h11.init(.{ .cpu_features = .none(), .role = .server });
    try support.peer_h11.attach_tls(server.provider());
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try server_open();
    _ = try support.peer_h11.receive(peer_plain[0..tls_support.peer_plain_len], &.{});
    const fields = [_]support.Header{ .{ .name = "Content-Length", .value = "0" }, .{ .name = "Alt-Svc", .value = "h3=\":8443\"; ma=60" } };
    // A Content-Length of 0 ends the response with its head (RFC 9112 §6.3).
    const written = try support.peer_h11.write_response(peer_out, ok, "", &fields);
    try server_seal(peer_out[0..written]);
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    const advert = connection.take_alt_svc() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 8443), advert.h3.port);
    try testing.expectEqual(@as(u64, 60), advert.h3.max_age_s);
    try testing.expectEqual(null, connection.take_alt_svc());
}

test "RFC 7838 §3: an h2 response's Alt-Svc over TLS names h3 for take_alt_svc" {
    try start_tls(&support.protocols_h2, &support.protocols_both, "localhost", false);
    support.peer_h2.init(.{ .role = .server });
    try support.peer_h2.attach_tls(server.provider());
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try server_open();
    const fields = [_]h2.hpack.Field{.{ .name = "alt-svc", .value = "h3=\":443\"" }};
    _ = try peer_h2_answer_with(&fields, "hello");
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    const advert = connection.take_alt_svc() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u16, 443), advert.h3.port);
}

/// Space for an ALTSVC frame the tests' server writes. Test-only.
const altsvc_frame_len: usize = 64;

/// What the client learned from an ALTSVC frame on `stream_id` naming `origin`, which the server
/// writes ahead of its response over h2 and TLS. Test-only.
fn learned_from_altsvc(stream_id: u32, origin: []const u8) !?client_alt_svc.Advert {
    try start_tls(&support.protocols_h2, &support.protocols_both, "localhost", false);
    support.peer_h2.init(.{ .role = .server });
    try support.peer_h2.attach_tls(server.provider());
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try server_open();
    var frame_storage: [altsvc_frame_len]u8 = undefined;
    var writer = h2.core.Writer.init(&frame_storage);
    try h2.frame.write_altsvc(&writer, stream_id, origin, "h3=\":9443\"; ma=30");
    _ = try peer_h2_answer_after(writer.written(), &.{}, "hello");
    try support.client_receive();
    try testing.expectEqual(.response, exchange.response.result);
    return connection.take_alt_svc();
}

test "RFC 7838 §4: an ALTSVC frame on the request's stream names h3 for take_alt_svc" {
    const advert = (try learned_from_altsvc(1, "")).?;
    try testing.expectEqual(@as(u16, 9443), advert.h3.port);
    try testing.expectEqual(@as(u64, 30), advert.h3.max_age_s);
}

test "RFC 7838 §4: an ALTSVC frame on stream 0 names h3 for its own origin, and not another" {
    try testing.expectEqual(@as(u16, 9443), (try learned_from_altsvc(0, "https://localhost")).?.h3.port);
    try testing.expectEqual(null, try learned_from_altsvc(0, "https://example.org"));
}

test "RFC 9846 §4.7.1: a ticket the server issues is reported, and take_ticket hands it over once" {
    try start_tls(&support.protocols_h2, &support.protocols_both, "localhost", true);
    support.client_send();
    try support.client_receive();
    try testing.expect(support.find(.ticket) != null);
    var ticket = connection.take_ticket().?;
    defer ticket.wipe();
    try testing.expect(ticket.identity_len > 0);
    try testing.expectEqual(null, connection.take_ticket());
}

test "RFC 9846 §6.2: a handshake the client refuses ends the connection, and its exchange is refused" {
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    // The certificate names localhost, and the client asks for another name.
    try prepare_tls(&support.protocols_h2, &support.protocols_both, "example.com", false);
    _ = try connection.request(&exchange.request, &exchange.response);
    try run_handshake();
    try support.client_receive();
    try testing.expectEqual(null, support.find(.connected));
    try testing.expect(connection.failed);
    // The server never saw the request, so it may go on another connection.
    try testing.expectEqual(.refused, exchange.response.result);
    try testing.expectError(error.ConnectionClosed, connection.request(&exchange.request, &exchange.response));
    try testing.expect(support.find(.closed) != null);
    // The alert that says why goes out before the caller closes (RFC 9846 §6.2).
    try testing.expect(!connection.should_close());
    support.client_send();
    try testing.expect(connection.should_close());
}

test "decision 88: a handshake that selected no protocol runs h11 while versions allows it" {
    // The server holds no ALPN list, so it selects neither `h2` nor `http/1.1` of the client's.
    try start_tls(&.{}, &support.protocols_both, "localhost", false);
    try testing.expectEqual(event.Protocol.h11, support.find(.connected).?.connected);
    try testing.expectEqual(null, support.find(.closed));
}

test "RFC 9113 §3.3: with h11 off, a handshake that selected no protocol ends the connection" {
    try tls_support.prepare_configs(&.{}, &support.protocols_h2, "localhost", false);
    support.config = .{ .cpu_features = .none(), .authority = support.authority, .tls = client_config, .protocols = .{ .h11 = false } };
    try connection.init(&support.config, &support.slots, support.now_seconds, null, .{});
    try tls_support.start_server();
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    try run_handshake();
    // h2 over TLS runs only where ALPN selected it, so no protocol took the handshake.
    try testing.expectEqual(null, support.find(.connected));
    try testing.expect(support.find(.closed) != null);
    // The server never saw the request, so it may go on another connection.
    try testing.expectEqual(.refused, exchange.response.result);
    // The client's Finished goes out before the caller closes, and no alert after it.
    try testing.expect(!connection.should_close());
    support.client_send();
    try testing.expectEqual(true, tls_support.server_flight().?);
    try testing.expectEqual(0, support.to_peer_len);
    try testing.expect(connection.should_close());
}

test "RFC 9846 §5.2: a record that does not authenticate ends the connection with bad_record_mac" {
    try expect_forged_record_refused(&support.protocols_h2);
    try expect_forged_record_refused(&support.protocols_h11);
}

/// A record the server never sealed arrives once `server_protocols` chose h2 or h11, and the
/// client answers it with one bad_record_mac alert before the caller closes.
fn expect_forged_record_refused(server_protocols: []const []const u8) !void {
    try start_tls(server_protocols, &support.protocols_both, "localhost", false);
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    // The server opens the request, so the next record it opens is the client's next one.
    try server_open();
    @memcpy(support.to_client[support.to_client_len..][0..forged_record.len], forged_record);
    support.to_client_len += forged_record.len;
    try support.client_receive();
    try testing.expect(connection.failed);
    // chapulin's unsent alert goes out before the caller closes, one record and nothing after it.
    try testing.expect(!connection.should_close());
    support.client_send();
    try testing.expectEqual(tls.record.alert_record_len, support.to_peer_len);
    try testing.expect(connection.should_close());
    // RFC 9846 §6.2: the server reads the error alert as the end of the connection, and names it.
    const provider = server.provider();
    try testing.expectError(error.TlsFailed, provider.decrypt_record(support.to_peer[0..support.to_peer_len], peer_plain));
    const report = provider.take_alert().?;
    try testing.expectEqual(.bad_record_mac, report.description);
    try testing.expectEqual(.peer, report.origin);
}

test "RFC 9846 §6.1: the server's close_notify ends the exchange awaiting its response" {
    try start_tls(&support.protocols_h2, &support.protocols_both, "localhost", false);
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    const provider = server.provider();
    support.to_client_len += try provider.send_close_notify(support.to_client[support.to_client_len..]);
    try support.client_receive();
    try testing.expectEqual(.closed, exchange.response.result);
    try testing.expect(support.find(.closed) != null);
}

/// RFC 9112 §6.3 rule 8: a response with neither Content-Length nor chunked runs until the close.
const until_close = "HTTP/1.1 200 OK\r\n\r\nhello";

/// Runs `exchange` over TLS in h11, its response running until the close, with the server's
/// close_notify before the close when `notified`.
fn close_delimited(exchange: *Exchange, notified: bool) !void {
    try start_tls(&support.protocols_h11, &support.protocols_h11, "localhost", false);
    _ = try connection.request(&exchange.request, &exchange.response);
    support.client_send();
    try server_seal(until_close);
    if (notified) support.to_client_len += try server.provider().send_close_notify(support.to_client[support.to_client_len..]);
    try support.client_receive();
    connection.transport_closed();
    try support.client_receive();
}

test "RFC 9112 §9.8: over TLS a response that runs until the close is whole only after close_notify" {
    var whole: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    try close_delimited(&whole, true);
    try testing.expectEqual(.response, whole.response.result);
    try testing.expectEqualStrings("hello", whole.response.body_received());
    // RFC 9846 §6.1: with no close_notify, somebody may have cut the connection.
    var cut: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[1] } };
    try close_delimited(&cut, false);
    try testing.expectEqual(.closed, cut.response.result);
}

test "RFC 9846 §4.2.2: the ClientHello goes out on the first send, before any receive" {
    try client_config.init(.{
        .trust = .{ .web_pki = .{ .anchors = &support.anchors, .server_name = "localhost" } },
        .alpn = &support.protocols_both,
        .crypto = support.crypto,
    });
    support.config = .{ .cpu_features = .none(), .authority = support.authority, .tls = client_config };
    try connection.init(&support.config, &support.slots, support.now_seconds, null, .{});
    support.to_peer_len = 0;
    support.client_send();
    try testing.expect(support.to_peer_len > tls_provider.constants.protocol.record_header_len);
    try testing.expectEqual(content_handshake, support.to_peer[0]);
    connection.transport_closed();
    _ = h11;
}

/// A POST's content of several records, within the 65,535 bytes a stream's window starts with
/// (RFC 9113 §6.9.2). Test-only.
var upload: [upload_len]u8 = undefined;
const upload_len: usize = 60_000;
/// The bytes at the end of what the server opened that must be the content's. Test-only.
const content_tail_len: usize = 1024;

test "decision 139: a content queued before the handshake fills the record after the client's Finished" {
    try prepare_tls(&support.protocols_h2, &support.protocols_both, "localhost", false);
    @memset(&upload, 'x');
    var post: Exchange = .{ .request = .{ .method = "POST", .path = "/", .body = &upload }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&post.request, &post.response);
    // The send after the client's handshake completes carries its Finished, then the preface,
    // the head and the content. The server's handshake reads the Finished, and the records of
    // data stay for it to open.
    try run_handshake();
    try testing.expectEqual(upload_len, post.response.body_sent);
    try testing.expectEqual(1, try short_records());
}

/// The records of data the server opens from what the client sent that carry less than the most
/// plaintext a record holds (RFC 9846 §5.1), after it read all of them. Test-only.
fn short_records() !usize {
    const provider = server.provider();
    var offset: usize = 0;
    var short: usize = 0;
    var plaintext_len: usize = 0;
    // Bounded: each pass opens one record.
    for (0..support.to_peer_len) |_| {
        const record = try provider.decrypt_record(support.to_peer[offset..support.to_peer_len], peer_plain[plaintext_len..]);
        if (record.content == .incomplete) break;
        offset += record.consumed;
        plaintext_len += record.plaintext_len;
        if (record.content != .application_data) continue;
        if (record.plaintext_len < tls_provider.constants.protocol.record_plaintext_len_max) short += 1;
    }
    try testing.expectEqual(support.to_peer_len, offset);
    try testing.expect(std.mem.endsWith(u8, peer_plain[0..plaintext_len], upload[0..content_tail_len]));
    return short;
}

test "decision 139: an h2 content goes out over TLS in full records, sealed from the caller's memory" {
    try start_tls(&support.protocols_h2, &support.protocols_both, "localhost", false);
    @memset(&upload, 'x');
    var post: Exchange = .{ .request = .{ .method = "POST", .path = "/", .body = &upload }, .response = .{ .body = &bodies[0] } };
    // The server opens what the client sent with the handshake: its preface and SETTINGS.
    try server_open();
    _ = try connection.request(&post.request, &post.response);
    support.client_send();
    try testing.expectEqual(upload_len, post.response.body_sent);
    // RFC 9846 §5.1: each record but the last carries the most plaintext a record holds. The
    // first holds the head and the start of the content, and each after it one DATA frame.
    try testing.expectEqual(1, try short_records());
}
