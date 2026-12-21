//! More tests of the client over QUIC (`quic_connection.zig`): what a cancel, a response past the
//! caller's memory, a shutdown, a ticket, another protocol and the end of the connection leave
//! each exchange. Split out of `quic_connection_test.zig` for length.
const std = @import("std");
const quic = @import("quic");
const h3 = @import("h3");
const support = @import("quic_test_support.zig");
const internal = @import("quic_connection_internal.zig");
const connection_support = @import("../connection/connection_test_support.zig");
const event = @import("../event.zig");

const testing = std.testing;
const connection = &support.connection;
const Exchange = support.Exchange;

/// Where the tests' exchanges put their responses, outside any stack frame. Test-only.
var bodies: [bodies_count][body_len]u8 = undefined;
const bodies_count: usize = 2;
const body_len: usize = 1024;
/// Rounds that run past the closing period, three times the Probe Timeout (RFC 9000 §10.2).
const closing_rounds: usize = 128;

fn get(body: []u8) Exchange {
    return .{ .request = .{ .method = "GET", .path = "/dns-query" }, .response = .{ .body = body } };
}

test "RFC 9114 §4.1.1: content past the caller's memory ends the exchange, and the server stops" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    // The response never ends, so only the client's STOP_SENDING stops it.
    support.answer_open = true;
    var exchange = get(bodies[0][0..2]);
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    try testing.expectEqual(.too_large, exchange.response.result);
    // RFC 9000 §3.5: the server resets the response it was sending, which closes its stream, and
    // the exchange is reported once the client's stream closed too.
    try testing.expect(support.server.streams.lookup(.{ .value = 0 }) != .live);
    try testing.expectEqual(&exchange.response, support.find(.finished).?.finished.response);
    try testing.expectEqual(&exchange.request, support.find(.finished).?.finished.request);
}

test "issue 106: a content-length past the caller's memory ends the exchange at the head" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    // The head names one byte and none follows, so only the head can end the exchange.
    support.answer_content = "";
    support.answer_malformed = true;
    support.answer_open = true;
    var exchange = get(bodies[0][0..0]);
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    try testing.expectEqual(.too_large, exchange.response.result);
    try testing.expect(support.server.streams.lookup(.{ .value = 0 }) != .live);
}

test "RFC 9114 §4.1.1: a cancelled exchange's stream is reset, and no event reports it" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_answers = false;
    var exchange = get(&bodies[0]);
    const id = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    connection.cancel(id);
    try support.pump(support.rounds_default);
    // RFC 9000 §3.5: the client's STOP_SENDING has the server reset the response it never sent,
    // which closes its stream.
    try testing.expect(support.server.streams.lookup(.{ .value = 0 }) != .live);
    try testing.expectEqual(null, support.find(.finished));
    try testing.expectEqual(.pending, exchange.response.result);
}

/// Content past the server's stream window, so its stream still sends after the response ends
/// (RFC 9000 §4.1). Test-only.
var upload: [upload_len]u8 = undefined;
const upload_len: usize = 600_000;

/// A response body larger than one read of h3's buffer and smaller than `long_answer_len`, so
/// the first reads fit and a later one does not. Test-only.
var partial_body: [partial_body_len]u8 = undefined;
const partial_body_len: usize = 20_000;
const long_answer_len: usize = 40_000;

test "decision 153 ruling 13: content that ends too_large keeps the octets that fit in the caller's memory" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    // Each byte differs from the one before it, so bytes kept from the wrong offset differ.
    for (upload[0..long_answer_len], 0..) |*octet, index| octet.* = @truncate(index);
    support.answer_content = upload[0..long_answer_len];
    // Issue 106: a content-length past the caller's memory ends the exchange at the head, so the
    // answer names none.
    support.answer_unsized = true;
    support.answer_open = true;
    var exchange = get(&partial_body);
    _ = try connection.request(&exchange.request, &exchange.response);
    // Bounded: the congestion window lets the content pass the body after a few round trips.
    for (0..closing_rounds) |_| {
        if (exchange.response.result != .pending) break;
        try support.pump(1);
    }
    try testing.expectEqual(.too_large, exchange.response.result);
    const kept = exchange.response.body_len;
    try testing.expect(kept > 0);
    try testing.expectEqualSlices(u8, upload[0..kept], partial_body[0..kept]);
}

test "RFC 9114 §4.1.1: a cancel after the response resets the stream still sending the content" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.answer_early = true;
    @memset(&upload, 'z');
    var post: Exchange = .{ .request = .{ .method = "POST", .path = "/upload", .body = &upload }, .response = .{ .body = &bodies[0] } };
    const id = try connection.request(&post.request, &post.response);
    // Bounded: the server answers once the request's head arrives.
    for (0..support.rounds_default) |_| {
        if (post.response.result != .pending) break;
        try support.pump(1);
    }
    try testing.expectEqual(.response, post.response.result);
    try testing.expect(support.answers[0].received < upload_len);
    connection.cancel(id);
    try support.pump(support.rounds_default);
    // RFC 9000 §3.1: the RESET_STREAM ends the request's part, so no side's stream reads the
    // caller's content again, and the server's stream closes.
    try testing.expect(support.server.streams.lookup(.{ .value = 0 }) != .live);
    try testing.expect(connection.transport.streams.lookup(.{ .value = 0 }) != .live);
    try testing.expectEqual(null, support.find(.finished));
}

test "RFC 9114 §5.2: a shut-down connection closes with H3_NO_ERROR after its last exchange" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    var exchange = get(&bodies[0]);
    _ = try connection.request(&exchange.request, &exchange.response);
    connection.shutdown();
    var closing_seen = false;
    for (0..closing_rounds) |_| {
        try support.pump(1);
        if (support.find(.closed) == null) continue;
        // RFC 9000 §10.2: the caller closes the flow only once the closing period has run.
        const period_over = connection.transport.termination.state == .closed;
        try testing.expectEqual(period_over, connection.should_close());
        if (!period_over) closing_seen = true;
    }
    try testing.expect(closing_seen);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expect(support.find(.draining) != null and support.find(.closed) != null);
    // RFC 9000 §10.2: the server read the client's CONNECTION_CLOSE.
    try testing.expect(support.server.termination.state != .active);
    try testing.expect(connection.should_close());
    // It ended after its last exchange, not on a failure, and closing its transport keeps it so.
    connection.transport_closed();
    try testing.expect(!connection.failed);
}

test "RFC 9846 §4.7.1: a ticket the server issues is reported, and take_ticket hands it over once" {
    try support.start(&support.alpn_h3, &support.alpn_h3, true);
    try support.pump(support.rounds_default);
    try testing.expect(support.find(.ticket) != null);
    var ticket = connection.take_ticket().?;
    defer ticket.wipe();
    try testing.expect(ticket.identity_len > 0);
    try testing.expectEqual(null, connection.take_ticket());
}

test "decision 111: a connection offered a ticket starts in the ticket's version" {
    try support.start(&support.alpn_h3, &support.alpn_h3, true);
    try support.pump(support.rounds_default);
    var ticket = connection.take_ticket().?;
    defer ticket.wipe();
    try testing.expectEqual(0x0000_0001, ticket.quic_version);
    // RFC 9369 §5: a ticket belongs to the version its connection negotiated, here as though a
    // server had switched that connection to version 2.
    ticket.quic_version = 0x6b33_43cf;
    try support.prepare(&support.alpn_h3, &support.alpn_h3, true);
    try connection.init(&support.config, support.client_pool.storage(), .{ .slots = &support.exchange_slots, .streams = &support.exchange_streams }, support.client_start, connection_support.now_seconds, support.now_ns, .{ .ticket = &ticket, .age_ms = 0 });
    try testing.expectEqual(.v2, connection.session.original_version());
    try testing.expectEqual(.v2, connection.transport.versions.original);
}

test "RFC 9114 §3.1: a handshake that selects another protocol ends the connection before any exchange" {
    const offered = [_][]const u8{ "hq-interop", "h3" };
    try support.start(&offered, &support.alpn_other, false);
    var exchange = get(&bodies[0]);
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    try testing.expectEqual(null, support.find(.connected));
    try testing.expectEqual(.refused, exchange.response.result);
    try testing.expect(support.find(.closed) != null);
    try testing.expectEqual(0, support.answers_len);
}

test "RFC 9204 §4.5.4: a marked path and a never-indexed header go out as literals with the N bit, and nothing else changes" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_answers = false;
    const path = "/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE";
    const fields = [_]event.Header{.{ .name = "accept", .value = "application/dns-message" }};
    const marks = [_]event.Header{.{ .name = "authorization", .value = "secret" }};
    const all = fields ++ marks;
    var marked: Exchange = .{
        .request = .{ .method = "GET", .path = path, .headers = &fields, .never_indexed = .{ .path = true, .headers = &marks } },
        .response = .{ .body = &bodies[0] },
    };
    var plain: Exchange = .{ .request = .{ .method = "GET", .path = path, .headers = &all }, .response = .{ .body = &bodies[1] } };
    _ = try connection.request(&marked.request, &marked.response);
    _ = try connection.request(&plain.request, &plain.response);
    try support.pump(support.rounds_default);
    const marked_frames = connection.streams[0].prefix[0..connection.streams[0].prefix_len];
    const plain_frames = connection.streams[1].prefix[0..connection.streams[1].prefix_len];
    try testing.expectEqual(plain_frames.len, marked_frames.len);
    var differing: usize = 0;
    for (marked_frames, plain_frames) |with, without| {
        if (with == without) continue;
        differing += 1;
        // RFC 9204 §4.5.4: the pattern 01, then N, then T; the N bit is 0x20.
        try testing.expectEqual(n_bit, with ^ without);
        try testing.expect(with & n_bit != 0);
    }
    // The path's line and the never-indexed header; the other header is the same in both.
    try testing.expectEqual(2, differing);
}

/// RFC 9204 §4.5.4: the N bit of a literal field line with a name reference. Test-only.
const n_bit: u8 = 0x20;

test "RFC 9000 §10.2: the server's CONNECTION_CLOSE ends the exchange awaiting its response" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_answers = false;
    var exchange = get(&bodies[0]);
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    quic.Connection.initiate_close(&support.server, .{ .layer = .application, .error_code = h3.constants.protocol.error_internal, .frame_type = null, .reason = "" });
    try support.pump(support.rounds_default);
    try testing.expectEqual(.closed, exchange.response.result);
    try testing.expect(support.find(.closed) != null);
}

test "the transport's close ends a written exchange closed and a waiting one refused, once" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_answers = false;
    var written = get(&bodies[0]);
    _ = try connection.request(&written.request, &written.response);
    try support.pump(support.rounds_default);
    var waiting = get(&bodies[1]);
    _ = try connection.request(&waiting.request, &waiting.response);
    connection.transport_closed();
    try support.collect();
    try testing.expectEqual(.closed, written.response.result);
    try testing.expectEqual(.refused, waiting.response.result);
    try testing.expect(support.find(.closed) != null);
    try testing.expect(connection.should_close());
    connection.transport_closed();
    try testing.expectError(error.ConnectionClosed, connection.request(&waiting.request, &waiting.response));
}

test "RFC 9000 §10.2: an active connection that fails makes its CONNECTION_CLOSE due, with INTERNAL_ERROR" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    try support.pump(support.rounds_default);
    try testing.expect(!quic.Connection.close_due(&connection.transport));
    // A failure no h3 or QUIC rule closed, as the loss timer's refusals are.
    internal.fail(connection);
    try testing.expect(connection.failed);
    try testing.expect(quic.Connection.close_due(&connection.transport));
    try support.pump(support.rounds_default);
    try testing.expect(support.server.termination.state != .active);
}
