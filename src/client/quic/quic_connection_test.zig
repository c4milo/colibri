//! The tests of the client over QUIC (`quic_connection.zig`, `quic_connection_h3.zig`): exchanges
//! go out as h3 request streams to an h3 server over QUIC in the same process, and what it answers
//! comes back as each exchange's outcome.
const std = @import("std");
const h3 = @import("h3");
const quic = @import("quic");
const constants = @import("../constants.zig");
const support = @import("quic_test_support.zig");
const slots_module = @import("../slots.zig");
const quic_streamed = @import("quic_connection_streamed.zig");
const event = @import("../event.zig");

const testing = std.testing;
const connection = &support.connection;
const Exchange = support.Exchange;

const ok: u16 = 200;

/// Where the tests' exchanges put their responses, outside any stack frame. Test-only.
var bodies: [bodies_count][body_len]u8 = undefined;
var values: [values_len]u8 = undefined;
const bodies_count: usize = 2;
const body_len: usize = 1024;
const values_len: usize = 64;

test "RFC 9114 §4.1: a GET goes out on stream 0, and its response fills the exchange" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    var exchange: Exchange = .{
        .request = .{ .method = "GET", .path = "/dns-query" },
        .response = .{ .body = &bodies[0], .headers = .{ .buffer = &values } },
    };
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    try testing.expectEqual(event.Protocol.h3, support.find(.connected).?.connected);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(ok, @intFromEnum(exchange.response.status));
    try testing.expectEqualStrings("hello", exchange.response.body_received());
    try testing.expectEqualStrings("application/dns-message", exchange.response.headers.get("content-type").?);
    // RFC 9000 §2.1: the client's first bidirectional stream is 0.
    try testing.expectEqual(0, support.answers[0].id);
    try testing.expectEqualStrings("/dns-query", support.answers[0].path[0..support.answers[0].path_len]);
    _ = h3;
}

test "RFC 9114 §4.1: a trailer section goes to the response's trailers, apart from its headers" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.answer_content = "";
    support.answer_trailer = .{ .name = "grpc-status", .value = "0" };
    var trailer_buffer: [64]u8 = undefined;
    var exchange: Exchange = .{
        .request = .{ .method = "GET", .path = "/dns-query" },
        .response = .{ .body = &bodies[0], .headers = .{ .buffer = &values }, .trailers = .{ .buffer = &trailer_buffer } },
    };
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqualStrings("0", exchange.response.trailers.get("grpc-status").?);
    try testing.expectEqual(null, exchange.response.headers.get("grpc-status"));
}

/// Content past the server's stream window, so it goes out only as the server grants more (RFC
/// 9000 §4.1). Test-only.
var upload: [upload_len]u8 = undefined;
const upload_len: usize = 600_000;

test "RFC 9000 §21.4: the client draws the intervals of the packet numbers it skips at start" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    try testing.expect(quic.connection.space_at(&connection.transport, .application).skips != null);
    // Only the 1-RTT space skips.
    try testing.expectEqual(null, quic.connection.space_at(&connection.transport, .initial).skips);
    try testing.expectEqual(null, quic.connection.space_at(&connection.transport, .handshake).skips);
}

test "decision 143: the client's QUIC connection runs BBRv3 by default, with probe waits from the program's source" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    const state = connection.transport.recovery.congestion.state;
    try testing.expectEqual(.bbr, std.meta.activeTag(state));
    try testing.expect(state.bbr.bandwidth_probe_waits != 0);
}

/// A source that writes the bytes 0, 1, 2 and on, so a value drawn from it shows where it came
/// from. Test-only.
const Counter = struct {
    next: u8 = 0,

    fn fill(self: *Counter, octets: []u8) void {
        for (octets) |*octet| {
            octet.* = self.next;
            self.next +%= 1;
        }
    }
};
threadlocal var counter: Counter align(@alignOf(Counter)) = .{};

test "decision 175: the client draws its BBR probe waits from the context in its TLS values" {
    try support.prepare(&support.alpn_h3, &support.alpn_h3, false);
    const stdx = @import("stdx");
    counter = .{};
    support.client_tls.crypto = stdx.crypto.init(.target(), @FieldType(stdx.crypto.Context, "random").init(&counter, Counter.fill));
    try support.init_connection(support.client_pool.storage());
    // The connection's first two draws are the intervals of its skips and then its probe waits,
    // each eight bytes, which `std.Random.int` reads little-endian.
    const probe_waits = connection.transport.recovery.congestion.state.bbr.bandwidth_probe_waits;
    try testing.expectEqual(@as(u64, 0x0f0e_0d0c_0b0a_0908), probe_waits);
}

test "RFC 9000 §4.1: a POST's content goes out whole as the server grants more, and it is answered" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    @memset(&upload, 'x');
    var post: Exchange = .{ .request = .{ .method = "POST", .path = "/upload", .body = &upload }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&post.request, &post.response);
    try support.pump(support.rounds_default * 4);
    try testing.expectEqual(upload_len, support.answers[0].received);
    // RFC 9110 §8.6: the client names the content's length; RFC 9114 §4.3.1: over h3, https.
    try testing.expectEqual(upload_len, support.answers[0].content_length.?);
    try testing.expect(support.answers[0].https);
    try testing.expectEqual(.response, post.response.result);
    try testing.expectEqual(upload_len, post.response.body_sent);
}

test "RFC 9000 §3.1: an answered exchange is not reported while its stream may still send its content" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.answer_early = true;
    @memset(&upload, 'y');
    var post: Exchange = .{ .request = .{ .method = "POST", .path = "/upload", .body = &upload }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&post.request, &post.response);
    var answered_while_live = false;
    for (0..support.rounds_default * 4) |_| {
        try support.pump(1);
        const live = connection.transport.streams.lookup(.{ .value = 0 }) == .live;
        if (post.response.status == .ok and live) answered_while_live = true;
        // The caller's content is read until the stream closes, so no event frees it sooner.
        if (live) try testing.expectEqual(null, support.find(.finished));
    }
    try testing.expect(answered_while_live);
    try testing.expectEqual(&post.response, support.find(.finished).?.finished.response);
    try testing.expectEqual(&post.request, support.find(.finished).?.finished.request);
}

test "decision 153 ruling 3: over h3, an empty piece of a request not yet written is taken with its head" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    try support.pump(support.rounds_default);
    try testing.expect(support.find(.connected) != null);
    var exchange: Exchange = .{ .request = .{ .method = "PUT", .path = "/object", .streamed = .{ .request = true } }, .response = .{ .body = &bodies[0] } };
    const id = try connection.request(&exchange.request, &exchange.response);
    // The request has no stream yet. A `body_taken` event would end the pool's moves of the
    // request, so the connection holds the piece until the stream opens.
    try connection.write_body(id, "", false);
    const slot = connection.slots.of_id(id).?;
    try testing.expect(slot.stage == .queued and slot.piece_held and !slot.body_taken_unreported);
    // One send opens the stream. The piece holds no byte that QUIC may send again (RFC 9000
    // §13.3), so the connection gives it up before the server acknowledges the head.
    var datagram: [quic.constants.protocol.datagram_len_max]u8 = undefined;
    try testing.expect(connection.send(&datagram, support.now_ns) != null);
    try testing.expect(slot.stage == .sent and !slot.piece_held and slot.body_taken_unreported);
    try support.collect();
    try testing.expect(support.find(.body_taken) != null and !slot.body_taken_unreported);
}

test "RFC 9114 §4.1.1: H3_REQUEST_REJECTED ends an exchange refused, and another code ends it reset" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_answers = false;
    var first: Exchange = .{ .request = .{ .method = "GET", .path = "/a" }, .response = .{ .body = &bodies[0] } };
    var second: Exchange = .{ .request = .{ .method = "GET", .path = "/b" }, .response = .{ .body = &bodies[1] } };
    _ = try connection.request(&first.request, &first.response);
    _ = try connection.request(&second.request, &second.response);
    try support.pump(support.rounds_default);
    support.server_h3.cancel(&support.server, 0, h3.constants.protocol.error_request_rejected);
    support.server_h3.cancel(&support.server, 4, h3.constants.protocol.error_internal);
    try support.pump(support.rounds_default);
    try testing.expectEqual(.refused, first.response.result);
    try testing.expectEqual(.reset, second.response.result);
    try testing.expectEqual(h3.constants.protocol.error_internal, second.response.error_code);
}

test "RFC 9114 §5.2: a GOAWAY refuses the exchanges at or past its stream, and the connection drains" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_answers = false;
    var first: Exchange = .{ .request = .{ .method = "GET", .path = "/a" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&first.request, &first.response);
    try support.pump(support.rounds_default);
    // The server took stream 0 alone, so its GOAWAY names stream 4, which the second exchange
    // then opens or would open: the server processes none of it.
    try support.server_h3.shutdown(&support.server, support.now_ns);
    var second: Exchange = .{ .request = .{ .method = "GET", .path = "/b" }, .response = .{ .body = &bodies[1] } };
    _ = try connection.request(&second.request, &second.response);
    try support.pump(support.rounds_default);
    try testing.expect(support.find(.draining) != null);
    try testing.expectEqual(.refused, second.response.result);
    var third: Exchange = .{ .request = .{ .method = "GET", .path = "/c" }, .response = .{ .body = &bodies[1] } };
    try testing.expectError(error.Draining, connection.request(&third.request, &third.response));
    // The exchange the server took is still answered.
    support.server_answers = true;
    try support.pump(support.rounds_default);
    try testing.expectEqual(.response, first.response.result);
}

test "RFC 9114 §4.1: interim responses are counted, and the final one gives the status" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.answer_interims = 2;
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    try testing.expectEqual(2, exchange.response.interims);
    try testing.expectEqual(ok, @intFromEnum(exchange.response.status));
    try testing.expectEqualStrings("hello", exchange.response.body_received());
}

test "RFC 9114 §4.1.2: content shorter than its content-length is malformed, and ends the exchange so" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.answer_malformed = true;
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = &bodies[0] } };
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default);
    // The content arrived before the stream's end showed its length was wrong, so the outcome,
    // not the content, says what the response was.
    try testing.expectEqual(.malformed, exchange.response.result);
}

test "RFC 9000 §4.6: an exchange past the server's stream limit waits for its MAX_STREAMS" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    support.server_streams_bidi = 1;
    var first: Exchange = .{ .request = .{ .method = "GET", .path = "/a" }, .response = .{ .body = &bodies[0] } };
    var second: Exchange = .{ .request = .{ .method = "GET", .path = "/b" }, .response = .{ .body = &bodies[1] } };
    _ = try connection.request(&first.request, &first.response);
    _ = try connection.request(&second.request, &second.response);
    try support.pump(support.rounds_default * 2);
    try testing.expectEqual(.response, first.response.result);
    try testing.expectEqual(.response, second.response.result);
    // RFC 9000 §2.1: the second opened stream 4 once the server allowed a second stream.
    try testing.expectEqual(4, support.answers[1].id);
}

/// Receive pools smaller than the default: one that holds the longest DNS answer over DoQ, and one
/// smaller than the window of an h3 unidirectional stream. Test-only.
const answer_pool_len: usize = 66_560;
const small_pool_len: usize = 32_768;
const AnswerPool = quic.ReceivePool(.{ .capacity = answer_pool_len });
const SmallPool = quic.ReceivePool(.{ .capacity = small_pool_len });
var answer_pool: AnswerPool align(@alignOf(AnswerPool)) = undefined;
var small_pool: SmallPool align(@alignOf(SmallPool)) = undefined;

test "RFC 9000 §4.1: every window the client advertises fits the receive pool its caller placed" {
    try support.start_with_pool(answer_pool.storage(), &support.alpn_h3, &support.alpn_h3, false);
    var granted = connection.transport.local_parameters;
    try testing.expectEqual(answer_pool_len, granted.initial_max_data);
    // Decision 153 ruling 11: a request stream gets one stream's window, which the pool holds.
    try testing.expectEqual(constants.policy.quic_stream_window, granted.initial_max_stream_data_bidi_local);
    try testing.expectEqual(constants.policy.quic_stream_window, granted.initial_max_stream_data_uni);
    connection.transport_closed();
    try support.start_with_pool(small_pool.storage(), &support.alpn_h3, &support.alpn_h3, false);
    granted = connection.transport.local_parameters;
    try testing.expectEqual(small_pool_len, granted.initial_max_data);
    try testing.expectEqual(small_pool_len, granted.initial_max_stream_data_bidi_local);
    try testing.expectEqual(small_pool_len, granted.initial_max_stream_data_uni);
}

/// A response three times the small pool, which arrives only as the client reads the pool and
/// grants the server more (RFC 9000 §4.1). Test-only.
const long_answer_len: usize = 100_000;
var long_answer: [long_answer_len]u8 = undefined;
var long_body: [long_answer_len]u8 = undefined;

test "RFC 9000 §4.1: a response longer than the receive pool arrives whole as the client grants more" {
    try support.start_with_pool(small_pool.storage(), &support.alpn_h3, &support.alpn_h3, false);
    for (&long_answer, 0..) |*octet, index| octet.* = @truncate(index);
    support.answer_content = &long_answer;
    var exchange: Exchange = .{ .request = .{ .method = "GET", .path = "/long" }, .response = .{ .body = &long_body } };
    _ = try connection.request(&exchange.request, &exchange.response);
    try support.pump(support.rounds_default * 8);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqualSlices(u8, &long_answer, exchange.response.body_received());
}

/// The most exchanges one connection holds (decision 186), one exchange more, and their slots,
/// request streams and bodies. Test-only.
const wide_held: usize = constants.limits.connection_requests_max;
const wide_body_len: usize = 16;
var wide_slots: [wide_held]slots_module.Slot align(@alignOf(slots_module.Slot)) = undefined;
var wide_streams: [wide_held]quic_streamed.RequestStream align(@alignOf(quic_streamed.RequestStream)) = undefined;
var wide: [wide_held + 1]Exchange align(@alignOf(Exchange)) = undefined;
var wide_bodies: [wide_held + 1][wide_body_len]u8 = undefined;

/// Starts a connection with `wide_slots`, whose server lets it open a stream for each one (RFC
/// 9000 §4.6), and prepares each of `wide`.
fn start_wide() !void {
    try support.prepare(&support.alpn_h3, &support.alpn_h3, false);
    support.server_streams_bidi = wide_held;
    try support.init_connection_in(support.client_pool.storage(), .{ .slots = &wide_slots, .streams = &wide_streams });
    for (&wide, &wide_bodies) |*exchange, *body| exchange.* = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = body } };
}

test "decision 186: an h3 connection holds the requests its memory holds, refuses one more, and each is answered" {
    try start_wide();
    for (wide[0..wide_held]) |*exchange| _ = try connection.request(&exchange.request, &exchange.response);
    try testing.expectError(error.Full, connection.request(&wide[wide_held].request, &wide[wide_held].response));
    try support.pump(support.rounds_default * 2);
    for (wide[0..wide_held]) |*exchange| {
        try testing.expectEqual(.response, exchange.response.result);
        try testing.expectEqualStrings("hello", exchange.response.body_received());
    }
    // RFC 9000 §2.1: the client's bidirectional streams are 0, 4, 8 and so on, one a request.
    try testing.expectEqual(wide_held, support.answers_len);
    try testing.expectEqual(stream_id_step * (wide_held - 1), support.answers[wide_held - 1].id);
}
/// RFC 9000 §2.1: the two low bits of a stream ID are its type, so a type's IDs are 4 apart.
const stream_id_step: u64 = 4;

test "decision 186: one send opens the stream of each request that waits" {
    try start_wide();
    try support.pump(support.rounds_default);
    try testing.expect(support.find(.connected) != null);
    for (wide[0..wide_held]) |*exchange| _ = try connection.request(&exchange.request, &exchange.response);
    try testing.expectEqual(wide_held, connection.slots.count(.queued));
    var datagram: [quic.constants.protocol.datagram_len_max]u8 = undefined;
    try testing.expect(connection.send(&datagram, support.now_ns) != null);
    try testing.expectEqual(0, connection.slots.count(.queued));
}

test "RFC 9000 §4.6: a server's bidirectional stream is past the count of zero that the client advertises" {
    try support.start(&support.alpn_h3, &support.alpn_h3, false);
    try support.pump(support.rounds_default);
    // RFC 9000 §18.2: the client lets the server open no bidirectional stream.
    try testing.expectEqual(0, support.server.peer_parameters.?.initial_max_streams_bidi);
    // A server that passes the count: it opens such a stream, and ends it with no byte.
    try testing.expect(support.server.streams.raise_local_limit(.bidirectional, 1));
    const id = try quic.Connection.open_stream(&support.server, .bidirectional);
    try quic.Connection.supply(&support.server, id, 0, true);
    try support.pump(support.rounds_default);
    // The client's QUIC closes the connection with STREAM_LIMIT_ERROR, and opens no stream for
    // h3 to judge by RFC 9114 §6.1.
    try testing.expectEqual(quic.error_code.stream_limit_error, connection.transport.pending_close.?.error_code);
    try testing.expectEqual(.transport, connection.transport.pending_close.?.layer);
    try testing.expectEqual(null, connection.h3.failure);
    try testing.expect(connection.transport.streams.lookup(id) == .unopened);
}
