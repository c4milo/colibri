//! The tests of the server's TLS half (`connection_tls.zig`): a colibri client runs the handshake
//! against the connection in memory, and ALPN's choice serves h2 or h11 over the records.
const std = @import("std");
const h2 = @import("h2");
const tls = @import("tls");
const http = @import("http");
const support = @import("connection_test_support.zig");

const testing = std.testing;
const connection = &support.connection;

const ok: http.Status = .ok;
/// The client connection preface, then an empty SETTINGS frame (RFC 9113 §3.4).
const client_preface = h2.constants.protocol.client_preface ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
/// A HEADERS frame on stream 1 ending it, whose block is the static table's `:method: GET` (2),
/// `:scheme: https` (7) and `:path: /` (4), each an indexed field line (RFC 7541 §6.1, Appendix A).
const get_frame = "\x00\x00\x03\x01\x05\x00\x00\x00\x01\x82\x87\x84";
/// The bytes a forged record carries after its header: space for a content type and a 16-byte
/// tag. Test-only.
const forged_octets_len: usize = 32;
/// Bytes that are no record chapulin will open: an application_data header over bytes no key
/// sealed (RFC 9846 §5.2). Test-only.
const forged_record = "\x17\x03\x03\x00" ++ [1]u8{forged_octets_len} ++ "\x00" ** forged_octets_len;

/// A frame's header: a length of three bytes, big-endian, then its type and its flags (RFC 9113
/// §4.1).
const length_len: usize = 3;
const type_index: usize = length_len;
const flags_index: usize = length_len + 1;

/// The first DATA frame of `frames`, or null. Test-only.
fn data_frame(frames: []const u8) ?[]const u8 {
    var rest = frames;
    // Bounded: each pass drops a frame's header at least.
    for (0..frames.len) |_| {
        if (rest.len < h2.constants.protocol.frame_header_len) return null;
        const frame_len = h2.constants.protocol.frame_header_len + std.mem.readInt(u24, rest[0..length_len], .big);
        if (rest[type_index] == h2.constants.protocol.frame_type_data) return rest[0..frame_len];
        rest = rest[frame_len..];
    }
    return null;
}

test "RFC 7301 §3.2: ALPN's h2 serves the connection, and a response comes back sealed" {
    try support.start_tls(&support.protocols_both, &support.protocols_h2);
    try testing.expectEqual(.h2, connection.protocol().?);
    try testing.expectEqualStrings("localhost", connection.server_name().?);
    const received = try support.receive_sealed(client_preface ++ get_frame);
    const head = received.event.?.request;
    try testing.expectEqual(1, head.id.number);
    try testing.expectEqualStrings("https", head.scheme.?);
    try connection.respond(1, .{ .status = ok, .end = false });
    try testing.expectEqual(5, try connection.write_body(1, .{ .bytes = "hello", .end = true }));
    const data = data_frame(try support.open_sent()).?;
    // The connection goes on, so no close_notify follows the response.
    try testing.expect(!support.client_saw_alert);
    try testing.expectEqual(h2.constants.protocol.flag_end_stream, data[flags_index]);
    try testing.expectEqualStrings("hello", data[h2.constants.protocol.frame_header_len..]);
}

test "RFC 9113 §3.4: the SETTINGS goes first when a request comes in the flight of the client's Finished" {
    try support.begin_tls(&support.protocols_both, &support.protocols_h2);
    var to_server_len: usize = 0;
    // The client's flights until it completes, which the second does. The server reads the first.
    for (0..client_flights_max) |_| {
        const progress = try support.client.handshake(support.to_client[0..support.to_client_len], support.input[to_server_len..]);
        support.take_to_client(progress.consumed);
        to_server_len += progress.written;
        if (support.client.state.completed) break;
        const received = try connection.receive(support.input[0..to_server_len], support.now_ns);
        @memmove(support.input[0 .. to_server_len - received.consumed], support.input[received.consumed..to_server_len]);
        to_server_len -= received.consumed;
        support.to_client_len += connection.send(support.to_client[support.to_client_len..], support.now_ns);
    }
    try testing.expect(support.client.state.completed);
    // A client need not wait for the server's preface, so its own and a request can follow its
    // Finished in one flight (RFC 9113 §3.4), and the server reads them with the Finished.
    to_server_len = try support.seal_all(to_server_len, client_preface ++ get_frame);
    const received = try connection.receive(support.input[0..to_server_len], support.now_ns);
    try testing.expectEqual(1, received.event.?.request.id.number);
    try connection.respond(1, .{ .status = ok, .end = true });
    const opened = try support.open_sent();
    // RFC 9113 §3.4: the SETTINGS frame "MUST be the first frame the server sends".
    try testing.expectEqual(h2.constants.protocol.frame_type_settings, opened[type_index]);
    try testing.expectEqual(0, opened[flags_index]);
}

/// The flights a client sends in a full handshake: its ClientHello, then its Finished.
const client_flights_max: usize = 2;

test "decision 88: ALPN's http/1.1 serves h11, and the close_notify follows the last response" {
    try support.start_tls(&support.protocols_both, &support.protocols_h11);
    try testing.expectEqual(.h11, connection.protocol().?);
    const received = try support.receive_sealed("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    const head = received.event.?.request;
    // RFC 9112 §3.3: a secured connection's target URI has the https scheme.
    try testing.expectEqualStrings("https", head.scheme.?);
    try connection.respond(head.id.number, .{ .status = ok, .end = true });
    const opened = try support.open_sent();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\ncontent-length: 0\r\nConnection: close\r\n\r\n", opened);
    // RFC 9112 §9.8, RFC 9846 §6.1: the server closes after the exchange of closure alerts starts.
    try testing.expect(support.client_saw_alert);
    try testing.expect(connection.should_close());
}

test "RFC 9846 §6.1: the peer's close_notify ends its data, and this side's follows" {
    try support.start_tls(&support.protocols_both, &support.protocols_h11);
    const provider = support.client.provider();
    const close_len = try provider.send_close_notify(&support.input);
    const received = try connection.receive(support.input[0..close_len], support.now_ns);
    try testing.expectEqual(close_len, received.consumed);
    try testing.expectEqual(null, received.event);
    try testing.expect(!connection.should_close());
    _ = try support.open_sent();
    try testing.expect(support.client_saw_alert);
    try testing.expect(connection.should_close());
}

/// A PING frame of eight zero bytes, which a receiver must answer (RFC 9113 §6.7).
const ping_frame = "\x00\x00\x08\x06\x00\x00\x00\x00\x00" ++ "\x00" ** h2.constants.protocol.ping_len;

test "RFC 9846 §6.1: after the close_notify, a frame that an earlier record left unread gets no answer" {
    try support.start_tls(&support.protocols_both, &support.protocols_h2);
    // The request is the event of this read, and the PING behind it waits for the next one.
    const received = try support.receive_sealed(client_preface ++ get_frame ++ ping_frame);
    try testing.expectEqual(1, received.event.?.request.id.number);
    try connection.respond(1, .{ .status = ok, .end = true });
    connection.shutdown();
    // The response and the GOAWAY, then the close_notify: no request is open.
    _ = try support.open_sent();
    try testing.expect(support.client_saw_alert);
    try testing.expect(connection.close_sent);
    const done = try connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(1, done.event.?.done.id.number);
    const quiet = try connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(null, quiet.event);
    // The PING's answer cannot be sealed, so none is queued, and the record layer has not failed.
    try testing.expectEqual(0, connection.send(support.to_client[support.to_client_len..], support.now_ns));
    try testing.expect(!connection.session.h2.tls_failed);
    try testing.expect(connection.should_close());
}

test "RFC 7301 §3.2: a handshake with no protocol in common ends with the server's alert" {
    try support.server_config.init(.{
        .identities = &support.identities,
        .cookie_key = &support.cookie_key,
        .alpn = &support.protocols_h2,
        .crypto = support.crypto,
    });
    try support.client_config.init(.{
        .trust = .{ .web_pki = .{ .anchors = &support.anchors, .server_name = "localhost" } },
        .alpn = &support.protocols_h11,
        .crypto = support.crypto,
    });
    support.config = .{ .cpu_features = .none(), .tls = &support.server_config };
    try connection.init(&support.config, &support.tls_session, support.now_seconds, 0);
    try support.client.start(&support.client_config, support.now_seconds, null);
    const hello = try support.client.handshake(&.{}, &support.input);
    try testing.expectError(error.ConnectionFailed, connection.receive(support.input[0..hello.written], support.now_ns));
    try testing.expectEqual(null, connection.protocol());
    try testing.expect(!connection.should_close());
    const sent = connection.send(&support.output, support.now_ns);
    // RFC 9846 §6.2: the alert is the last record, and nothing follows it.
    try testing.expect(sent > support.record_header_len);
    try testing.expectEqual(support.content_alert, support.output[0]);
    try testing.expect(connection.should_close());
}

test "RFC 9846 §5.2: a record that does not authenticate ends the connection with bad_record_mac" {
    try expect_forged_record_refused(&support.protocols_h2);
    try expect_forged_record_refused(&support.protocols_h11);
}

/// A record the client never sealed arrives once `client_protocols` chose h2 or h11, and the
/// server answers it with one bad_record_mac alert before the caller closes.
fn expect_forged_record_refused(client_protocols: []const []const u8) !void {
    try support.start_tls(&support.protocols_both, client_protocols);
    @memcpy(support.input[0..forged_record.len], forged_record);
    try testing.expectError(error.ConnectionFailed, connection.receive(support.input[0..forged_record.len], support.now_ns));
    // chapulin's unsent alert goes out before the caller closes, one record and nothing after it.
    try testing.expect(!connection.should_close());
    const sent = connection.send(support.to_client[support.to_client_len..], support.now_ns);
    try testing.expectEqual(tls.record.alert_record_len, sent);
    support.to_client_len += sent;
    try testing.expect(connection.should_close());
    // RFC 9846 §6.2: the client reads the error alert as the end of the connection, and names it.
    _ = try support.open_sent();
    const provider = support.client.provider();
    const report = provider.take_alert().?;
    try testing.expectEqual(.bad_record_mac, report.description);
    try testing.expectEqual(.peer, report.origin);
    try testing.expectError(error.ConnectionClosed, connection.respond(1, .{ .status = ok, .end = true }));
    // RFC 9846 §6: nothing more is read after the failure.
    const after = try connection.receive(support.input[0..forged_record.len], support.now_ns);
    try testing.expectEqual(0, after.consumed);
}

test "RFC 9846 §6: a record that fails while a response waits to be sealed sends the alert alone, and closes" {
    try support.start_tls(&support.protocols_both, &support.protocols_h2);
    _ = try support.receive_sealed(client_preface ++ get_frame);
    // The response waits in the output, unsealed, when the forged record arrives. Its `done`
    // comes first, and then the record is read.
    try connection.respond(1, .{ .status = ok, .end = true });
    @memcpy(support.input[0..forged_record.len], forged_record);
    const first = try connection.receive(support.input[0..forged_record.len], support.now_ns);
    try testing.expectEqual(0, first.consumed);
    try testing.expectEqual(.done, std.meta.activeTag(first.event.?));
    try testing.expectError(error.ConnectionFailed, connection.receive(support.input[0..forged_record.len], support.now_ns));
    const sent = connection.send(support.to_client[support.to_client_len..], support.now_ns);
    try testing.expectEqual(tls.record.alert_record_len, sent);
    try testing.expect(connection.should_close());
}

test "RFC 9846 §9.2: a configuration chapulin cannot serve from is refused at the start" {
    try support.server_config.init(.{ .cookie_key = &support.cookie_key, .alpn = &support.protocols_h2, .crypto = support.crypto });
    support.config = .{ .cpu_features = .none(), .tls = &support.server_config };
    try testing.expectError(error.TlsRefused, connection.init(&support.config, &support.tls_session, support.now_seconds, 0));
}

test "RFC 9846 §4.1: the handshake waits for space for a whole flight, and answers before a request" {
    try support.server_config.init(.{
        .identities = &support.identities,
        .cookie_key = &support.cookie_key,
        .alpn = &support.protocols_both,
        .crypto = support.crypto,
    });
    try support.client_config.init(.{
        .trust = .{ .web_pki = .{ .anchors = &support.anchors, .server_name = "localhost" } },
        .alpn = &support.protocols_h11,
        .crypto = support.crypto,
    });
    support.config = .{ .cpu_features = .none(), .tls = &support.server_config };
    try connection.init(&support.config, &support.tls_session, support.now_seconds, 0);
    // RFC 9110 §3.4: no request has arrived, so there is none to answer.
    try testing.expectError(error.RequestUnknown, connection.respond(1, .{ .status = ok, .end = true }));
    try testing.expectError(error.RequestUnknown, connection.write_body(1, .{ .bytes = "x", .end = true }));
    try testing.expectError(error.RequestUnknown, connection.write_trailers(1, &.{}));
    try support.client.start(&support.client_config, support.now_seconds, null);
    const hello = try support.client.handshake(&.{}, &support.input);
    connection.output_len = support.server_constants.limits.output_len - support.server_constants.limits.flight_len_max + 1;
    const waiting = try connection.receive(support.input[0..hello.written], support.now_ns);
    try testing.expectEqual(0, waiting.consumed);
    connection.output_len = 0;
    const flight = try connection.receive(support.input[0..hello.written], support.now_ns);
    try testing.expectEqual(hello.written, flight.consumed);
    try testing.expect(connection.output_len > 0);
}

test "RFC 9846 §6.1: a transport that closed ends the connection, and its secrets are wiped" {
    try support.start_tls(&support.protocols_both, &support.protocols_h11);
    _ = try support.receive_sealed("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    try testing.expect(!connection.should_close());
    // Idempotent: the second call leaves the connection as the first did.
    for (0..2) |_| {
        connection.transport_closed();
        try testing.expect(connection.should_close());
        try testing.expectEqual(null, (try connection.receive(&.{}, support.now_ns)).event);
        try testing.expectEqual(0, connection.send(&support.output, support.now_ns));
        try testing.expectEqual(.closed, connection.tls_session.?.server.session.state());
        try testing.expectError(error.ConnectionClosed, connection.respond(1, .{ .status = ok, .end = true }));
    }
}

/// A request with content, then DATA frames of the largest payload colibri advertises, which
/// straddle the client's records, each of the largest plaintext. Test-only.
const upload_frames: usize = 3;
var upload: [upload_len]u8 = undefined;
const upload_len: usize = upload_frames * (h2.constants.protocol.frame_header_len + h2.constants.limits.frame_size_max);
/// A HEADERS frame on stream 1 that leaves it open, whose block is the static table's
/// `:method: POST` (3), `:scheme: https` (7) and `:path: /` (4) (RFC 7541 Appendix A).
const post_frame = "\x00\x00\x03\x01\x04\x00\x00\x00\x01\x83\x87\x84";

test "RFC 9846 §5.2: records open while a frame waits for its last octets, so content arrives whole" {
    try support.start_tls(&support.protocols_both, &support.protocols_h2);
    // The DATA frames start a record, so a whole record holds all of a frame but its last 9
    // bytes, and the next record opens only into space for what follows its header.
    var sealed_len = try support.seal_all(0, client_preface ++ post_frame);
    var writer = h2.core.Writer.init(&upload);
    var content: [h2.constants.limits.frame_size_max]u8 = @splat('u');
    for (0..upload_frames) |index| try h2.frame.write_data(&writer, 1, &content, index + 1 == upload_frames, 0);
    sealed_len = try support.seal_all(sealed_len, writer.written());
    var consumed: usize = 0;
    var received_len: usize = 0;
    var ended = false;
    // Bounded: each pass takes a record or reports an event, or the connection is stuck.
    for (0..sealed_len) |_| {
        const received = try connection.receive(support.input[consumed..sealed_len], support.now_ns);
        consumed += received.consumed;
        _ = connection.send(&support.output, support.now_ns);
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        if (event == .body) {
            received_len += event.body.bytes.len;
            ended = event.body.end;
        }
    }
    try testing.expectEqual(sealed_len, consumed);
    try testing.expectEqual(upload_frames * h2.constants.limits.frame_size_max, received_len);
    try testing.expect(ended);
}

test "RFC 9113 §6.8: a shutdown asked for during the handshake reaches the protocol ALPN opens" {
    try support.begin_tls(&support.protocols_both, &support.protocols_both);
    connection.shutdown();
    try support.run_handshake();
    try testing.expectEqual(.h2, connection.protocol().?);
    // h2 queues its GOAWAY, naming no stream, since the peer opened none.
    try testing.expectEqual(0, connection.session.h2.streams.goaway_sent_last_id.?);
    // RFC 9112 §9.6: h11, with no request open, ends at once.
    try support.begin_tls(&support.protocols_h11, &support.protocols_h11);
    connection.shutdown();
    try support.run_handshake();
    try testing.expectEqual(.h11, connection.protocol().?);
    try testing.expect(connection.stopped);
}

/// A request whose head nears h11's limit, then its content, which the client seals in records of
/// an odd size. After two records, 24,000 bytes of the head wait in the connection, and the head
/// ends in the third record. That record opens only while the connection holds the head's first two
/// records beside space for a whole record (RFC 9112 §2.1, RFC 9846 §5.2). Test-only.
/// A request head near the server's limit, `request_head_len_max` (decision 166 as amended), and
/// longer than one record, so the head spans records of an odd size.
const long_head_len: usize = 23_000;
const long_content_len: usize = 6_000;
const odd_record_len: usize = 12_000;

comptime {
    std.debug.assert(long_head_len < @import("h11").constants.limits.request_head_len_max);
    std.debug.assert(long_head_len > odd_record_len);
}
var long_request: [long_head_len + long_content_len]u8 = undefined;

/// The request of `long_head_len` bytes of head and `long_content_len` of content. The whitespace
/// before its last field value fills the head: RFC 9112 §5 lets OWS stand there, and RFC 9110
/// §5.6.3 lets OWS hold any number of SP.
fn long_request_octets() []const u8 {
    const start = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6000\r\nPadding:";
    const end = "a\r\n\r\n";
    @memcpy(long_request[0..start.len], start);
    @memset(long_request[start.len .. long_head_len - end.len], ' ');
    @memcpy(long_request[long_head_len - end.len .. long_head_len], end);
    @memset(long_request[long_head_len..], 'c');
    return &long_request;
}

/// Seals `plaintext` as the client's records of `record_len` bytes of plaintext, the last one
/// shorter, from the start of the test input. Returns the bytes they take.
fn seal_in_records(plaintext: []const u8, record_len: usize) !usize {
    var sealed_len: usize = 0;
    // Bounded: each pass seals one record.
    for (0..plaintext.len / record_len + 1) |index| {
        const start = index * record_len;
        if (start == plaintext.len) break;
        sealed_len = try support.seal_all(sealed_len, plaintext[start..@min(plaintext.len, start + record_len)]);
    }
    return sealed_len;
}

test "RFC 9112 §2.1: a head near h11's limit in records of an odd size ends, and its content too" {
    try support.start_tls(&support.protocols_both, &support.protocols_h11);
    try testing.expectEqual(.h11, connection.protocol().?);
    const sealed_len = try seal_in_records(long_request_octets(), odd_record_len);
    var consumed: usize = 0;
    var heads: usize = 0;
    var content_len: usize = 0;
    var ended = false;
    // Bounded: each pass takes a record or reports an event, or the connection is stuck.
    for (0..sealed_len) |_| {
        const received = try connection.receive(support.input[consumed..sealed_len], support.now_ns);
        consumed += received.consumed;
        const reported = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        switch (reported) {
            .request => heads += 1,
            .body => |body| {
                content_len += body.bytes.len;
                ended = body.end;
            },
            else => {},
        }
    }
    try testing.expectEqual(sealed_len, consumed);
    try testing.expectEqual(1, heads);
    try testing.expectEqual(long_content_len, content_len);
    try testing.expect(ended);
}
