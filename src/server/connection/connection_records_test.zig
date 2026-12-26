//! The tests of the server's record paths (`connection_tls.zig`) over a provider that protects
//! nothing (`plain_provider_test_support.zig`), which stands in for a finished handshake. It
//! reaches what chapulin's records never make happen: a peer's KeyUpdate, a seal the provider
//! refuses, and a handshake below TLS 1.3.
const std = @import("std");
const h11 = @import("h11");
const h2 = @import("h2");
const tls_provider = @import("tls_provider");
const http = @import("http");
const support = @import("connection_test_support.zig");
const plain_support = @import("../plain_provider_test_support.zig");
const connection_tls = @import("connection_tls.zig");
const connection_queries = @import("connection_queries.zig");
const internal = @import("connection_internal.zig");
const constants = @import("../constants.zig");

const testing = std.testing;
const connection = &support.connection;
const header_len = tls_provider.constants.protocol.record_header_len;

/// The provider the tests attach in place of a handshake's session. Test-only.
var plain: plain_support.PlainProvider align(@alignOf(plain_support.PlainProvider)) = undefined;

const request = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const ok: http.Status = .ok;

/// A connection over `plain` that selected http/1.1, as one whose handshake just completed. The
/// configuration names a TLS configuration the connection never reads once its protocol is open.
/// Test-only.
fn attach_plain() !void {
    support.config = .{ .cpu_features = .none(), .protocols = support.only(.h11) };
    try attach_plain_with(.{ .alpn = "http/1.1" });
}

/// `attach_plain` with `chosen` as the provider, under `support.config`. Test-only.
fn attach_plain_with(chosen: plain_support.PlainProvider) !void {
    try connection.init(&support.config, null, 0, 0);
    support.config.tls = &support.server_config;
    connection.tls_session = &support.tls_session;
    plain = chosen;
    connection.phase = .handshake;
    try connection_tls.attach(connection, plain.provider());
}

/// Seals `content` as one record of `content_type` at `offset` of the test input. Test-only.
fn record_at(offset: usize, content_type: u8, content: []const u8) !usize {
    return (try plain_support.seal(content_type, content, support.input[offset..])).len;
}

/// Seals `count` KeyUpdates that ask for an answer, each in its own record, at `offset` of the
/// test input. Returns the bytes that they take. Test-only.
fn key_updates_at(offset: usize, count: usize) !usize {
    var sealed: usize = 0;
    for (0..count) |_| sealed += try record_at(offset + sealed, plain_support.content_handshake, &plain_support.key_update_requested);
    return sealed;
}

/// Checks what a connection sends after a run of KeyUpdates passed the provider's limit. It sends
/// the alert alone, with no answer and no data around it (RFC 9846 §6). `take_alert` names the
/// alert, as the provider's contract says. Test-only.
fn expect_run_alert() !void {
    const sent = support.drain();
    const alert = plain_support.open(sent).?;
    try testing.expectEqual(sent.len, header_len + alert.content.len);
    try testing.expectEqual(plain_support.content_alert, alert.content_type);
    try testing.expectEqual(@intFromEnum(tls_provider.Alert.unexpected_message), alert.content[1]);
    try testing.expect(connection.should_close());
    const view = plain.provider();
    const report = view.take_alert().?;
    try testing.expectEqual(tls_provider.Alert.unexpected_message, report.description);
    try testing.expectEqual(tls_provider.AlertReport.Origin.local, report.origin);
}

/// Checks that `sent` is one KeyUpdate that asks for none, then a record of data that starts the
/// response to the request. Test-only.
fn expect_answer_first(sent: []const u8) !void {
    const update = plain_support.open(sent).?;
    try testing.expectEqual(plain_support.content_handshake, update.content_type);
    try testing.expectEqualSlices(u8, &plain_support.key_update_not_requested, update.content);
    const response = plain_support.open(sent[header_len + update.content.len ..]).?;
    try testing.expectEqual(plain_support.content_application_data, response.content_type);
    try testing.expect(std.mem.startsWith(u8, response.content, "HTTP/1.1 200"));
}

test "RFC 9846 §4.7.3: a record opens while a KeyUpdate's answer is unsent, and the answer comes first" {
    try attach_plain();
    const update_len = try record_at(0, plain_support.content_handshake, &plain_support.key_update_requested);
    const request_len = try record_at(update_len, plain_support.content_application_data, request);
    // The request behind the KeyUpdate opens in the same call, with the answer still unsent.
    const received = try connection.receive(support.input[0 .. update_len + request_len], support.now_ns);
    try testing.expectEqual(update_len + request_len, received.consumed);
    try testing.expectEqual(1, received.event.?.request.id.number);
    // Decision 119: the answer alone gives `send` no byte to write. The provider writes it in
    // front of the next record of data.
    try testing.expect(!connection_queries.should_send(connection));
    // RFC 9846 §4.7.3: the answer is sent "prior to sending its next Application Data record".
    try connection.respond(received.event.?.request.id.number, .{ .status = ok, .end = true });
    try expect_answer_first(support.drain());
    try testing.expect(!connection_queries.should_send(connection));
}

test "RFC 9846 §4.7.3: the connection reads a second KeyUpdate that asks while the answer is unsent, and one answer serves both" {
    try attach_plain();
    const first_len = try record_at(0, plain_support.content_handshake, &plain_support.key_update_requested);
    const second_len = try record_at(first_len, plain_support.content_handshake, &plain_support.key_update_requested);
    const request_len = try record_at(first_len + second_len, plain_support.content_application_data, request);
    const all_len = first_len + second_len + request_len;
    const received = try connection.receive(support.input[0..all_len], support.now_ns);
    try testing.expectEqual(all_len, received.consumed);
    try testing.expectEqual(1, received.event.?.request.id.number);
    // `send` writes nothing before the response: the answer waits for a record of data.
    try testing.expectEqual(0, connection.send(&support.output, support.now_ns));
    try connection.respond(1, .{ .status = ok, .end = true });
    // One KeyUpdate, then the response: "a single update" answers both (RFC 9846 §4.7.3).
    try expect_answer_first(support.drain());
    // The provider wrote the answer once, so the next response has no KeyUpdate in front of it.
    try support.expect_done(1);
    const next_len = try record_at(0, plain_support.content_application_data, request);
    const next = try connection.receive(support.input[0..next_len], support.now_ns);
    try connection.respond(next.event.?.request.id.number, .{ .status = ok, .end = true });
    const sent = support.drain();
    try testing.expectEqual(plain_support.content_application_data, plain_support.open(sent).?.content_type);
}

test "a run of KeyUpdates past the provider's limit ends the connection, and the close reason names the limit" {
    for ([_][]const u8{ "http/1.1", "h2" }) |alpn| {
        support.config = .{ .cpu_features = .none(), .protocols = support.only(.h11) };
        try attach_plain_with(.{ .alpn = alpn });
        const sealed = try key_updates_at(0, plain_support.key_update_run_max + 1);
        try testing.expectError(error.ConnectionFailed, connection.receive(support.input[0..sealed], support.now_ns));
        try expect_run_alert();
        try testing.expectEqual(.key_updates, connection.close_reason().?.limit);
    }
}

test "a record of data ends a run of KeyUpdates, so the next run has the whole limit" {
    try attach_plain();
    // A full run, a request, and a second full run: no run passes the provider's limit.
    var sealed = try key_updates_at(0, plain_support.key_update_run_max);
    sealed += try record_at(sealed, plain_support.content_application_data, request);
    sealed += try key_updates_at(sealed, plain_support.key_update_run_max);
    const received = try connection.receive(support.input[0..sealed], support.now_ns);
    try testing.expectEqual(sealed, received.consumed);
    try testing.expectEqual(1, received.event.?.request.id.number);
    try connection.respond(1, .{ .status = ok, .end = true });
    try expect_answer_first(support.drain());
    try support.expect_done(1);
    // No record of data followed the second run, so one more KeyUpdate passes the limit.
    const past_len = try key_updates_at(0, 1);
    try testing.expectError(error.ConnectionFailed, connection.receive(support.input[0..past_len], support.now_ns));
    try expect_run_alert();
    try testing.expectEqual(.key_updates, connection.close_reason().?.limit);
}

test "RFC 9846 §6.1: a record after the peer's close_notify is not read" {
    try attach_plain();
    const close_len = try record_at(0, plain_support.content_alert, &plain_support.close_notify);
    const request_len = try record_at(close_len, plain_support.content_application_data, request);
    const received = try connection.receive(support.input[0 .. close_len + request_len], support.now_ns);
    try testing.expectEqual(close_len, received.consumed);
    try testing.expectEqual(null, received.event);
}

test "decision 110: a run of records carrying no data ends the connection, and the limit is named" {
    for ([_][]const u8{ "http/1.1", "h2" }) |alpn| {
        support.config = .{ .cpu_features = .none(), .protocols = support.only(.h11) };
        try attach_plain_with(.{ .alpn = alpn });
        // An empty record of application data carries no data, as a ticket does.
        var sealed: usize = 0;
        for (0..h2.core.constants.limits.records_without_data_max + 1) |_| {
            sealed += try record_at(sealed, plain_support.content_application_data, "");
        }
        try testing.expectError(error.ConnectionFailed, connection.receive(support.input[0..sealed], support.now_ns));
        try testing.expectEqual(.records_without_data, connection.close_reason().?.limit);
    }
}

test "RFC 9846 §6: a record the provider will not seal ends the connection, and no data follows" {
    try attach_plain();
    const request_len = try record_at(0, plain_support.content_application_data, request);
    _ = try connection.receive(support.input[0..request_len], support.now_ns);
    try connection.respond(1, .{ .status = ok, .end = true });
    plain.refuse_seal = true;
    try testing.expectEqual(0, connection.send(&support.output, support.now_ns));
    try testing.expectEqual(0, connection.output_len);
    try testing.expect(connection.should_close());
    try testing.expectError(error.ConnectionClosed, connection.respond(1, .{ .status = ok, .end = true }));
}

test "RFC 9113 §9.2: a handshake below TLS 1.3 serves no HTTP, and the connection closes" {
    support.config = .{ .cpu_features = .none(), .protocols = support.only(.h11) };
    try testing.expectError(error.ConnectionFailed, attach_plain_with(.{ .alpn = "h2", .version = tls_provider.constants.protocol.version_tls_1_2 }));
    try testing.expect(connection.should_close());
    // Nothing is sealed after the connection closed.
    try testing.expectEqual(0, connection.send(&support.output, support.now_ns));
}

test "RFC 9846 §5.1: what the protocol has not read waits, and the next record opens after it" {
    try attach_plain();
    // Two requests in one record: h11 reads the second only after the first is answered.
    const both = "GET /one HTTP/1.1\r\nHost: a\r\n\r\nGET /two HTTP/1.1\r\nHost: a\r\n\r\n";
    const record_len = try record_at(0, plain_support.content_application_data, both);
    var received = try connection.receive(support.input[0..record_len], support.now_ns);
    try testing.expectEqual(record_len, received.consumed);
    try testing.expectEqualStrings("/one", received.event.?.request.path.?);
    received = try connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(null, received.event);
    try connection.respond(1, .{ .status = ok, .end = true });
    try support.expect_done(1);
    received = try connection.receive(&.{}, support.now_ns);
    try testing.expectEqual(2, received.event.?.request.id.number);
    try testing.expectEqualStrings("/two", received.event.?.request.path.?);
}

test "RFC 9846 §5.1: a record that has not all arrived waits for its last octets" {
    try attach_plain();
    const request_len = try record_at(0, plain_support.content_application_data, request);
    const received = try connection.receive(support.input[0 .. request_len - 1], support.now_ns);
    try testing.expectEqual(0, received.consumed);
    try testing.expectEqual(null, received.event);
}

/// A request whose content is more than `plaintext_in_len` holds at once: records of the largest
/// plaintext, then a record one byte longer than the space they leave in `plaintext_in_len`.
/// Test-only.
const upload_records: usize = constants.limits.plaintext_in_len / tls_provider.constants.protocol.record_plaintext_len_max;
const upload_tail_len: usize = constants.limits.plaintext_in_len % tls_provider.constants.protocol.record_plaintext_len_max + 1;
const upload_head = std.fmt.comptimePrint("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {d}\r\n\r\n", .{
    upload_records * tls_provider.constants.protocol.record_plaintext_len_max + upload_tail_len,
});
var upload_content: [tls_provider.constants.protocol.record_plaintext_len_max]u8 = @splat('u');

test "RFC 9846 §5.1: records open while the protocol's octets have space, and the rest wait" {
    try attach_plain();
    var sealed = try record_at(0, plain_support.content_application_data, upload_head);
    for (0..upload_records) |_| sealed += try record_at(sealed, plain_support.content_application_data, &upload_content);
    sealed += try record_at(sealed, plain_support.content_application_data, upload_content[0..upload_tail_len]);
    const received = try connection.receive(support.input[0..sealed], support.now_ns);
    try testing.expect(received.consumed > 0 and received.consumed < sealed);
    try testing.expectEqual(1, received.event.?.request.id.number);
}

/// The decoder pool and buffer of the coded-body test (decisions 91 and 98). Test-only.
var decoders: h11.coding.Pool(.{ .count = 1 }) align(@alignOf(h11.coding.Pool(.{ .count = 1 }))) = undefined;
var decoded: [decoded_len]u8 = undefined;
const decoded_len: usize = 1024;

/// A gzip body of "hello" whose first chunk holds only the gzip header (RFC 1952 §2.3), so that
/// chunk decodes to nothing. Test-only.
const coded_request = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n" ++
    "a\r\n\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\r\n" ++
    "f\r\n\xcb\x48\xcd\xc9\xc9\x07\x00\x86\xa6\x10\x36\x05\x00\x00\x00\r\n0\r\n\r\n";

test "RFC 9112 §7.2: content after a chunk that decodes to nothing is read in the same call" {
    decoders.init();
    support.config = .{ .cpu_features = .none(), .protocols = support.only(.h11), .decoders = decoders.storage(), .decoded = &decoded };
    try attach_plain_with(.{ .alpn = "http/1.1" });
    const record_len = try record_at(0, plain_support.content_application_data, coded_request);
    const head = try connection.receive(support.input[0..record_len], support.now_ns);
    try testing.expectEqual(1, head.event.?.request.id.number);
    // Every record is open, so the rest arrives with nothing more consumed.
    const body = try connection.receive(&.{}, support.now_ns);
    try testing.expectEqualStrings("hello", body.event.?.body.bytes);
}

test "decision 91: a transport that closed gives back the decoder its coded body held" {
    decoders.init();
    // The pool holds one decoder, which the first connection's body takes.
    for (0..2) |_| {
        support.config = .{ .cpu_features = .none(), .protocols = support.only(.h11), .decoders = decoders.storage(), .decoded = &decoded };
        try attach_plain_with(.{ .alpn = "http/1.1" });
        const head_len = coded_request.len - "0\r\n\r\n".len;
        const record_len = try record_at(0, plain_support.content_application_data, coded_request[0..head_len]);
        const received = try connection.receive(support.input[0..record_len], support.now_ns);
        try testing.expectEqual(1, received.event.?.request.id.number);
        connection.transport_closed();
    }
}

test "decision 169: an h11 request's decoder runs on the configuration's CPU features" {
    const gzip = @import("stdx").compress.gzip;
    const sets = [_]@TypeOf(support.config.cpu_features){ .none(), .target() };
    for (sets, [_]@TypeOf(support.config.cpu_features){ sets[1], sets[0] }) |cpu_features, other| {
        decoders.init();
        // The request takes the pool's first decoder, which holds the other set's path.
        const decoder: *gzip.Decoder = @ptrCast(@alignCast(&decoders.storage().slots[0].decoder));
        decoder.init(cpu_features);
        const expected = decoder.crc32_path;
        decoder.init(other);
        support.config = .{ .cpu_features = cpu_features, .protocols = support.only(.h11), .decoders = decoders.storage(), .decoded = &decoded };
        try attach_plain_with(.{ .alpn = "http/1.1" });
        const record_len = try record_at(0, plain_support.content_application_data, coded_request);
        _ = try connection.receive(support.input[0..record_len], support.now_ns);
        const body = try connection.receive(&.{}, support.now_ns);
        try testing.expectEqualStrings("hello", body.event.?.body.bytes);
        try testing.expectEqual(expected, decoder.crc32_path);
    }
}

/// The bytes the output leaves free past records a send has not taken, in the test of a KeyUpdate
/// read after the protocol's bytes filled the space. Test-only.
const nearly_full_free: usize = 64;

test "decision 182: a KeyUpdate read after the protocol's bytes filled the space still lets them seal, its answer first" {
    try attach_plain();
    // Records a send has not taken fill the output but for a few bytes, as when the socket is slow.
    const records_len = connection.output.len - nearly_full_free;
    connection.records_len = records_len;
    connection.output_len = records_len;
    // The protocol's bytes fill the space that `space` gives.
    const space = internal.space(connection);
    try testing.expect(space.len > 0);
    @memset(space, 'x');
    internal.wrote(connection, space.len);
    // h2 notes a WINDOW_UPDATE it wrote at the end of the run, as `note_pending_write` does.
    connection.update_held_len = connection.output_len;
    // RFC 9846 §4.7.3: a KeyUpdate that asks for an answer arrives before the seal, and the
    // provider writes the answer in front of the records.
    plain.key_update_answer_unsent = true;
    connection_tls.seal_output(connection, support.now_ns);
    try testing.expectEqual(connection.records_len, connection.output_len);
    // Decision 110 as amended: the WINDOW_UPDATE is out once every record of the run is.
    try testing.expectEqual(connection.records_len, connection.update_held_len);
    const sealed = connection.output[records_len..connection.records_len];
    const update = plain_support.open(sealed).?;
    try testing.expectEqualSlices(u8, &plain_support.key_update_not_requested, update.content);
    const data = plain_support.open(sealed[header_len + update.content.len ..]).?;
    try testing.expectEqual(plain_support.content_application_data, data.content_type);
    try testing.expectEqual(space.len, data.content.len);
}

/// The bytes of records a send has not taken, in the test of the space's end. Test-only.
const records_in_flight: usize = 100;

test "decision 182: over TLS the space asks the provider once for each length of the records" {
    try attach_plain();
    plain_support.writable_calls = 0;
    const first = internal.space(connection).len;
    try testing.expect(first > 0);
    try testing.expectEqual(first, internal.space(connection).len);
    try testing.expectEqual(1, plain_support.writable_calls);
    // Records that a send has not taken move the space's end, and the provider answers again.
    connection.records_len = records_in_flight;
    connection.output_len = records_in_flight;
    _ = internal.space(connection);
    _ = internal.space(connection);
    try testing.expectEqual(2, plain_support.writable_calls);
}
