//! The tests of the server over QUIC (`quic_connection.zig`, `quic_connection_h3.zig`): requests
//! arrive from an h3 client over QUIC in the same process, and each response goes out from the
//! caller's memory until the request is `done` (decision 103).
const std = @import("std");
const h3 = @import("h3");
const quic = @import("quic");
const http = @import("http");
const support = @import("quic_test_support.zig");
const internal = @import("quic_connection_internal.zig");
const constants = @import("../constants.zig");
const event = @import("../event.zig");

const testing = std.testing;
const connection = &support.connection;

const ok: http.Status = .ok;
const early_hints_code: u16 = 103;
const early_hints: http.Status = @enumFromInt(early_hints_code);
const content_type = [_]support.Field{.{ .name = "content-type", .value = "text/plain" }};
const trailer_fields = [_]support.Field{.{ .name = "checksum", .value = "1" }};

/// A connected pair, and one GET from the client whose head and end the server read.
fn get(path: []const u8) !*support.Fetch {
    try support.start();
    try support.connect();
    const fetch = try support.request("GET", path, "");
    try support.pump(support.rounds_default);
    return fetch;
}

test "decision 116 as amended: a GET whose FIN came with its head arrives as one request event" {
    const fetch = try get("/index.html?page=2");
    try testing.expectEqual(event.Protocol.h3, connection.protocol().?);
    const head = support.nth(.request, 0).?;
    try testing.expectEqual(fetch.id, head.id);
    // Decision 127: `:path` comes apart at its first "?" (RFC 3986 §3.4).
    try testing.expectEqualStrings("/index.html", head.path_of());
    try testing.expectEqualStrings("page=2", head.query_of());
    // RFC 9114 §4.1: the stream's end with the head ends the request, and no body event follows.
    try testing.expect(head.end);
    try testing.expectEqual(null, support.nth(.body, 0));
    // The record says that the request's end went to the caller, so no later event reads it.
    try testing.expect(connection.requests.of(fetch.id).?.ended);
    try testing.expectEqualStrings("localhost", connection.server_name().?);
}

test "decision 103: a response goes out from the caller's memory, and is done once acknowledged" {
    const fetch = try get("/");
    const content = "hello over h3";
    try connection.respond(fetch.id, .{ .status = ok, .headers = &content_type, .end = false });
    try testing.expectEqual(content.len, try connection.write_body(fetch.id, .{ .bytes = content, .end = true }));
    try testing.expectEqual(null, support.nth(.done, 0));
    try support.pump(support.rounds_default);
    try testing.expectEqual(@intFromEnum(ok), fetch.status);
    try testing.expectEqualStrings(content, support.content_of(fetch));
    try testing.expect(fetch.ended);
    // RFC 9000 §3.1: every byte was acknowledged, so the caller's bytes are free.
    try testing.expectEqual(fetch.id, support.nth(.done, 0).?.id);
}

/// Content in more DATA frames than a response holds runs for at once, so it goes out only as the
/// peer acknowledges the runs before it. Test-only.
const long_len: usize = 200_000;
const piece_len: usize = 4096;
var long: [long_len]u8 = undefined;
const write_rounds_max: usize = 1024;

test "decision 103: content in more runs than a response holds arrives whole as runs are acknowledged" {
    const fetch = try get("/long");
    for (&long, 0..) |*octet, index| octet.* = @truncate(index);
    try connection.respond(fetch.id, .{ .status = ok, .end = false });
    var taken: usize = 0;
    var blocked: usize = 0;
    // Bounded: each pass takes a piece, or pumps so the peer acknowledges some.
    for (0..write_rounds_max) |_| {
        if (taken == long.len) break;
        const next = long[taken..@min(taken + piece_len, long.len)];
        const written = connection.write_body(fetch.id, .{ .bytes = next, .end = taken + next.len == long.len }) catch |failure| {
            try testing.expectEqual(error.Blocked, failure);
            blocked += 1;
            try support.pump(1);
            continue;
        };
        taken += written;
    }
    try testing.expect(blocked > 0);
    try support.pump(support.rounds_default * 2);
    try testing.expectEqualSlices(u8, &long, support.content_of(fetch));
    try testing.expectEqual(fetch.id, support.nth(.done, 0).?.id);
}

test "RFC 9114 §4.1: an interim head ends nothing, and nothing goes out of order around the final one" {
    const fetch = try get("/");
    // RFC 9114 §4.1: DATA and a trailer section follow the final response.
    try testing.expectError(error.SectionOutOfOrder, connection.write_body(fetch.id, .{ .bytes = "x", .end = true }));
    try testing.expectError(error.SectionOutOfOrder, connection.write_trailers(fetch.id, &trailer_fields));
    try connection.respond(fetch.id, .{ .status = early_hints, .end = true });
    try connection.respond(fetch.id, .{ .status = ok, .end = false });
    // RFC 9110 §15: one final response answers a request, even one with no end yet.
    try testing.expectError(error.SectionOutOfOrder, connection.respond(fetch.id, .{ .status = ok, .end = false }));
    try testing.expectEqual(0, try connection.write_body(fetch.id, .{ .bytes = "", .end = true }));
    try testing.expectError(error.SectionOutOfOrder, connection.respond(fetch.id, .{ .status = ok, .end = true }));
    try testing.expectError(error.SectionOutOfOrder, connection.write_body(fetch.id, .{ .bytes = "x", .end = false }));
    try support.pump(support.rounds_default);
    try testing.expectEqual(1, fetch.interims);
    try testing.expectEqual(@intFromEnum(ok), fetch.status);
    try testing.expect(fetch.ended);
}

test "RFC 9110 §15: a status is 100 to 599, and RFC 9114 §4.5: h3 has no 101" {
    const fetch = try get("/");
    for ([_]u16{ 99, 101, 600, 800, 999 }) |status| {
        try testing.expectError(error.StatusInvalid, connection.respond(fetch.id, .{ .status = @enumFromInt(status), .end = true }));
    }
    try testing.expectError(error.RequestUnknown, connection.respond(fetch.id + 4, .{ .status = ok, .end = true }));
    // RFC 9114 §4.2: a field name is lowercase.
    const upper = [_]support.Field{.{ .name = "Content-Type", .value = "text/plain" }};
    try testing.expectError(error.FieldLineInvalid, connection.respond(fetch.id, .{ .status = ok, .headers = &upper, .end = true }));
}

test "RFC 9114 §4.1: a trailer section ends the response, and the request is done" {
    const fetch = try get("/");
    try connection.respond(fetch.id, .{ .status = ok, .end = false });
    try testing.expectEqual(1, try connection.write_body(fetch.id, .{ .bytes = "x", .end = false }));
    try connection.write_trailers(fetch.id, &trailer_fields);
    try support.pump(support.rounds_default);
    try testing.expectEqualStrings("x", support.content_of(fetch));
    try testing.expect(fetch.ended);
    try testing.expectEqual(fetch.id, support.nth(.done, 0).?.id);
}

test "RFC 9114 §4.1.1: cancel resets the response with H3_REQUEST_CANCELLED, and reports nothing" {
    const fetch = try get("/");
    try connection.respond(fetch.id, .{ .status = ok, .end = false });
    connection.cancel(fetch.id);
    try testing.expectError(error.RequestUnknown, connection.write_body(fetch.id, .{ .bytes = "x", .end = true }));
    try support.pump(support.rounds_default);
    try testing.expectEqual(h3.constants.protocol.error_request_cancelled, fetch.reset.?);
    try testing.expectEqual(null, support.nth(.done, 0));
    try testing.expectEqual(null, support.nth(.cancelled, 0));
}

test "RFC 9114 §4.1.1: a request the client cancels arrives cancelled, and its response is reset" {
    const fetch = try get("/");
    try connection.respond(fetch.id, .{ .status = ok, .end = false });
    support.cancel_fetch(fetch);
    try support.pump(support.rounds_default);
    try testing.expectEqual(fetch.id, support.nth(.cancelled, 0).?.id);
    // RFC 9114 §4.1.1: the server resets its response too, so nothing reads the caller's bytes.
    try testing.expect(response_reset(fetch.id));
    try testing.expectError(error.RequestUnknown, connection.write_body(fetch.id, .{ .bytes = "x", .end = true }));
    try testing.expectEqual(null, support.nth(.done, 0));
}

/// Whether the server's side of stream `id` was reset, or the stream closed. Test-only.
fn response_reset(id: u64) bool {
    return switch (connection.transport.streams.lookup(.{ .value = id })) {
        .closed => true,
        .unopened => false,
        .live => |stream| stream.sending.state == .reset_sent or stream.sending.state == .reset_recvd,
    };
}

test "RFC 9114 §4.1.1: a request no record can hold is rejected, which the client may send again" {
    const first = try get("/");
    // Every other record holds the first request's open stream, so none is free.
    var free = connection.requests.held.complement().iterator(.{});
    // Bounded by the records.
    while (free.next()) |index| {
        connection.requests.held.set(index);
        connection.requests.stream_ids[index] = first.id;
        const record = &connection.requests.records[index];
        record.* = .{
            .stream_id = first.id,
            .stream_slot = null,
            .ended = true,
            .answered = false,
            .finished = false,
            .over = true,
            .continue_unsent = false,
            .response = undefined,
            .asked = .{},
            .coded = null,
        };
        record.response.init();
    }
    const second = try support.request("GET", "/second", "");
    try support.pump(support.rounds_default);
    try testing.expectEqual(h3.constants.protocol.error_request_rejected, second.reset.?);
    try testing.expectEqual(null, support.nth(.request, 1));
}

test "RFC 9000 §4.1: every window the server advertises fits its receive pool" {
    try support.start();
    try support.connect();
    const granted = connection.transport.local_parameters;
    try testing.expectEqual(quic.constants.limits.receive_pool_len_default, granted.initial_max_data);
    try testing.expectEqual(constants.policy.quic_stream_window, granted.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(constants.policy.quic_stream_window, granted.initial_max_stream_data_uni);
    try testing.expectEqual(constants.limits.quic_requests_max, granted.initial_max_streams_bidi);
}

test "RFC 9114 §5.2: a shutdown sends GOAWAY, and QUIC closes once the last request is done" {
    const fetch = try get("/");
    connection.shutdown(support.now_ns);
    try support.pump(support.rounds_default);
    try testing.expect(support.client.termination.state == .active);
    try connection.respond(fetch.id, .{ .status = ok, .end = true });
    try support.pump(support.rounds_default);
    try testing.expect(fetch.ended);
    // RFC 9000 §10.2: the client read the CONNECTION_CLOSE, and drains.
    try testing.expect(support.client.termination.state != .active);
    try testing.expect(!support.server_failed);
}

test "RFC 9000 §10.2.2: a client's close stops the connection, which is no failure" {
    const fetch = try get("/");
    // RFC 9114 §5.2: a client that is done closes with H3_NO_ERROR.
    quic.Connection.initiate_close(&support.client, .{
        .layer = .application,
        .error_code = support.client_h3.no_error_code(),
        .frame_type = null,
        .reason = "",
    });
    try support.pump(support.rounds_default);
    try testing.expect(connection.transport.termination.state == .draining);
    try testing.expectError(error.ConnectionClosed, connection.respond(fetch.id, .{ .status = ok, .end = true }));
    // RFC 9000 §10.2: the draining state lasts three PTOs, which these rounds pass.
    try support.pump(support.rounds_default * 8);
    try testing.expect(internal.ended(connection));
    try testing.expect(!support.server_failed);
}
