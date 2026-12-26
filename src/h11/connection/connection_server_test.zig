//! The tests of a server's side of an h11 connection (`connection_server.zig`), split out because
//! a hand-written source file stays at or under 500 lines with its tests included (CLAUDE.md).
const std = @import("std");
const core = @import("core");
const http = @import("http");
const connection = @import("connection.zig");
const connection_server = @import("connection_server.zig");
const message = @import("../message/message.zig");

const testing = std.testing;
const Connection = connection.Connection;
const Field = http.Field;

/// The connection and buffer the tests use, placed outside any stack frame.
var test_connection: Connection align(@alignOf(Connection)) = undefined;
var test_output: [test_output_len]u8 = undefined;
const test_output_len = 512;

/// Calls `drain` makes past one per byte: the unreported end, and the call that finds nothing.
const test_calls_past_len = 2;

fn server() *Connection {
    test_connection.init(.{ .cpu_features = .none(), .role = .server });
    return &test_connection;
}

/// Receives from `input` until the connection consumes nothing, and returns the bytes consumed.
fn drain(target: *Connection, input: []const u8) !usize {
    var offset: usize = 0;
    for (0..input.len + test_calls_past_len) |_| {
        const received = try target.receive(input[offset..], &.{});
        offset += received.consumed;
        if (received.consumed == 0 and received.event == null) return offset;
    }
    return error.TestUnexpectedResult;
}

fn expect_request(target: *Connection, input: []const u8, method: []const u8) !usize {
    const received = try target.receive(input, &.{});
    try testing.expectEqualStrings(method, received.event.?.request.line.method);
    return received.consumed;
}

test "requests are read one at a time, each after the last one's final response" {
    const target = server();
    const input = "GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n";
    const first = try expect_request(target, input, "GET");
    // decision 92: the second request stays unread until the first is answered.
    try testing.expectEqual(connection.Connection.Received{ .consumed = 0, .event = null }, try target.receive(input[first..], &.{}));
    const written = try target.write_response(&test_output, 200, "OK", &.{.{ .name = "Content-Length", .value = "2" }});
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", test_output[0..written]);
    try testing.expectEqual(2, try target.write_body(&test_output, "ok"));
    try testing.expectEqual(0, try target.write_end(&test_output, &.{}));
    const second = try target.receive(input[first..], &.{});
    try testing.expectEqualStrings("/b", second.event.?.request.line.target);
    try testing.expectEqual(connection.Phase.waiting, target.phase);
}

test "RFC 9110 §15: a server sends no status outside 100 to 599, though a client reads one" {
    const target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    for ([_]u16{ 99, 600, 800, 999 }) |status| {
        try testing.expectError(error.StatusInvalid, target.write_response(&test_output, status, "", &.{}));
    }
}

test "a request body arrives as data then end, and a chunked one leaves its trailers" {
    var target = server();
    const fixed = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc";
    const head = try expect_request(target, fixed, "POST");
    const data = try target.receive(fixed[head..], &.{});
    try testing.expectEqualStrings("abc", data.event.?.data);
    try testing.expectEqual(connection.Connection.Event.end, (try target.receive(fixed[head + data.consumed ..], &.{})).event.?);
    try testing.expectEqual(connection.Phase.waiting, target.phase);
    target = server();
    const coded = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nT: v\r\n\r\n";
    try testing.expectEqual(coded.len, try drain(target, coded));
    try testing.expectEqualStrings("v", target.trailers.find("t").?.value);
    try testing.expectEqual(connection.Phase.waiting, target.phase);
}

test "RFC 9112 §9.3 and §9.6: the close option or HTTP/1.0 ends the connection after the response" {
    for ([_][]const u8{ "GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Close\r\n\r\n", "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n" }) |input| {
        const target = server();
        _ = try expect_request(target, input, "GET");
        const written = try target.write_response(&test_output, 204, "", &.{});
        try testing.expect(std.mem.indexOf(u8, test_output[0..written], "Connection: close\r\n") != null);
        try testing.expect(target.should_close());
    }
}

test "RFC 9112 §9.6: a response that carries the close option ends the connection" {
    const target = server();
    const input = "GET / HTTP/1.1\r\nHost: h\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n";
    const first = try expect_request(target, input, "GET");
    _ = try target.write_response(&test_output, 204, "", &.{.{ .name = "Connection", .value = "close" }});
    try testing.expect(target.should_close());
    // The server processes no further request received on the connection.
    try testing.expectEqual(connection.Connection.Received{ .consumed = 0, .event = null }, try target.receive(input[first..], &.{}));
}

test "decision 92: a malformed request gets an error response with the close, by its status" {
    const cases = [_]struct { input: []const u8, status: []const u8 }{
        .{ .input = "GET / HTTP/1.1\r\n\r\n", .status = "400 Bad Request" },
        .{ .input = "GET / HTTP/2.0\r\nHost: h\r\n\r\n", .status = "505 HTTP Version Not Supported" },
        .{ .input = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: br, chunked\r\n\r\n", .status = "501 Not Implemented" },
        .{ .input = "GET / HTTP/1.1\nHost: h\n\n", .status = "400 Bad Request" },
    };
    for (cases) |case| {
        const target = server();
        try testing.expectError(error.ConnectionFailed, target.receive(case.input, &.{}));
        try testing.expect(target.has_pending() and !target.should_close());
        const written = try target.write_pending(&test_output);
        try testing.expect(std.mem.startsWith(u8, test_output[0..written], "HTTP/1.1 "));
        try testing.expect(std.mem.indexOf(u8, test_output[0..written], case.status) != null);
        try testing.expect(std.mem.endsWith(u8, test_output[0..written], "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"));
        try testing.expect(target.should_close());
        try testing.expectError(error.ConnectionClosed, target.write_response(&test_output, 200, "", &.{}));
    }
}

/// Bytes the limit tests fill a request with.
var test_long: [test_long_len]u8 = undefined;
const test_long_len = 9000;

test "decision 92: a request line too long is a 414, and too many field lines a 431" {
    var target = server();
    @memcpy(test_long[0..5], "GET /");
    @memset(test_long[5..8200], 'a');
    try testing.expectError(error.ConnectionFailed, target.receive(test_long[0..8200], &.{}));
    try testing.expectEqual(414, target.reply_status.?);
    target = server();
    var length: usize = 0;
    const start = "GET / HTTP/1.1\r\nHost: h\r\n";
    @memcpy(test_long[0..start.len], start);
    length = start.len;
    for (0..128) |_| {
        @memcpy(test_long[length..][0..6], "a: b\r\n");
        length += 6;
    }
    @memcpy(test_long[length..][0..2], "\r\n");
    try testing.expectError(error.ConnectionFailed, target.receive(test_long[0 .. length + 2], &.{}));
    try testing.expectEqual(431, target.reply_status.?);
}

test "RFC 9112 §9.3: a response before the whole request body is read ends the connection" {
    const target = server();
    const input = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabc";
    _ = try expect_request(target, input, "POST");
    _ = try target.write_response(&test_output, 413, "", &.{.{ .name = "Content-Length", .value = "0" }});
    try testing.expect(target.should_close());
}

test "RFC 9112 §6.3: HEAD, 204 and 304 responses carry no body, and a response without a length ends with the connection" {
    var target = server();
    _ = try expect_request(target, "HEAD / HTTP/1.1\r\nHost: h\r\n\r\n", "HEAD");
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "5" }});
    try testing.expectEqual(connection.Phase.head, target.phase);
    try testing.expectError(error.NoBody, target.write_body(&test_output, "x"));
    target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    const written = try target.write_response(&test_output, 200, "", &.{});
    try testing.expect(std.mem.indexOf(u8, test_output[0..written], "Connection: close") != null);
    try testing.expectEqual(4, try target.write_body(&test_output, "rest"));
    _ = try target.write_end(&test_output, &.{});
    try testing.expect(target.should_close());
}

test "interim responses precede the final one, a 101 to a request that asked no upgrade is refused, and one final response answers a request" {
    const target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    try testing.expectError(error.UpgradeUnsupported, target.write_response(&test_output, 101, "", &.{}));
    const interim = try target.write_response(&test_output, 100, "Continue", &.{});
    try testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", test_output[0..interim]);
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "1" }});
    // RFC 9112 §9.2: one final response answers a request, even while its body is being written.
    try testing.expectError(error.NoRequest, target.write_response(&test_output, 200, "", &.{}));
    _ = try target.write_body(&test_output, "x");
    _ = try target.write_end(&test_output, &.{});
    try testing.expectError(error.NoRequest, target.write_response(&test_output, 200, "", &.{}));
    try testing.expectError(error.NoRequest, server().write_response(&test_output, 200, "", &.{}));
}

test "RFC 9112 §6.3 rule 2: a 2xx to CONNECT turns the connection into a tunnel" {
    const target = server();
    _ = try expect_request(target, "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n", "CONNECT");
    // An interim response refuses nothing, so it closes nothing (RFC 9931 §8).
    _ = try target.write_response(&test_output, 100, "", &.{});
    const written = try target.write_response(&test_output, 200, "", &.{});
    try testing.expectEqualStrings("HTTP/1.1 200 \r\n\r\n", test_output[0..written]);
    try testing.expectEqual(connection.Phase.tunnel, target.phase);
    try testing.expectEqualStrings("raw", (try target.receive("raw", &.{})).event.?.tunnel);
    try testing.expectEqual(3, try target.write_body(&test_output, "raw"));
}

test "RFC 9110 §6.4.1 and §8.6: any 2xx to CONNECT opens the tunnel, a 204 too, and names no framing" {
    const target = server();
    _ = try expect_request(target, "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n", "CONNECT");
    try testing.expectError(error.FramingInvalid, target.write_response(&test_output, 200, "", &.{.{ .name = "content-length", .value = "0" }}));
    try testing.expectError(error.FramingInvalid, target.write_response(&test_output, 200, "", &.{.{ .name = "transfer-encoding", .value = "chunked" }}));
    const written = try target.write_response(&test_output, 204, "", &.{});
    try testing.expectEqualStrings("HTTP/1.1 204 \r\n\r\n", test_output[0..written]);
    try testing.expectEqual(connection.Phase.tunnel, target.phase);
    try testing.expectEqualStrings("raw", (try target.receive("raw", &.{})).event.?.tunnel);
}

test "RFC 9110 §9.3.6: a CONNECT request that declares content is a 400, and nothing after it is read" {
    const target = server();
    const input = "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nContent-Length: 5\r\n\r\nhello";
    try testing.expectError(error.ConnectionFailed, target.receive(input, &.{}));
    try testing.expectEqual(error.ConnectWithContent, target.failure.?);
    try testing.expectEqual(400, target.reply_status.?);
}

test "RFC 9931 §5 and §6.1: an ignored Upgrade keeps HTTP/1.1, and a TLS record after it is a 400 at once" {
    const target = server();
    const input = "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: TLS/1.2\r\nConnection: Upgrade\r\n\r\n\x16\x03\x01\x02\x00\x01";
    const first = try expect_request(target, input, "GET");
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "0" }});
    // RFC 9931 §5: the server refused the switch by ignoring it, and keeps the connection.
    try testing.expect(!target.should_close());
    // RFC 9931 §6.1: no method holds the record's first byte, 22, so no line end is awaited.
    try testing.expectError(error.ConnectionFailed, target.receive(input[first..], &.{}));
    try testing.expectEqual(error.MethodInvalid, target.failure.?);
    try testing.expectEqual(400, target.reply_status.?);
}

test "RFC 9931 §8: a refused CONNECT ends the connection, and what follows it is never read" {
    var target = server();
    // RFC 9931 Figure 1: a POST the client sent before the CONNECT's answer.
    const smuggled = "CONNECT no-such-destination.example:443 HTTP/1.1\r\nHost: no-such-destination.example:443\r\n\r\n" ++
        "POST /upload HTTP/1.1\r\nHost: proxy.example\r\nContent-Length: 5\r\n\r\nhello";
    const first = try expect_request(target, smuggled, "CONNECT");
    const written = try target.write_response(&test_output, 504, "", &.{.{ .name = "Content-Length", .value = "0" }});
    try testing.expect(std.mem.indexOf(u8, test_output[0..written], "Connection: close\r\n") != null);
    try testing.expect(target.should_close());
    try testing.expectEqual(connection.Connection.Received{ .consumed = 0, .event = null }, try target.receive(smuggled[first..], &.{}));
    // Any other request refused keeps the connection.
    target = server();
    const refused = "GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n";
    const get = try expect_request(target, refused, "GET");
    _ = try target.write_response(&test_output, 404, "", &.{.{ .name = "Content-Length", .value = "0" }});
    try testing.expect(!target.should_close());
    _ = try expect_request(target, refused[get..], "GET");
}

test "a body is written as the head declared it: no more and no fewer octets, chunks and trailers" {
    var target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "2" }});
    try testing.expectError(error.BodyTooLong, target.write_body(&test_output, "abc"));
    try testing.expectError(error.BodyIncomplete, target.write_end(&test_output, &.{}));
    _ = try target.write_body(&test_output, "ab");
    // RFC 9112 §7.1.2: only the chunked coding carries a trailer section.
    try testing.expectError(error.TrailersWithoutChunked, target.write_end(&test_output, &.{Field{ .name = "T", .value = "v" }}));
    target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Transfer-Encoding", .value = "chunked" }});
    const chunk = try target.write_body(&test_output, "hi");
    try testing.expectEqualStrings("2\r\nhi\r\n", test_output[0..chunk]);
    const last = try target.write_end(&test_output, &.{Field{ .name = "T", .value = "v" }});
    try testing.expectEqualStrings("0\r\nT: v\r\n\r\n", test_output[0..last]);
    try testing.expectEqual(connection.Phase.head, target.phase);
}

/// A body longer than any buffer a caller holds, which a close-delimited body admits.
const test_body_len_large: u64 = std.math.maxInt(u40);

test "decision 95: a response body is counted as the head declared it, until the connection closes" {
    var target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "5" }});
    try target.count_body(4);
    // RFC 9112 §9.6: nothing is sent once the connection has closed.
    _ = target.transport_closed();
    try testing.expectError(error.ConnectionClosed, target.count_body(1));
    // A body delimited by the close has no length to count against.
    target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    _ = try target.write_response(&test_output, 200, "", &.{});
    try target.count_body(test_body_len_large);
    _ = try target.write_end(&test_output, &.{});
    try testing.expect(target.should_close());
}

test "RFC 9110 §8.6: a response's Content-Length that is not 1*DIGIT or that a u64 cannot hold is refused, and changes nothing" {
    for ([_][]const u8{ "x", "", "1 2", "99999999999999999999999" }) |value| {
        const target = server();
        _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
        const refused = [_]Field{.{ .name = "Content-Length", .value = value }};
        try testing.expectError(error.FramingInvalid, target.write_response(&test_output, 200, "OK", &refused));
        // A valid answer follows, and the connection stays open.
        _ = try target.write_response(&test_output, 200, "OK", &.{.{ .name = "Content-Length", .value = "0" }});
        try testing.expect(!target.should_close());
    }
}

test "RFC 9112 §9.6: a refused response head leaves the connection open" {
    const target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    // With no framing field the body would run until the close, but the head is refused first.
    const refused = [_]Field{.{ .name = "bad name", .value = "v" }};
    try testing.expectError(error.FieldNameInvalid, target.write_response(&test_output, 200, "OK", &refused));
    _ = try target.write_response(&test_output, 200, "OK", &.{.{ .name = "Content-Length", .value = "0" }});
    try testing.expect(!target.should_close());
}

test "RFC 9110 §8.6: a 2xx to CONNECT that names a framing field is refused before its lines are checked" {
    const target = server();
    _ = try expect_request(target, "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n", "CONNECT");
    try testing.expectError(error.FramingInvalid, target.write_response(&test_output, 200, "", &.{
        .{ .name = "a b", .value = "c" },
        .{ .name = "content-length", .value = "0" },
    }));
    try testing.expectError(error.FieldNameInvalid, target.write_response(&test_output, 200, "", &.{.{ .name = "a b", .value = "c" }}));
}

test "RFC 9110 §8.6: a Content-Length the body cannot count is refused first, unless the request, status or Transfer-Encoding decide the body" {
    const invalid: Field = .{ .name = "a b", .value = "c" };
    const uncounted: Field = .{ .name = "Content-Length", .value = "x" };
    var target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    try testing.expectError(error.FramingInvalid, target.write_response(&test_output, 200, "O\r\nK", &.{ invalid, uncounted }));
    try testing.expectError(error.FieldNameInvalid, target.write_response(&test_output, 200, "", &.{
        .{ .name = "Transfer-Encoding", .value = "chunked" },
        invalid,
        uncounted,
    }));
    // RFC 9112 §6.3 rule 1: a 304 has no body, so only the head writer reads its Content-Length.
    try testing.expectError(error.FieldNameInvalid, target.write_response(&test_output, 304, "", &.{ invalid, uncounted }));
    target = server();
    _ = try expect_request(target, "HEAD / HTTP/1.1\r\nHost: h\r\n\r\n", "HEAD");
    try testing.expectError(error.FieldNameInvalid, target.write_response(&test_output, 200, "", &.{ invalid, uncounted }));
}

/// A section as long as colibri's limit, whose lines are not valid.
var test_many: [core.constants.limits.field_count_max]Field align(@alignOf(Field)) = @splat(.{ .name = "a b", .value = "c" });

test "RFC 9110 §5.4: a section with no space for the close option is refused before its lines are checked" {
    const target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n", "GET");
    try testing.expectError(error.TooManyFields, target.write_response(&test_output, 200, "", &test_many));
    try testing.expectError(error.FieldNameInvalid, target.write_response(&test_output, 200, "", test_many[0 .. test_many.len - 1]));
}

test "RFC 9110 §7.6.1: a response's close option, in any case, ends the connection, and a head carries one" {
    var target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    _ = try target.write_response(&test_output, 200, "", &.{ .{ .name = "Connection", .value = "keep-alive" }, .{ .name = "Content-Length", .value = "0" } });
    try testing.expect(!target.should_close());
    target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    var written = try target.write_response(&test_output, 200, "", &.{ .{ .name = "Connection", .value = "Keep-Alive, CLOSE" }, .{ .name = "Content-Length", .value = "0" } });
    try testing.expect(target.should_close());
    try testing.expectEqual(1, std.mem.count(u8, test_output[0..written], "Connection: "));
    // RFC 9112 §9.6: the request asked for the close, and the response's own option says so.
    target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n", "GET");
    written = try target.write_response(&test_output, 200, "", &.{ .{ .name = "Connection", .value = "close" }, .{ .name = "Content-Length", .value = "0" } });
    try testing.expectEqual(1, std.mem.count(u8, test_output[0..written], "Connection: "));
}

/// The pass over `fields` that `write_final_head` gives `write_head_with_close`.
fn checked_of(fields: []const Field) message.Checked {
    var checked: message.Checked = .{};
    checked.add(fields);
    return checked;
}

/// What the array of lines holds before `write_head_with_close`: zeros, ones, the 0xAA ReleaseSafe
/// writes for `undefined`, and another pattern. The server's `connection_h11_test.zig` uses the
/// same four.
const fill_ones: u8 = std.math.maxInt(u8);
const fill_undefined: u8 = 0b1010_1010;
const fill_pattern: u8 = 0b0101_1100;
const fills = [_]u8{ 0, fill_ones, fill_undefined, fill_pattern };

test "RFC 9112 §9.6: a head that adds the close option holds the lines written, whatever its array held" {
    const fields = [_]Field{
        .{ .name = "Content-Type", .value = "text/plain" },
        .{ .name = "Content-Length", .value = "2" },
    };
    const expected = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
    for (fills) |fill| {
        var with_close: [core.constants.limits.field_count_max]Field = undefined;
        @memset(std.mem.asBytes(&with_close), fill);
        const written = try connection_server.write_head_with_close(&test_output, 200, "OK", &fields, &checked_of(&fields), &with_close);
        try testing.expectEqualStrings(expected, test_output[0..written]);
    }
}

test "RFC 9110 §5.4: a head of field_count_max lines has no space for the close option, and is refused" {
    const line: Field = .{ .name = "a", .value = "b" };
    const fields: [core.constants.limits.field_count_max]Field = @splat(line);
    var with_close: [core.constants.limits.field_count_max]Field = undefined;
    try testing.expectError(error.TooManyFields, connection_server.write_head_with_close(&test_output, 200, "OK", &fields, &checked_of(&fields), &with_close));
    // One line fewer leaves space for the close option, so the limit does not refuse it.
    if (connection_server.write_head_with_close(&test_output, 200, "OK", fields[0 .. fields.len - 1], &checked_of(fields[0 .. fields.len - 1]), &with_close)) |_| {} else |failure| {
        try testing.expect(failure != error.TooManyFields);
    }
}

test "RFC 9112 §7.1: a body piece of no bytes writes nothing, in each framing" {
    for ([_]Field{ .{ .name = "Content-Length", .value = "2" }, .{ .name = "Transfer-Encoding", .value = "chunked" } }) |framing| {
        const target = server();
        _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
        _ = try target.write_response(&test_output, 200, "", &.{framing});
        try testing.expectEqual(@as(usize, 0), try target.write_body(&test_output, ""));
        try target.count_body(0);
        const piece = try target.write_body(&test_output, "hi");
        const chunked = std.mem.eql(u8, framing.name, "Transfer-Encoding");
        try testing.expectEqualStrings(if (chunked) "2\r\nhi\r\n" else "hi", test_output[0..piece]);
        _ = try target.write_end(&test_output, &.{});
        try testing.expectEqual(connection.Phase.head, target.phase);
    }
}

test "RFC 9112 §9.6: write_end after the transport closed is refused" {
    const target = server();
    _ = try expect_request(target, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET");
    _ = try target.write_response(&test_output, 200, "", &.{.{ .name = "Content-Length", .value = "2" }});
    _ = target.transport_closed();
    try testing.expectError(error.ConnectionClosed, target.write_end(&test_output, &.{}));
}

test "RFC 9931 §8: a refusal of CONNECT that the output does not hold leaves the connection as it was" {
    const target = server();
    _ = try expect_request(target, "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n", "CONNECT");
    try testing.expectError(error.OutputTooSmall, target.write_response(&.{}, 403, "", &.{.{ .name = "Content-Length", .value = "0" }}));
    try testing.expect(!target.close_after);
    // RFC 9112 §9.6: the 2xx that follows opens the tunnel, and its head names no close.
    const written = try target.write_response(&test_output, 200, "", &.{});
    try testing.expectEqual(null, std.mem.indexOf(u8, test_output[0..written], "Connection: close\r\n"));
    try testing.expectEqual(connection.Phase.tunnel, target.phase);
}

test "decision 92: a server whose transport closed has no error response to send" {
    const target = server();
    try testing.expectError(error.ConnectionFailed, target.receive("GET / HTTP/1.1\r\n\r\n", &.{}));
    try testing.expect(target.has_pending());
    _ = target.transport_closed();
    try testing.expect(!target.has_pending());
    try testing.expectEqual(0, try target.write_pending(&test_output));
    try testing.expect(target.should_close());
}
