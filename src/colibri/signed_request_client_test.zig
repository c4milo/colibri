//! The test of `s3` and of `sigv4` with `client`: a `ConnectionPool` sends a signed request, and each
//! field that the signature names goes out with the value that was signed. A service refuses the request
//! otherwise. Neither module imports `client` (decisions 201 and 210), so the test is here.
const std = @import("std");
const client = @import("client");
const s3 = @import("s3");
const sigv4 = @import("sigv4");
const stdx = @import("stdx");

const testing = std.testing;

const Pool = client.ConnectionPool(.{ .quic = false });
const now_ns: u64 = 0;
const now_seconds: u64 = 1_767_225_600;
/// Where the pool would connect. Nothing connects: the test reads what the pool writes.
const host_bytes = [_]u8{ 0, 0, 0, 0 };
const addresses = [_]client.Address{.init(&host_bytes, 0)};
const port: u16 = 8080;
const authority = "bucket.example:8080";
const content = "hello";

var pool: Pool align(@alignOf(Pool)) = undefined;
var pool_memory: [Pool.memory_bytes(.{})]u8 align(Pool.memory_alignment) = undefined;
var config: client.Config align(@alignOf(client.Config)) = undefined;
var request: s3.Request align(@alignOf(s3.Request)) = undefined;
var service_request: sigv4.Request align(@alignOf(sigv4.Request)) = undefined;
var output: [client.constants.limits.stream_output_len_min]u8 = undefined;

fn endpoint() s3.Endpoint {
    return .{
        .host = authority,
        .region = "us-east-1",
        .access_key_id = "AKIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .session_token = "a/session+token==",
        .crypto = stdx.crypto.init(.detect(), .{ .ptr = undefined, .fillFn = halt }),
    };
}

fn halt(_: *anyopaque, _: []u8) void {
    @panic("a signature drew random bytes");
}

/// Sends `signed`, a `*const` of `s3.Request` or of `sigv4.Request`, with `body` through a new pool over h11, and gives the bytes that the pool writes.
fn send(signed: anytype, body: []const u8) ![]const u8 {
    config = .{ .authority = authority, .protocols = .{ .h2 = false, .h3 = false }, .cpu_features = .detect() };
    try pool.init(&pool_memory, &config, &.{ .addresses = &addresses, .port = port }, null);
    var response: client.Response = .{};
    const message: client.Request = .{
        .method = signed.method,
        .path = signed.target(),
        .never_indexed = .{ .headers = signed.client_headers() },
        .body = body,
    };
    _ = try pool.request(&message, &response);
    const opened = pool.receive(.none, now_ns).event orelse return error.TestExpectedOpen;
    try pool.start_tcp(opened.open.connection, now_ns, null);
    // The pool gives the request to its new connection when it reports that one.
    while (pool.receive(.none, now_ns).event) |event| try testing.expect(event == .connected or event == .send);
    return output[0..pool.send_stream(opened.open.connection, &output, now_ns)];
}

/// Sends `signed` with `body`, and checks that the head has the target and each field of `signed`, once.
fn expect_signed_head(signed: anytype, body: []const u8) !void {
    const sent = try send(signed, body);
    var line_buffer: [s3.constants.limits.target_len_max]u8 = undefined;
    const start = try std.fmt.bufPrint(&line_buffer, "{s} {s} HTTP/1.1\r\n", .{ signed.method, signed.target() });
    try testing.expectStringStartsWith(sent, start);
    for (signed.fields()) |field| {
        const line = try std.fmt.bufPrint(&line_buffer, "{s}: {s}", .{ field.name, field.value });
        try testing.expectEqual(1, count_line(sent, line));
    }
}

/// The lines of `sent` that are `line`, whatever the case of a letter: a name has none (RFC 9110 §5.1).
fn count_line(sent: []const u8, line: []const u8) usize {
    var counted: usize = 0;
    var lines = std.mem.splitSequence(u8, sent, "\r\n");
    while (lines.next()) |found| counted += @intFromBool(std.ascii.eqlIgnoreCase(found, line));
    return counted;
}

test "decision 201: a pool sends each field of a write as the signature has it" {
    for ([_][]const u8{ content, "" }) |body| {
        try request.put(&endpoint(), now_seconds, "a b", body.len, .absent);
        try expect_signed_head(&request, body);
    }
}

test "decision 201: a pool sends each field of a read, a delete and a listing as the signature has it" {
    try request.get(&endpoint(), now_seconds, "a b", .{ .offset = 0, .len = 5 });
    try expect_signed_head(&request, "");
    try request.delete(&endpoint(), now_seconds, "a b");
    try expect_signed_head(&request, "");
    try request.list(&endpoint(), now_seconds, .{ .prefix = "a/" });
    try expect_signed_head(&request, "");
}

test "decision 210: a pool sends each field of a request to a service as the signature has it" {
    const store = endpoint();
    const service: sigv4.Endpoint = .{
        .host = store.host,
        .region = store.region,
        .service = "service",
        .access_key_id = store.access_key_id,
        .secret_access_key = store.secret_access_key,
        .session_token = store.session_token,
        .crypto = store.crypto,
    };
    const messages = [_]sigv4.Message{
        .{ .method = "POST", .headers = &.{.{ .name = "x-amz-target", .value = "a.b" }}, .body = content },
        .{ .method = "POST" },
        .{ .method = "PUT" },
        .{ .method = "PATCH" },
        .{ .method = "GET", .path = "/a%20b?c=d" },
        .{ .method = "DELETE", .path = "/a", .body = content },
    };
    for (messages) |message| {
        try service_request.sign(&service, now_seconds, &message);
        try expect_signed_head(&service_request, message.body);
    }
}
