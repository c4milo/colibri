//! The test of `s3` with `client`: a `ConnectionPool` sends a signed request, and each field that the
//! signature names goes out with the value that was signed. A store refuses the request otherwise.
//! `s3` does not import `client` (decision 201), so the test is here, where both are.
const std = @import("std");
const client = @import("client");
const s3 = @import("s3");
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
var output: [client.constants.limits.stream_output_len_min]u8 = undefined;

fn endpoint() s3.Endpoint {
    return .{
        .host = authority,
        .region = "us-east-1",
        .access_key_id = "AKIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .crypto = stdx.crypto.init(.detect(), .{ .ptr = undefined, .fillFn = halt }),
    };
}

fn halt(_: *anyopaque, _: []u8) void {
    @panic("a signature drew random bytes");
}

/// Sends `request` with `body` through a new pool over h11, and gives the bytes that the pool writes.
fn send(body: []const u8) ![]const u8 {
    config = .{ .authority = authority, .protocols = .{ .h2 = false, .h3 = false }, .cpu_features = .detect() };
    try pool.init(&pool_memory, &config, &.{ .addresses = &addresses, .port = port }, null);
    var response: client.Response = .{};
    const message: client.Request = .{
        .method = request.method,
        .path = request.target(),
        .headers = request.client_headers(),
        .body = body,
    };
    _ = try pool.request(&message, &response);
    const opened = pool.receive(.none, now_ns).event orelse return error.TestExpectedOpen;
    try pool.start_tcp(opened.open.connection, now_ns, null);
    // The pool gives the request to its new connection when it reports that one.
    while (pool.receive(.none, now_ns).event) |event| try testing.expect(event == .connected or event == .send);
    return output[0..pool.send_stream(opened.open.connection, &output, now_ns)];
}

/// Checks that the head of `sent` has the target, and each field that `request` signed, once.
fn expect_signed_head(sent: []const u8) !void {
    var line_buffer: [s3.constants.limits.target_len_max]u8 = undefined;
    const start = try std.fmt.bufPrint(&line_buffer, "{s} {s} HTTP/1.1\r\n", .{ request.method, request.target() });
    try testing.expectStringStartsWith(sent, start);
    for (request.fields()) |field| {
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
        try expect_signed_head(try send(body));
    }
}

test "decision 201: a pool sends each field of a read, a delete and a listing as the signature has it" {
    try request.get(&endpoint(), now_seconds, "a b", .{ .offset = 0, .len = 5 });
    try expect_signed_head(try send(""));
    try request.delete(&endpoint(), now_seconds, "a b");
    try expect_signed_head(try send(""));
    try request.list(&endpoint(), now_seconds, .{ .prefix = "a/" });
    try expect_signed_head(try send(""));
}
