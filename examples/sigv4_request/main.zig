//! Example: a client asks the Cloud Control API of Amazon Web Services to create a bucket, with a
//! request that it signs under short-lived credentials.
//!
//! `colibri.sigv4` signs the request, and h11 writes it. The service here is a stand-in that checks no
//! signature: a program sends the same bytes to the real one over TLS. Both run over `link.zig`, which
//! stands where a program's sockets would be.
//!
//! It then signs a request to connect to a database of Amazon RDS, and gets one text, with the signature in
//! the query. A database with IAM authentication takes that text as the password.
//!
//! The program checks that the service got the operation, the session token, a signature and the whole
//! body. It also checks that the client got a 200, and that the password holds the request and a
//! signature. Anything else exits with an error, which is how `zig build examples` and CI know the
//! example still works.
//!
//! Run it with `zig build example-sigv4_request`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const h11 = colibri.h11;
const sigv4 = colibri.sigv4;
const link_module = @import("harness").link;
const stdx = @import("stdx");
const platform = stdx.platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The bytes one side writes before it sends them.
const output_len = 16 * 1024;
/// Enough for this password. A real session token is longer, and can need a larger buffer.
const password_len_max = 4 * 1024;
/// Calls to `receive` that a side makes for one message before the example gives up.
const receive_calls_max = 16;

/// 2026-01-01T00:00:00Z. A program reads its clock.
const now: u64 = 1_767_225_600;
/// A program gets the three parts of a short-lived key from AWS, and new ones before these end.
const session_token = "IQoJb3JpZ2luX2VjEXAMPLETOKEN";
const operation = "CloudApiService.CreateResource";
const body =
    \\{"TypeName":"AWS::S3::Bucket","DesiredState":"{\"BucketName\":\"examplebucket\"}"}
;

// The connections and the link hold kilobytes each, so they live outside the stack.
var link: link_module.Link align(@alignOf(link_module.Link)) = undefined;
var client: h11.Connection align(@alignOf(h11.Connection)) = undefined;
var server: h11.Connection align(@alignOf(h11.Connection)) = undefined;
var request: sigv4.Request align(@alignOf(sigv4.Request)) = undefined;
var output: [output_len]u8 = undefined;

pub fn main() !void {
    try link.init();
    defer link.deinit();
    const cpu_features: platform.CpuFeatures = .detect();
    client.init(.{ .role = .client, .cpu_features = cpu_features });
    server.init(.{ .role = .server, .cpu_features = cpu_features });

    // The program's one context (stdx's `crypto.init`). A signature draws no random bytes.
    var unused_stream: UnusedStream = .{};
    const endpoint: sigv4.Endpoint = .{
        .host = "cloudcontrolapi.us-east-1.amazonaws.com",
        .region = "us-east-1",
        .service = "cloudcontrolapi",
        .access_key_id = "ASIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .session_token = session_token,
        .crypto = stdx.crypto.init(cpu_features, .init(&unused_stream, UnusedStream.fill)),
    };
    try request.sign(&endpoint, now, &.{
        .method = "POST",
        .headers = &.{
            .{ .name = "content-type", .value = "application/x-amz-json-1.0" },
            .{ .name = "x-amz-target", .value = operation },
        },
        .body = body,
    });

    var written = try client.write_request(&output, request.method, request.target(), request.fields());
    written += try client.write_body(output[written..], body);
    written += try client.write_end(output[written..], &.{});
    try link.send(.client, output[0..written]);
    try serve();
    const status = try read_status();
    if (status != 200) return error.RequestRefused;
    std.debug.print("sigv4_request: {s} gave {d}\n", .{ operation, status });

    var password_buffer: [password_len_max]u8 = undefined;
    try check_password(try write_password(&password_buffer, &endpoint));
}

fn read_status() !u16 {
    for (0..receive_calls_max) |_| {
        const step = try client.receive(try link.receive(.client), &.{});
        defer link.consume(.client, step.consumed);
        switch (step.event orelse continue) {
            .response => |response| return @intFromEnum(response.line.status),
            else => {},
        }
    }
    return error.ExchangeUnfinished;
}

/// The stand-in for the service: it reads one request, checks it and answers.
fn serve() !void {
    var body_len: usize = 0;
    for (0..receive_calls_max) |_| {
        const step = try server.receive(try link.receive(.server), &.{});
        defer link.consume(.server, step.consumed);
        switch (step.event orelse continue) {
            .request => try check_head(),
            .data => |data| {
                if (!std.mem.startsWith(u8, body[body_len..], data)) return error.BodyWrong;
                body_len += data.len;
            },
            .end => {
                if (body_len != body.len) return error.BodyWrong;
                const written = try server.write_response(&output, 200, "", &.{.{ .name = "Content-Length", .value = "0" }});
                return link.send(.server, output[0..written]);
            },
            else => {},
        }
    }
    return error.ExchangeUnfinished;
}

fn check_head() !void {
    const expected = [_]struct { []const u8, []const u8 }{
        .{ "x-amz-target", operation },
        .{ "x-amz-security-token", session_token },
        .{ "x-amz-date", "20260101T000000Z" },
    };
    for (expected) |field| {
        const value = server.section.find(field[0]) orelse return error.FieldMissing;
        if (!std.mem.eql(u8, value.value, field[1])) return error.FieldWrong;
    }
    const authorization = server.section.find("authorization") orelse return error.FieldMissing;
    if (!std.mem.startsWith(u8, authorization.value, "AWS4-HMAC-SHA256 ")) return error.FieldWrong;
}

/// Checks that the password starts with the host and the request, and has a signature.
/// A real database checks the signature.
fn check_password(password: []const u8) !void {
    const start = "orders.example.us-east-1.rds.amazonaws.com:5432/?Action=connect&DBUser=orders&X-Amz-Algorithm=";
    if (!std.mem.startsWith(u8, password, start)) return error.PasswordWrong;
    if (std.mem.indexOf(u8, password, "&X-Amz-Signature=") == null) return error.PasswordWrong;
}

/// Writes the password of the user `orders` for a database of Amazon RDS.
fn write_password(buffer: []u8, credentials: *const sigv4.Endpoint) ![]const u8 {
    var database = credentials.*;
    database.host = "orders.example.us-east-1.rds.amazonaws.com:5432";
    database.service = "rds-db";
    const url = try sigv4.presign(buffer, &database, now, .{
        .path = "/?Action=connect&DBUser=orders",
        .expires_seconds = 15 * std.time.s_per_min,
    });
    return url["https://".len..];
}

/// The random source of the context. Nothing here draws from it: a program with TLS gives its own.
const UnusedStream = struct {
    fn fill(_: *UnusedStream, _: []u8) void {
        @panic("a signature drew random bytes");
    }
};
