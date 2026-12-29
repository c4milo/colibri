//! `presign` against the signatures that a second implementation computed for the same requests:
//! botocore 1.45.10, the signer of AWS's own SDK for Python.
const std = @import("std");
const constants = @import("constants.zig");
const Endpoint = @import("endpoint.zig").Endpoint;
const presign = @import("presign.zig").presign;
const support = @import("sigv4_test_support.zig");

const testing = std.testing;
const now = support.unix_seconds;
/// More than each URL of these tests needs.
const buffer_len = constants.limits.target_len_max + constants.limits.target_len_max;

/// A database of Amazon RDS, which takes a presigned request as a password.
fn database() Endpoint {
    var endpoint = support.endpoint();
    endpoint.host = "orders.example.us-east-1.rds.amazonaws.com:5432";
    endpoint.service = "rds-db";
    return endpoint;
}

test "the authentication token of a database: the whole URL, and the signature with a session token" {
    var buffer: [buffer_len]u8 = undefined;
    var endpoint = database();
    const path = "/?Action=connect&DBUser=orders";
    const start = "https://orders.example.us-east-1.rds.amazonaws.com:5432" ++ path;
    try testing.expectEqualStrings(start ++ "&X-Amz-Algorithm=AWS4-HMAC-SHA256" ++
        "&X-Amz-Credential=AKIDEXAMPLE%2F20150830%2Fus-east-1%2Frds-db%2Faws4_request" ++
        "&X-Amz-Date=20150830T123600Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host" ++
        "&X-Amz-Signature=e727f33e084b63ed665ef14afb6b0a35a0cc137caff28530afe55502b428f09b", try presign(&buffer, &endpoint, now, .{ .path = path, .expires_seconds = 900 }));

    endpoint.session_token = support.session_token;
    const url = try presign(&buffer, &endpoint, now, .{ .path = path, .expires_seconds = 900 });
    try testing.expectStringEndsWith(url, "d03e10dccc55bea09b673c5e2a11a9792ef7e88ebe1521f3ca0748a0c5f42c96");
    try testing.expect(std.mem.indexOf(u8, url, "&X-Amz-Security-Token=AQoDYXdzEPT%2F%2F") != null);
}

test "the program's parameters stand on both sides of the signature's, in order of name" {
    const Case = struct { path: []const u8, token: ?[]const u8 = null, expires: u32, start: []const u8, last: []const u8, signature: []const u8 };
    for ([_]Case{ .{
        .path = "/",
        .expires = 1,
        .start = "/?X-Amz-Algorithm=",
        .last = "&X-Amz-SignedHeaders=host",
        .signature = "8bbcc74dbea3254c553ca8e1ab3e44f54c21c96925e958c0e6d025d8a7f867f5",
    }, .{
        .path = "/a%20b/?X-Amz=1&x-id=a%20b",
        .expires = 604_800,
        .start = "/a%20b/?X-Amz=1&X-Amz-Algorithm=",
        .last = "&X-Amz-SignedHeaders=host&x-id=a%20b",
        .signature = "ee0b35ff996ce1bea627919cb2d189dfb9fa2092e1f95921afe2b51d262c883a",
    }, .{
        .path = "/?A=1&X-Amz=&X-B=2&a=%2F",
        .token = support.session_token,
        .expires = 60,
        .start = "/?A=1&X-Amz=&X-Amz-Algorithm=",
        .last = "&X-Amz-SignedHeaders=host&X-B=2&a=%2F",
        .signature = "a217d6cd86dc2216529a78d4b27205e358daaeb5daeb6df925b23f5b8e15d7d1",
    }, .{
        .path = "/?a=1",
        .expires = 60,
        .start = "/?X-Amz-Algorithm=",
        .last = "&X-Amz-SignedHeaders=host&a=1",
        .signature = "aa2e857e329c464e55a03e53a5cb2fdfc9bfe9c22f6ba7e1ba527302d4fae8e2",
    } }) |case| {
        errdefer std.debug.print("path: {s}\n", .{case.path});
        var buffer: [buffer_len]u8 = undefined;
        var endpoint = support.endpoint();
        endpoint.session_token = case.token;
        const url = try presign(&buffer, &endpoint, now, .{ .path = case.path, .expires_seconds = case.expires });
        const target = std.mem.cutPrefix(u8, url, "https://" ++ support.host).?;
        try testing.expectStringStartsWith(target, case.start);
        const signed, const signature = std.mem.cut(u8, target, "&X-Amz-Signature=").?;
        try testing.expectStringEndsWith(signed, case.last);
        try testing.expectEqualStrings(case.signature, signature);
    }
}

test "a target that a service would read another way is refused" {
    for ([_][]const u8{
        "",                  "/a b",              "/?b=1&a=1",           "/?a",
        "/?X-Amz-Expires=1", "/?x-amz-expires=1", "/?A=1&X-AMZ-other=2",
    }) |path| {
        errdefer std.debug.print("path: {s}\n", .{path});
        var buffer: [buffer_len]u8 = undefined;
        try testing.expectError(error.InvalidTarget, presign(&buffer, &support.endpoint(), now, .{ .path = path, .expires_seconds = 60 }));
    }
    var buffer: [buffer_len]u8 = undefined;
    const longest = "/" ++ "a" ** (constants.limits.target_len_max - 1);
    _ = try presign(&buffer, &support.endpoint(), now, .{ .path = longest, .expires_seconds = 60 });
    try testing.expectError(error.InvalidTarget, presign(&buffer, &support.endpoint(), now, .{ .path = longest ++ "a", .expires_seconds = 60 }));
}

test "a wrong time, endpoint, service or lifetime, and a short buffer, are errors" {
    var buffer: [buffer_len]u8 = undefined;
    var endpoint = support.endpoint();
    for ([_]u32{ 0, 604_801 }) |expires_seconds| {
        try testing.expectError(error.InvalidExpiration, presign(&buffer, &endpoint, now, .{ .expires_seconds = expires_seconds }));
    }
    try testing.expectError(error.InvalidTime, presign(&buffer, &endpoint, constants.protocol.unix_seconds_end, .{ .expires_seconds = 60 }));

    const url = try presign(&buffer, &endpoint, now, .{ .expires_seconds = 60 });
    var exact: [buffer_len]u8 = undefined;
    _ = try presign(exact[0..url.len], &endpoint, now, .{ .expires_seconds = 60 });
    for (0..url.len) |len| {
        try testing.expectError(error.NoSpaceLeft, presign(exact[0..len], &endpoint, now, .{ .expires_seconds = 60 }));
    }

    endpoint.region = "";
    try testing.expectError(error.InvalidCredentials, presign(&buffer, &endpoint, now, .{ .expires_seconds = 60 }));
    endpoint = support.endpoint();
    for ([_][]const u8{ "s3", "s3express", "s3-object-lambda", "s3-outposts" }) |service| {
        endpoint.service = service;
        try testing.expectError(error.UnsupportedService, presign(&buffer, &endpoint, now, .{ .expires_seconds = 60 }));
    }
}
