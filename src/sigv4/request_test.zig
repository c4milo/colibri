//! `Request` against signatures that a second implementation computed: botocore 1.45.8, the signer of
//! AWS's own SDK for Python, for the same requests. The two with the host `example.amazonaws.com` and
//! the path "/" are `get-vanilla` and `post-sts-header-before` of AWS's Signature Version 4 test suite.
const std = @import("std");
const http = @import("http");
const constants = @import("constants.zig");
const Endpoint = @import("endpoint.zig").Endpoint;
const Message = @import("request.zig").Message;
const Request = @import("request.zig").Request;
const support = @import("sigv4_test_support.zig");

const testing = std.testing;
const limits = constants.limits;
const protocol = constants.protocol;
const now = support.unix_seconds;

/// Checks the names of the request's fields in order, and the end of `authorization`: the names of the
/// signed fields and the signature.
fn expect_request(request: *const Request, names: []const []const u8, authorization_end: []const u8) !void {
    const fields = request.fields();
    try testing.expectEqual(names.len, fields.len);
    for (names, fields) |name, field| try testing.expectEqualStrings(name, field.name);
    try testing.expectStringEndsWith(fields[fields.len - 1].value, authorization_end);
}

test "AWS's test suite: a read, and a write with a session token" {
    var request: Request = undefined;
    var endpoint = support.endpoint();
    try request.sign(&endpoint, now, &.{ .method = "GET" });
    try expect_request(&request, &.{ "host", "x-amz-date", "authorization" }, "SignedHeaders=host;x-amz-date, " ++
        "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");

    endpoint.session_token = support.session_token;
    try request.sign(&endpoint, now, &.{ .method = "POST" });
    try expect_request(&request, &.{
        "content-length", "host", "x-amz-date", "x-amz-security-token", "authorization",
    }, "SignedHeaders=host;x-amz-date;x-amz-security-token, " ++
        "Signature=85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead");
    try testing.expectEqualStrings("0", request.fields()[0].value);
    try testing.expectEqualStrings(support.session_token, request.fields()[3].value);
}

/// A request of the Cloud Control API, with its headers out of order.
const create: Message = .{
    .method = "POST",
    .headers = &.{
        .{ .name = "x-amz-target", .value = "CloudApiService.CreateResource" },
        .{ .name = "content-type", .value = "application/x-amz-json-1.0" },
    },
    .body = "{\"TypeName\":\"AWS::S3::Bucket\"}",
};

fn cloud_control() Endpoint {
    var endpoint = support.endpoint();
    endpoint.host = "cloudcontrolapi.eu-west-1.amazonaws.com";
    endpoint.region = "eu-west-1";
    endpoint.service = "cloudcontrolapi";
    return endpoint;
}

test "a write signs its body and the program's headers, with a session token and without one" {
    var request: Request = undefined;
    var endpoint = cloud_control();
    try request.sign(&endpoint, now, &create);
    try expect_request(&request, &.{
        "content-length", "host", "x-amz-target", "content-type", "x-amz-date", "authorization",
    }, "/20150830/eu-west-1/cloudcontrolapi/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, " ++
        "Signature=8e796c02347f08f50e07d967757f9385f8b6e8b046f01be23f7899fc381344bb");
    try testing.expectEqualStrings("30", request.fields()[0].value);
    try testing.expectEqualStrings(endpoint.host, request.fields()[1].value);
    try testing.expectEqualStrings(support.timestamp, request.fields()[4].value);
    try testing.expectEqualStrings("POST", request.method);
    try testing.expectEqualStrings("/", request.target());

    endpoint.session_token = support.session_token;
    try request.sign(&endpoint, now, &create);
    try expect_request(&request, &.{
        "content-length", "host", "x-amz-target", "content-type", "x-amz-date", "x-amz-security-token", "authorization",
    }, "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, " ++
        "Signature=aae29a7488a6d8442f95198fdc8c56b3d9336f8f8c7fc7f0059dd580551fec5c");
}

test "a path is encoded again in the signature, and a query is not" {
    var request: Request = undefined;
    try request.sign(&support.endpoint(), now, &.{ .method = "GET", .path = "/a%20b/arn%3Aaws/" });
    try expect_request(&request, &.{ "host", "x-amz-date", "authorization" }, "Signature=3e782a1bff84b64d86a5b1f431a8ceb779eb221cc98cb09035553b07ab0778a8");
    const path = "/v1/tags?Name=a%2Fb&Name=c&Name-x=";
    try request.sign(&support.endpoint(), now, &.{ .method = "DELETE", .path = path });
    try expect_request(&request, &.{ "host", "x-amz-date", "authorization" }, "Signature=56e0ebe8fb3b8ba42974fedd7e55fdf125fb51b377e6b9590538d26b0791300b");
    try testing.expectEqualStrings(path, request.target());
}

test "client_headers leaves out the host and the length, and no other field" {
    var request: Request = undefined;
    for ([_]Message{ create, .{ .method = "GET", .headers = create.headers }, .{ .method = "PUT" }, .{ .method = "PATCH" } }) |message| {
        try request.sign(&support.endpoint(), now, &message);
        const headers = request.client_headers().headers;
        // The program's headers, the date and the signature.
        try testing.expectEqual(message.headers.len + 2, headers.len);
        for (headers) |header| {
            try testing.expect(!std.mem.eql(u8, header.name, "host") and !std.mem.eql(u8, header.name, "content-length"));
        }
    }
}

test "the length is there for a body, and for a POST or a PUT with none" {
    var request: Request = undefined;
    const cases = [_]struct { Message, ?[]const u8 }{
        .{ .{ .method = "POST" }, "0" },                  .{ .{ .method = "PUT" }, "0" },
        .{ .{ .method = "GET" }, null },                  .{ .{ .method = "DELETE" }, null },
        .{ .{ .method = "PATCH" }, null },                .{ .{ .method = "PATCH", .body = "a" }, "1" },
        .{ .{ .method = "DELETE", .body = "abc" }, "3" },
    };
    for (cases) |case| {
        try request.sign(&support.endpoint(), now, &case[0]);
        const first = request.fields()[0];
        try testing.expectEqualStrings(if (case[1] == null) "host" else "content-length", first.name);
        if (case[1]) |length| try testing.expectEqualStrings(length, first.value);
    }
}

/// `headers_max` headers whose names have `names_len` bytes together.
fn long_headers(headers: *[limits.headers_max]http.Field, names: []const u8) void {
    const name_len = names.len / headers.len;
    for (headers, 0..) |*header, index| {
        const end = if (index + 1 == headers.len) names.len else (index + 1) * name_len;
        header.* = .{ .name = names[index * name_len .. end], .value = "v" };
    }
}

test "the longest endpoint and the longest message fit, and one byte more does not" {
    var request: Request = undefined;
    var endpoint = support.endpoint();
    endpoint.host = ("a" ** (limits.host_len_max - ":65535".len)) ++ ":65535";
    endpoint.region = "r" ** limits.region_len_max;
    endpoint.service = "s" ** limits.service_len_max;
    endpoint.access_key_id = "k" ** limits.access_key_id_len_max;
    endpoint.secret_access_key = "s" ** limits.secret_access_key_len_max;
    endpoint.session_token = "t" ** http.core.constants.limits.field_value_len_max;

    // Each name is unique: the module's own three take their part, with a ";" for each field but one.
    const own_len = "host;x-amz-date;x-amz-security-token".len + limits.headers_max;
    comptime var names: [limits.signed_names_len_max - own_len + 1]u8 = undefined;
    comptime for (&names, 0..) |*byte, index| {
        byte.* = 'a' + index * limits.headers_max / names.len;
    };
    const longest = names;
    var headers: [limits.headers_max]http.Field = undefined;
    long_headers(&headers, longest[0 .. longest.len - 1]);
    const target = "/" ++ "a" ** (limits.target_len_max - 1);
    var message: Message = .{ .method = "POST", .path = target, .headers = &headers, .body = "a" };
    try request.sign(&endpoint, protocol.unix_seconds_end - 1, &message);
    try testing.expectEqual(limits.fields_max, request.fields().len);
    message.path = target ++ "a";
    try testing.expectError(error.InvalidTarget, request.sign(&endpoint, now, &message));
    message.path = target;
    long_headers(&headers, &longest);
    try testing.expectError(error.NoSpaceLeft, request.sign(&endpoint, now, &message));
}

/// Every refusal leaves a request with no field, so no program sends half of one.
fn expect_refused(expected: Request.Error, endpoint: *const Endpoint, unix_seconds: u64, message: *const Message) !void {
    var request: Request = undefined;
    try request.sign(&support.endpoint(), now, &create);
    try testing.expectError(expected, request.sign(endpoint, unix_seconds, message));
    try testing.expectEqual(0, request.fields().len);
    try testing.expectEqual(0, request.client_headers().headers.len);
}

test "each message and each time that sign refuses leaves no field" {
    const endpoint = support.endpoint();
    for ([_][]const u8{ "", "GET ", "GET\n/" }) |method| {
        try expect_refused(error.InvalidMethod, &endpoint, now, &.{ .method = method });
    }
    for ([_][]const u8{ "", "/a b", "/?b=1&a=1" }) |path| {
        try expect_refused(error.InvalidTarget, &endpoint, now, &.{ .method = "GET", .path = path });
    }
    for ([_]http.Field{
        .{ .name = "", .value = "a" },               .{ .name = "a b", .value = "a" },
        .{ .name = "Content-Type", .value = "a" },   .{ .name = "host", .value = "a" },
        .{ .name = "content-length", .value = "1" }, .{ .name = "authorization", .value = "a" },
        .{ .name = "x-amz-date", .value = "a" },     .{ .name = "x-amz-security-token", .value = "a" },
        .{ .name = "connection", .value = "close" }, .{ .name = "a", .value = "a\r\nb: c" },
        .{ .name = "a", .value = " a" },             .{ .name = "a", .value = "a  b" },
        .{ .name = "a", .value = "a\tb" },
    }) |header| {
        errdefer std.debug.print("header: {s}: {s}\n", .{ header.name, header.value });
        try expect_refused(error.InvalidHeader, &endpoint, now, &.{ .method = "GET", .headers = &.{header} });
    }
    const twice: [2]http.Field = @splat(.{ .name = "a", .value = "a" });
    try expect_refused(error.InvalidHeader, &endpoint, now, &.{ .method = "GET", .headers = &twice });
    var headers: [limits.headers_max + 1]http.Field = undefined;
    for (&headers, 0..) |*header, index| header.* = .{ .name = "abcdefghij"[index..][0..1], .value = "a" };
    try expect_refused(error.InvalidHeader, &endpoint, now, &.{ .method = "GET", .headers = &headers });
    try expect_refused(error.InvalidTime, &endpoint, protocol.unix_seconds_end, &.{ .method = "GET" });
}

test "an endpoint with an empty part, a part too long or a line's end is refused" {
    const Part = std.meta.FieldEnum(Endpoint);
    const cases = .{
        .{ Part.host, error.InvalidHost, limits.host_len_max },
        .{ Part.region, error.InvalidCredentials, limits.region_len_max },
        .{ Part.service, error.InvalidCredentials, limits.service_len_max },
        .{ Part.access_key_id, error.InvalidCredentials, limits.access_key_id_len_max },
        .{ Part.session_token, error.InvalidCredentials, http.core.constants.limits.field_value_len_max },
    };
    inline for (cases) |case| {
        for ([_][]const u8{ "", "a\r\nx: y", "a" ** (case[2] + 1) }) |value| {
            errdefer std.debug.print("{t}: {s}\n", .{ case[0], value });
            var endpoint = support.endpoint();
            @field(endpoint, @tagName(case[0])) = value;
            try expect_refused(case[1], &endpoint, now, &.{ .method = "GET" });
        }
    }
    for ([_][]const u8{ "", "s" ** (limits.secret_access_key_len_max + 1) }) |secret| {
        var endpoint = support.endpoint();
        endpoint.secret_access_key = secret;
        try expect_refused(error.InvalidCredentials, &endpoint, now, &.{ .method = "GET" });
    }
}
