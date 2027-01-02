//! `Request` against signatures that a second implementation computed: AWS Signature Version 4 in
//! Python, from the S3 API Reference. The read of a range is AWS's own example. botocore 1.45.8, the
//! signer of AWS's own SDK for Python, computed those with a session token, a checksum or a bucket owner.
const std = @import("std");
const constants = @import("constants.zig");
const Endpoint = @import("endpoint.zig").Endpoint;
const Request = @import("request.zig").Request;
const Write = @import("request.zig").Write;
const support = @import("s3_test_support.zig");

const testing = std.testing;
const limits = constants.limits;
const protocol = constants.protocol;
const signature_protocol = @import("sigv4").constants.protocol;
const now = support.unix_seconds;

/// Checks the head, the names of its fields but `authorization`, and the signature.
fn expect_request(request: *const Request, method: []const u8, target: []const u8, names: []const []const u8, signature: []const u8) !void {
    try testing.expectEqualStrings(method, request.method);
    try testing.expectEqualStrings(target, request.target());
    const fields = request.fields();
    try testing.expectEqual(names.len + 1, fields.len);
    for (names, fields[0..names.len]) |name, field| try testing.expectEqualStrings(name, field.name);
    const authorization = fields[names.len];
    try testing.expectEqualStrings("authorization", authorization.name);
    try testing.expect(std.mem.endsWith(u8, authorization.value, signature));
}

/// Checks that `client_headers` leaves out the first `left_out` fields, and no other.
fn expect_client_headers(request: *const Request, left_out: usize) !void {
    const headers = request.client_headers().headers;
    try testing.expectEqual(request.fields()[left_out..].ptr, headers.ptr);
    try testing.expectEqual(request.fields().len - left_out, headers.len);
}

test "a write signs its length and its condition, and no hash of its content" {
    var request: Request = undefined;
    const target = "/a%20b/%C3%A9.txt";
    try request.put(&support.endpoint(), now, .{ .key = "a b/\xc3\xa9.txt", .content_len = 7, .condition = .absent });
    try expect_request(&request, "PUT", target, &.{
        "content-length", "host", "if-none-match", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=1ab260ce682f0339c8385adf9a9f3fa73334af63cd4dd5f42b62cb343a5f6527");
    try testing.expectEqualStrings("7", request.fields()[0].value);
    try expect_client_headers(&request, 2);
    try testing.expectEqualStrings("*", request.fields()[2].value);
    try testing.expectEqualStrings("UNSIGNED-PAYLOAD", request.fields()[3].value);

    try request.put(&support.endpoint(), now, .{ .key = "a b/\xc3\xa9.txt", .content_len = 7, .condition = .{ .matches = "\"9b2c\"" } });
    try expect_request(&request, "PUT", target, &.{
        "content-length", "host", "if-match", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=c83532fd4c2140c19c8c7f426d26e1b5c73c33c3854cc9041db2c4801031aaa6");
    try testing.expectEqualStrings("\"9b2c\"", request.fields()[2].value);

    try request.put(&support.endpoint(), now, .{ .key = "test.txt", .content_len = 0 });
    try expect_request(&request, "PUT", "/test.txt", &.{
        "content-length", "host", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=5fee3e4606553a3597b0552f1dca35e225406e53a025187aba2818807d4d16b1");
}

test "a write with a checksum signs it" {
    var request: Request = undefined;
    var endpoint = support.endpoint();
    const target = "/a%20b/%C3%A9.txt";
    // The CRC-32C of "123456789".
    const write: Write = .{
        .key = "a b/\xc3\xa9.txt",
        .content_len = 9,
        .condition = .absent,
        .checksum = .{ .crc32c = 0xe306_9283 },
    };
    try request.put(&endpoint, now, write);
    try expect_request(&request, "PUT", target, &.{
        "content-length", "host", "if-none-match", "x-amz-checksum-crc32c", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=70cc20d07de4e99024900d2c6be3dcd8a2f6745a92329bc53b0c1a6e808fc8ef");
    try testing.expectEqualStrings("4waSgw==", request.fields()[3].value);
    try expect_client_headers(&request, 2);

    endpoint.session_token = support.session_token;
    try request.put(&endpoint, now, write);
    try expect_request(&request, "PUT", target, &.{
        "content-length",       "host",       "if-none-match",        "x-amz-checksum-crc32c",
        "x-amz-content-sha256", "x-amz-date", "x-amz-security-token",
    }, "Signature=5ca62a311282ff0d4473555c9c8eb4365005930657310f55520999e70f963229");
}

test "the S3 API Reference: a read signs its range" {
    var request: Request = undefined;
    try request.get(&support.endpoint(), now, "test.txt", .{ .offset = 0, .len = 10 });
    try expect_request(&request, "GET", "/test.txt", &.{
        "host", "range", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
    try testing.expectEqualStrings("bytes=0-9", request.fields()[1].value);
    try testing.expectEqualStrings(support.host, request.fields()[0].value);
    try expect_client_headers(&request, 1);
    try request.get(&support.endpoint(), now, "test.txt", null);
    try testing.expectEqual(4, request.fields().len);
}

test "a request with short-lived credentials signs their token" {
    var request: Request = undefined;
    var endpoint = support.endpoint();
    endpoint.session_token = support.session_token;
    try request.put(&endpoint, now, .{ .key = "a b/\xc3\xa9.txt", .content_len = 7, .condition = .absent });
    try expect_request(&request, "PUT", "/a%20b/%C3%A9.txt", &.{
        "content-length", "host", "if-none-match", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token",
    }, "Signature=1cd75d9524bab6e924aa91bbf843bd54a7de365e9e25430bb1e7b1e5fd61294e");
    try testing.expectEqualStrings(support.session_token, request.fields()[5].value);
    try expect_client_headers(&request, 2);

    try request.get(&endpoint, now, "test.txt", .{ .offset = 0, .len = 10 });
    try expect_request(&request, "GET", "/test.txt", &.{
        "host", "range", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token",
    }, "Signature=4e01769661b363bbde2a16af7fd95e732d7a024eef8d4802387958cea3a97daf");
}

test "each request signs the account that must own the bucket" {
    var request: Request = undefined;
    var endpoint = support.endpoint();
    endpoint.expected_bucket_owner = "111122223333";
    try request.get(&endpoint, now, "test.txt", null);
    try expect_request(&request, "GET", "/test.txt", &.{
        "host", "x-amz-content-sha256", "x-amz-date", "x-amz-expected-bucket-owner",
    }, "Signature=f23b8243fedf8574868ef0303eb65d58cf3e233015cb7558fb8c37cbf7254325");
    try testing.expectEqualStrings("111122223333", request.fields()[3].value);

    endpoint.session_token = support.session_token;
    try request.put(&endpoint, now, .{
        .key = "a b/\xc3\xa9.txt",
        .content_len = 9,
        .condition = .absent,
        .checksum = .{ .crc32c = 0xe306_9283 },
    });
    try expect_request(&request, "PUT", "/a%20b/%C3%A9.txt", &.{
        "content-length", "host",                        "if-none-match",        "x-amz-checksum-crc32c", "x-amz-content-sha256",
        "x-amz-date",     "x-amz-expected-bucket-owner", "x-amz-security-token",
    }, "Signature=4945e407b5601cb24aa5c12de200236406a02e9be913f390caaffc3277e2500a");
    try expect_client_headers(&request, 2);

    try request.delete(&endpoint, now, "test.txt");
    try testing.expectEqualStrings("x-amz-expected-bucket-owner", request.fields()[3].name);
    try request.list(&endpoint, now, .{});
    try testing.expectEqualStrings("x-amz-expected-bucket-owner", request.fields()[3].name);
}

test "a delete signs the hash of no bytes" {
    var request: Request = undefined;
    try request.delete(&support.endpoint(), now, "test.txt");
    try expect_request(&request, "DELETE", "/test.txt", &.{
        "host", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=6c438fd8462d72c52c853c21024341c13138927b9fa4d2863a4f639bc99f25fe");
    try testing.expectEqualStrings(signature_protocol.empty_payload_hash, request.fields()[1].value);
    try testing.expectEqualStrings(support.timestamp, request.fields()[2].value);
}

test "a listing encodes its prefix and its first key" {
    var request: Request = undefined;
    try request.list(&support.endpoint(), now, .{ .prefix = "a/", .start_after = "a/b c" });
    try expect_request(&request, "GET", "/?list-type=2&max-keys=1000&prefix=a%2F&start-after=a%2Fb%20c", &.{
        "host", "x-amz-content-sha256", "x-amz-date",
    }, "Signature=7f38560c6b4a747d3728eb8d76a3e5cffe7db53f15850ba5a61671810c0942f7");
    try request.list(&support.endpoint(), now, .{ .keys_max = 1 });
    try testing.expectEqualStrings("/?list-type=2&max-keys=1&prefix=", request.target());
}

test "the longest key and the longest listing fit, and one byte more does not" {
    var request: Request = undefined;
    const key = " " ** protocol.key_len_max;
    try request.get(&support.endpoint(), now, key, null);
    try testing.expectEqual(1 + 3 * protocol.key_len_max, request.target().len);
    try testing.expectError(error.InvalidKey, request.get(&support.endpoint(), now, key ++ "a", null));

    const query_start = "list-type=2&max-keys=1000&prefix=";
    const prefix = "a" ** (limits.query_len_max - query_start.len);
    try request.list(&support.endpoint(), now, .{ .prefix = prefix });
    try testing.expectEqual(limits.target_len_max, request.target().len);
    try testing.expectError(error.NoSpaceLeft, request.list(&support.endpoint(), now, .{ .prefix = prefix ++ "a" }));
}

test "the longest endpoint and the longest fields fit" {
    var request: Request = undefined;
    var endpoint = support.endpoint();
    endpoint.host = ("a" ** (limits.host_len_max - ":65535".len)) ++ ":65535";
    endpoint.region = "r" ** limits.region_len_max;
    endpoint.access_key_id = "k" ** limits.access_key_id_len_max;
    endpoint.secret_access_key = "s" ** limits.secret_access_key_len_max;
    endpoint.session_token = support.session_token;
    endpoint.expected_bucket_owner = "9" ** protocol.account_id_len;
    const tag = "\"" ++ ("t" ** (limits.entity_tag_len_max - 2)) ++ "\"";
    try request.put(&endpoint, signature_protocol.unix_seconds_end - 1, .{ .key = "a", .content_len = std.math.maxInt(u64), .condition = .{ .matches = tag } });
    try request.put(&endpoint, now, .{ .key = "a", .content_len = std.math.maxInt(u64), .condition = .absent, .checksum = .{ .crc32c = std.math.maxInt(u32) } });
    try testing.expectEqual(limits.fields_max, request.fields().len);
    var names_len: usize = 0;
    for (request.fields()[0..limits.signed_fields_max]) |field| names_len += field.name.len + ";".len;
    try testing.expectEqual(limits.signed_names_len_max, names_len);
}

/// Every refusal leaves a request with no field, so no program sends half of one.
fn expect_refused(expected: Request.Error, request: *const Request, result: Request.Error!void) !void {
    try testing.expectError(expected, result);
    try testing.expectEqual(0, request.fields().len);
    try testing.expectEqual(0, request.client_headers().headers.len);
}

test "each value that no request can hold is refused" {
    var request: Request = undefined;
    const endpoint = support.endpoint();
    try expect_refused(error.InvalidKey, &request, request.get(&endpoint, now, "", null));
    try expect_refused(error.InvalidKey, &request, request.delete(&endpoint, now, ""));
    try expect_refused(error.InvalidKey, &request, request.put(&endpoint, now, .{ .key = "", .content_len = 1 }));
    try expect_refused(error.InvalidRange, &request, request.get(&endpoint, now, "a", .{ .offset = 0, .len = 0 }));
    try expect_refused(error.InvalidEntityTag, &request, request.put(&endpoint, now, .{ .key = "a", .content_len = 1, .condition = .{ .matches = "9b2c" } }));
    try expect_refused(error.InvalidTime, &request, request.get(&endpoint, signature_protocol.unix_seconds_end, "a", null));
    try expect_refused(error.InvalidListing, &request, request.list(&endpoint, now, .{ .keys_max = 0 }));
    try expect_refused(error.InvalidListing, &request, request.list(&endpoint, now, .{ .keys_max = 1001 }));
    // A refusal clears the fields of the request before it.
    try request.get(&endpoint, now, "a", null);
    try expect_refused(error.InvalidListing, &request, request.list(&endpoint, now, .{ .keys_max = 0 }));
}

fn expect_endpoint_refused(expected: Request.Error, endpoint: Endpoint) !void {
    var request: Request = undefined;
    try expect_refused(expected, &request, request.get(&endpoint, now, "a", null));
}

test "an endpoint with an empty part, a part too long or a line's end is refused" {
    for ([_][]const u8{ "", "a b", "a/b", "a\r\nx: y", "user@a", "a" ** (limits.host_len_max + 1) }) |host| {
        var endpoint = support.endpoint();
        endpoint.host = host;
        try expect_endpoint_refused(error.InvalidHost, endpoint);
    }
    for ([_][]const u8{ "", "r\r\nx: y", "r" ** (limits.region_len_max + 1) }) |region| {
        var endpoint = support.endpoint();
        endpoint.region = region;
        try expect_endpoint_refused(error.InvalidCredentials, endpoint);
    }
    for ([_][]const u8{ "", "k\nx: y", "k" ** (limits.access_key_id_len_max + 1) }) |access_key_id| {
        var endpoint = support.endpoint();
        endpoint.access_key_id = access_key_id;
        try expect_endpoint_refused(error.InvalidCredentials, endpoint);
    }
    for ([_][]const u8{ "", "t\r\nx: y" }) |token| {
        var endpoint = support.endpoint();
        endpoint.session_token = token;
        try expect_endpoint_refused(error.InvalidCredentials, endpoint);
    }
    for ([_][]const u8{ "", "11112222333", "1111222233334", "11112222333a", "1111\r\nx: y4" }) |owner| {
        var endpoint = support.endpoint();
        endpoint.expected_bucket_owner = owner;
        try expect_endpoint_refused(error.InvalidBucketOwner, endpoint);
    }
    for ([_][]const u8{ "", "s" ** (limits.secret_access_key_len_max + 1) }) |secret| {
        var endpoint = support.endpoint();
        endpoint.secret_access_key = secret;
        try expect_endpoint_refused(error.InvalidCredentials, endpoint);
    }
}
