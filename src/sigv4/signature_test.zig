//! `signature.sign` against the signatures that AWS publishes: three of the Amazon S3 API Reference
//! ("Signature Calculations for the Authorization Header"), and `get-vanilla` of AWS's Signature
//! Version 4 test suite.
const std = @import("std");
const http = @import("http");
const constants = @import("constants.zig");
const sign = @import("signature.zig").sign;
const support = @import("sigv4_test_support.zig");

const testing = std.testing;

/// The time, the host and the key of the examples in the S3 API Reference.
const s3_unix_seconds: u64 = 1_369_353_600;
const s3_timestamp = "20130524T000000Z";
const date_field: http.Field = .{ .name = "x-amz-date", .value = s3_timestamp };
const hash_field: http.Field = .{ .name = "x-amz-content-sha256", .value = constants.protocol.empty_payload_hash };
const host_field: http.Field = .{ .name = "host", .value = "examplebucket.s3.amazonaws.com" };

fn expect_signature(expected: []const u8, path: []const u8, query: []const u8, fields: []const http.Field) !void {
    var endpoint = support.endpoint();
    endpoint.service = "s3";
    endpoint.access_key_id = "AKIAIOSFODNN7EXAMPLE";
    endpoint.secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    var buffer: [constants.limits.authorization_len_max]u8 = undefined;
    var timestamp: [constants.protocol.timestamp_len]u8 = undefined;
    const value = try sign(&timestamp, &buffer, &endpoint, s3_unix_seconds, .{
        .method = "GET",
        .path = path,
        .path_encoding = .once,
        .query = query,
        .fields = fields,
        .payload_hash = constants.protocol.empty_payload_hash,
    });
    try testing.expectEqualStrings(expected, value[value.len - constants.protocol.sha256_hex_len ..]);
}

test "the S3 API Reference: a read of a range, and a listing" {
    try expect_signature(
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        "/test.txt",
        "",
        &.{ host_field, .{ .name = "range", .value = "bytes=0-9" }, hash_field, date_field },
    );
    try expect_signature(
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
        "/",
        "max-keys=2&prefix=J",
        &.{ host_field, hash_field, date_field },
    );
}

test "AWS's test suite: the whole authorization of get-vanilla" {
    var buffer: [constants.limits.authorization_len_max]u8 = undefined;
    var timestamp: [constants.protocol.timestamp_len]u8 = undefined;
    const value = try sign(&timestamp, &buffer, &support.endpoint(), support.unix_seconds, .{
        .method = "GET",
        .path = "/",
        .path_encoding = .twice,
        .query = "",
        .fields = &.{
            .{ .name = "host", .value = support.host },
            .{ .name = "x-amz-date", .value = support.timestamp },
        },
        .payload_hash = constants.protocol.empty_payload_hash,
    });
    try testing.expectEqualStrings(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " ++
            "SignedHeaders=host;x-amz-date, " ++
            "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
        value,
    );
}

test "a request with no field, or with more than the limit, is refused" {
    const fields: [constants.limits.signed_fields_max + 1]http.Field = @splat(.{ .name = "a", .value = "b" });
    for ([_][]const http.Field{ &.{}, &fields }) |refused| {
        var buffer: [constants.limits.authorization_len_max]u8 = undefined;
        var timestamp: [constants.protocol.timestamp_len]u8 = undefined;
        try testing.expectError(error.Invalid, sign(&timestamp, &buffer, &support.endpoint(), support.unix_seconds, .{
            .method = "GET",
            .path = "/",
            .path_encoding = .once,
            .query = "",
            .fields = refused,
            .payload_hash = constants.protocol.empty_payload_hash,
        }));
    }
}
