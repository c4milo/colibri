//! The bounds colibri chose for `s3`, which size memory or bound a loop. Design §8 step 146 chose
//! each value, and decision 201 records it. Decisions 210, 213 and 215 raise `signed_fields_max`. Ask the owner
//! before changing one (CLAUDE.md): the test at the end pins each value.
//! Decision 137 groups them, and `constants.zig` exports this file as `limits`.
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const sigv4_constants = @import("sigv4").constants;
const protocol = @import("constants_protocol.zig");

/// The most bytes of the host with its bucket and its port, of a region's name, and of an access key's
/// identifier and its secret. `sigv4` signs with them, so they are its limits (decision 210).
pub const host_len_max: usize = sigv4_constants.limits.host_len_max;
pub const region_len_max: usize = sigv4_constants.limits.region_len_max;
pub const access_key_id_len_max: usize = sigv4_constants.limits.access_key_id_len_max;
pub const secret_access_key_len_max: usize = sigv4_constants.limits.secret_access_key_len_max;
/// The most bytes of an entity tag with its quotes. An MD5 in hex with a count of parts has 40.
pub const entity_tag_len_max: usize = 128;
/// The most bytes of a listing's query, percent-encoded. A prefix and a key of 1,024 bytes that need
/// no encoding fit.
pub const query_len_max: usize = 4096;
/// The most bytes of an XML reference after its "&": the number of the last character has 9 with its
/// ";", and `#` and eight digits have 10.
pub const reference_len_max: usize = 10;

/// The fields that one request signs: `content-length`, `host`, a condition or a range,
/// `x-amz-checksum-crc32c`, `x-amz-content-sha256`, `x-amz-date`, `x-amz-expected-bucket-owner` and
/// `x-amz-security-token`.
pub const signed_fields_max: usize = 8;
/// The fields of one request: those that it signs, and `authorization`.
pub const fields_max: usize = signed_fields_max + 1;

/// The most digits of a length or of an offset.
pub const decimal_len_max: usize = sigv4_constants.limits.decimal_len_max;
/// The most bytes of a range's value, `bytes=<first>-<last>`.
pub const range_len_max: usize = "bytes=".len + decimal_len_max + "-".len + decimal_len_max;

/// The most bytes of a request's target. A key's path has three bytes for each of the key's, and a
/// listing's is "/", "?" and its query.
pub const target_len_max: usize = @max(
    "/".len + http.uri.encoded_len * protocol.key_len_max,
    "/?".len + query_len_max,
);
/// The most bytes of the names of the signed fields, each with a ";" after it.
pub const signed_names_len_max: usize = protocol.names.content_length.len + protocol.names.host.len +
    protocol.names.if_none_match.len + protocol.names.checksum_crc32c.len + protocol.names.content_sha256.len +
    protocol.names.date.len + protocol.names.expected_bucket_owner.len + protocol.names.security_token.len +
    signed_fields_max;
/// The most bytes of `authorization`.
pub const authorization_len_max: usize = sigv4_constants.limits.authorization_len(signed_names_len_max);

comptime {
    // `sigv4` signs no more fields.
    assert(signed_fields_max <= sigv4_constants.limits.signed_fields_max);
    const limits = http.core.constants.limits;
    // A request is one that colibri's protocol modules write.
    assert(authorization_len_max <= limits.field_value_len_max);
    assert(host_len_max <= limits.field_value_len_max);
    assert(fields_max <= limits.field_count_max);
    assert(entity_tag_len_max <= limits.field_value_len_max);
}

test "decision 137: each limit holds the value that decisions 201, 210, 213 and 215 record" {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(259, host_len_max);
    try expectEqual(64, region_len_max);
    try expectEqual(128, access_key_id_len_max);
    try expectEqual(256, secret_access_key_len_max);
    try expectEqual(128, entity_tag_len_max);
    try expectEqual(4096, query_len_max);
    try expectEqual(10, reference_len_max);
    try expectEqual(8, signed_fields_max);
}
