//! The bounds colibri chose for `sigv4`, which size memory or bound a loop. Design §8 step 146 chose
//! the first four values for `s3`, step 163 the others, and decision 209 records them. Ask the owner
//! before changing one (CLAUDE.md): the test at the end pins each value.
//! Decision 137 groups them, and `constants.zig` exports this file as `limits`.
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const protocol = @import("constants_protocol.zig");

/// The most bytes of the host with its port: a name of 253 bytes, ":" and five digits.
pub const host_len_max: usize = http.constants.protocol.host_name_len_max + ":65535".len;
/// The most bytes of a region's name, such as `us-east-1`.
pub const region_len_max: usize = 64;
/// The most bytes of an access key's identifier, and of its secret. AWS gives 20 and 40.
pub const access_key_id_len_max: usize = 128;
pub const secret_access_key_len_max: usize = 256;
/// The most bytes of a service's name in a signature, such as `cloudcontrolapi`.
pub const service_len_max: usize = 64;

/// The most bytes of a request's target, its path with its query.
pub const target_len_max: usize = 8192;
/// The headers that a program adds to one request, such as `content-type` and `x-amz-target`.
pub const headers_max: usize = 8;
/// The fields that one request signs: the program's, `host`, `x-amz-date` and
/// `x-amz-security-token`.
pub const signed_fields_max: usize = headers_max + 3;
/// The fields of one request: those that it signs, `content-length` and `authorization`.
pub const fields_max: usize = signed_fields_max + 2;
/// The most bytes of the names of the signed fields, each with a ";" after it.
pub const signed_names_len_max: usize = 512;

/// The most digits of a length.
pub const decimal_len_max: usize = std.fmt.count("{d}", .{std.math.maxInt(u64)});
/// The most bytes of a signature's scope, `<date>/<region>/<service>/aws4_request`.
pub const scope_len_max: usize = protocol.date_len + region_len_max + service_len_max + "///".len + protocol.scope_end.len;
/// The most bytes of the string that a signature signs: four lines.
pub const string_to_sign_len_max: usize = protocol.algorithm.len + protocol.timestamp_len + scope_len_max +
    protocol.sha256_hex_len + "\n\n\n".len;
/// The most bytes of `authorization`.
pub const authorization_len_max: usize = authorization_len(signed_names_len_max);

/// The most bytes of `authorization` whose signed fields have names of `names_len` bytes, each with a
/// ";" after it.
pub fn authorization_len(names_len: usize) usize {
    return protocol.algorithm.len + " Credential=".len + access_key_id_len_max + "/".len + scope_len_max +
        ", SignedHeaders=".len + names_len + ", Signature=".len + protocol.sha256_hex_len;
}

comptime {
    const limits = http.core.constants.limits;
    // A request is one that colibri's protocol modules write.
    assert(authorization_len_max <= limits.field_value_len_max);
    assert(host_len_max <= limits.field_value_len_max);
    assert(target_len_max <= limits.field_value_len_max);
    assert(fields_max <= limits.field_count_max);
}

test "decision 137: each limit holds the value that decision 209 records" {
    const expectEqual = std.testing.expectEqual;
    try expectEqual(259, host_len_max);
    try expectEqual(64, region_len_max);
    try expectEqual(128, access_key_id_len_max);
    try expectEqual(256, secret_access_key_len_max);
    try expectEqual(64, service_len_max);
    try expectEqual(8192, target_len_max);
    try expectEqual(8, headers_max);
    try expectEqual(512, signed_names_len_max);
}
