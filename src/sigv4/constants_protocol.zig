//! The values that AWS Signature Version 4 fixes for `sigv4`, which no one may change. The source is
//! "Create a signed AWS API request" and "Authentication methods" in the AWS IAM User Guide (decisions
//! 210 and 212).
//! Decision 137 groups them, and `constants.zig` exports this file as `protocol`.
const std = @import("std");
const assert = std.debug.assert;

/// The name of the signature's algorithm, which the string to sign and `authorization` start with.
pub const algorithm = "AWS4-HMAC-SHA256";
/// What stands before the secret key in the first key of the signature.
pub const secret_prefix = "AWS4";
/// The end of a signature's scope.
pub const scope_end = "aws4_request";

/// The name of S3 in a signature.
pub const s3_service = "s3";
/// The names in a signature of the services that serve the objects of S3, by the rules of S3.
pub const s3_services = [_][]const u8{ s3_service, "s3express", "s3-object-lambda", "s3-outposts" };

/// The bytes of a signature's time, `YYYYMMDDTHHMMSSZ`, and of the date at its start.
pub const timestamp_len: usize = "YYYYMMDDTHHMMSSZ".len;
pub const date_len: usize = "YYYYMMDD".len;
/// The seconds from the Unix epoch to 10000-01-01T00:00:00Z, the first time whose year has more than
/// the four digits of a timestamp.
pub const unix_seconds_end: u64 = 253_402_300_800;

/// The bytes of a SHA-256 digest, and of its text in hex.
pub const sha256_len: usize = 32;
pub const sha256_hex_len: usize = 2 * sha256_len;
/// The SHA-256 of no bytes, for a request with no body.
pub const empty_payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The names of the fields that the module writes, each in lowercase as a signature needs.
pub const names = struct {
    pub const authorization = "authorization";
    pub const content_length = "content-length";
    pub const date = "x-amz-date";
    pub const host = "host";
    pub const security_token = "x-amz-security-token";
};

/// The names of the query's parameters that `presign` writes, in the case that AWS gives them.
pub const parameter_names = struct {
    pub const algorithm = "X-Amz-Algorithm";
    pub const credential = "X-Amz-Credential";
    pub const date = "X-Amz-Date";
    pub const expires = "X-Amz-Expires";
    pub const security_token = "X-Amz-Security-Token";
    pub const signed_headers = "X-Amz-SignedHeaders";
    pub const signature = "X-Amz-Signature";
};
/// The start of each of those names.
pub const parameter_name_prefix = "X-Amz-";
/// The longest time that a presigned request is valid for, in seconds: seven days.
pub const expires_seconds_max: u32 = 604_800;

comptime {
    assert(date_len < timestamp_len);
    assert(empty_payload_hash.len == sha256_hex_len);
}

test "the hash of no bytes is SHA-256's" {
    var digest: [sha256_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("", &digest, .{});
    try std.testing.expectEqualStrings(empty_payload_hash, &std.fmt.bytesToHex(digest, .lower));
}
