//! The values that S3 and AWS Signature Version 4 fix for `s3`, which no one may change. The source is
//! the "Authenticating Requests (AWS Signature Version 4)" part of the Amazon S3 API Reference, and
//! the page of each request there (decision 201).
//! Decision 137 groups them, and `constants.zig` exports this file as `protocol`.
const std = @import("std");
const assert = std.debug.assert;

/// The name of the signature's algorithm, which the string to sign and `authorization` start with.
pub const algorithm = "AWS4-HMAC-SHA256";
/// What stands before the secret key in the first key of the signature.
pub const secret_prefix = "AWS4";
/// The service in the scope of a signature.
pub const service = "s3";
/// The end of a signature's scope.
pub const scope_end = "aws4_request";

/// The bytes of a signature's time, `YYYYMMDDTHHMMSSZ`, and of the date at its start.
pub const timestamp_len: usize = "YYYYMMDDTHHMMSSZ".len;
pub const date_len: usize = "YYYYMMDD".len;
/// The seconds from the Unix epoch to 10000-01-01T00:00:00Z, the first time whose year has more than
/// the four digits of a timestamp.
pub const unix_seconds_end: u64 = 253_402_300_800;

/// The bytes of a SHA-256 digest, and of its text in hex.
pub const sha256_len: usize = 32;
pub const sha256_hex_len: usize = 2 * sha256_len;

/// The value of `x-amz-content-sha256` for a request that signs no hash of its body.
pub const unsigned_payload = "UNSIGNED-PAYLOAD";
/// The SHA-256 of no bytes, for a request with no body.
pub const empty_payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The most bytes of an object's key ("Naming Amazon S3 objects").
pub const key_len_max: usize = 1024;
/// The most keys that one page of a listing gives (`max-keys` of ListObjectsV2).
pub const listed_keys_max: u32 = 1000;

/// The names of the fields that the module writes and reads, each in lowercase as a signature needs.
pub const names = struct {
    pub const authorization = "authorization";
    pub const content_length = "content-length";
    pub const content_range = "content-range";
    pub const content_sha256 = "x-amz-content-sha256";
    pub const date = "x-amz-date";
    pub const entity_tag = "etag";
    pub const host = "host";
    pub const if_match = "if-match";
    pub const if_none_match = "if-none-match";
    pub const range = "range";
};

comptime {
    assert(date_len < timestamp_len);
    assert(empty_payload_hash.len == sha256_hex_len);
}

test "the hash of no bytes is SHA-256's" {
    var digest: [sha256_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("", &digest, .{});
    try std.testing.expectEqualStrings(empty_payload_hash, &std.fmt.bytesToHex(digest, .lower));
}
