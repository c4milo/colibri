//! The values that S3 fixes for `s3`, which no one may change. The source is the "Authenticating
//! Requests (AWS Signature Version 4)" part of the Amazon S3 API Reference, and the page of each
//! request there (decision 201). `sigv4` has the values of the signature.
//! Decision 137 groups them, and `constants.zig` exports this file as `protocol`.
const std = @import("std");
const assert = std.debug.assert;
const signature_protocol = @import("sigv4").constants.protocol;

/// The service in the scope of a signature.
pub const service = signature_protocol.s3_service;

/// The value of `x-amz-content-sha256` for a request that signs no hash of its body.
pub const unsigned_payload = "UNSIGNED-PAYLOAD";

/// The most bytes of an object's key ("Naming Amazon S3 objects").
pub const key_len_max: usize = 1024;
/// The most keys that one page of a listing gives (`max-keys` of ListObjectsV2).
pub const listed_keys_max: u32 = 1000;

/// The digits of the identifier of an AWS account (AWS Account Management Reference Guide, "View AWS
/// account identifiers").
pub const account_id_len: usize = 12;

/// The bytes of a CRC-32C in base 64, with its padding (S3 API Reference, "PutObject").
pub const crc32c_text_len: usize = 8;

/// The names of the fields that the module writes and reads, each in lowercase as a signature needs.
pub const names = struct {
    pub const authorization = signature_protocol.names.authorization;
    pub const checksum_crc32c = "x-amz-checksum-crc32c";
    pub const content_length = signature_protocol.names.content_length;
    pub const content_range = "content-range";
    pub const content_sha256 = "x-amz-content-sha256";
    pub const date = signature_protocol.names.date;
    pub const entity_tag = "etag";
    pub const expected_bucket_owner = "x-amz-expected-bucket-owner";
    pub const host = signature_protocol.names.host;
    pub const if_match = "if-match";
    pub const if_none_match = "if-none-match";
    pub const range = "range";
    pub const security_token = signature_protocol.names.security_token;
};

comptime {
    assert(crc32c_text_len == std.base64.standard.Encoder.calcSize(@sizeOf(u32)));
}
