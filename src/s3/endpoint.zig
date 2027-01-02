//! A bucket of a store, and who signs the requests to it (decision 201).
const std = @import("std");
const stdx_crypto = @import("stdx").crypto;
const sigv4 = @import("sigv4");
const constants = @import("constants.zig");

/// The caller owns each slice, and lends it to each call. A request keeps the slices `host`,
/// `session_token` and `expected_bucket_owner`.
pub const Endpoint = struct {
    /// The host that has the bucket in its name, `<bucket>.<store>`, with a port when it is not the
    /// scheme's (RFC 9110 §7.2). A request's path is then the key alone.
    host: []const u8,
    /// The region that the store gives for the bucket, such as `us-east-1`.
    region: []const u8,
    access_key_id: []const u8,
    /// Secret. A call reads it to sign one request, and wipes each value that it computed from it.
    secret_access_key: []const u8,
    /// Secret. The token that comes with short-lived credentials, or null for a key with no token.
    session_token: ?[]const u8 = null,
    /// The AWS account that must own the bucket, in 12 digits, or null to accept any owner. S3 answers 403
    /// when another account owns it (S3 User Guide, "Verifying bucket ownership with bucket owner
    /// condition"). A store that does not know the field can ignore it.
    expected_bucket_owner: ?[]const u8 = null,
    /// The program's one `stdx.crypto.init(features, random)` (decision 175), which hashes. A request
    /// draws no random bytes.
    crypto: stdx_crypto.Context,
};

/// AWS Account Management Reference Guide, "View AWS account identifiers": the identifier has 12 digits.
pub fn is_account_id(text: []const u8) bool {
    if (text.len != constants.protocol.account_id_len) return false;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

/// The endpoint as `sigv4` signs with it. It holds the slices of `endpoint`.
pub fn signing_endpoint(endpoint: *const Endpoint) sigv4.Endpoint {
    return .{
        .host = endpoint.host,
        .region = endpoint.region,
        .service = constants.protocol.service,
        .access_key_id = endpoint.access_key_id,
        .secret_access_key = endpoint.secret_access_key,
        .session_token = endpoint.session_token,
        .crypto = endpoint.crypto,
    };
}
