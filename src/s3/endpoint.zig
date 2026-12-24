//! A bucket of a store, and who signs the requests to it (decision 201).
const stdx_crypto = @import("stdx").crypto;
const http = @import("http");
const constants = @import("constants.zig");

const limits = constants.limits;

/// The caller owns each slice, and lends it to each call. A request keeps the slice `host` alone.
pub const Endpoint = struct {
    /// The host that has the bucket in its name, `<bucket>.<store>`, with a port when it is not the
    /// scheme's (RFC 9110 §7.2). A request's path is then the key alone.
    host: []const u8,
    /// The region that the store gives for the bucket, such as `us-east-1`.
    region: []const u8,
    access_key_id: []const u8,
    /// Secret. A call reads it to sign one request, and wipes each value that it computed from it.
    secret_access_key: []const u8,
    /// The program's one `stdx.crypto.init(features, random)` (decision 175), which hashes. A request
    /// draws no random bytes.
    crypto: stdx_crypto.Context,
};

pub const Error = error{
    /// The host is empty, too long, or no `uri-host [ ":" port ]`.
    InvalidHost,
    /// The region or a part of the key is empty, or longer than its limit.
    InvalidCredentials,
};

/// Refuses an endpoint that no request can name.
pub fn check(endpoint: *const Endpoint) Error!void {
    const host = endpoint.host;
    // RFC 9110 §7.2: Host = uri-host [ ":" port ]. §4.2.2 refuses an empty host.
    if (host.len == 0 or host.len > limits.host_len_max or !http.uri.is_host_port(host)) return error.InvalidHost;
    const lengths = has_length(endpoint.region, limits.region_len_max) and
        has_length(endpoint.access_key_id, limits.access_key_id_len_max) and
        has_length(endpoint.secret_access_key, limits.secret_access_key_len_max);
    // S3 API Reference, "Signature Calculations for the Authorization Header": Credential has both.
    if (!lengths) return error.InvalidCredentials;
}

fn has_length(value: []const u8, len_max: usize) bool {
    return value.len > 0 and value.len <= len_max;
}
