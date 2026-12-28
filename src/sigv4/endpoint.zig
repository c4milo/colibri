//! A service of Amazon Web Services in a region, and who signs the requests to it (decision 210).
const stdx_crypto = @import("stdx").crypto;
const http = @import("http");
const constants = @import("constants.zig");

const limits = constants.limits;

/// The caller owns each slice, and lends it to each call. A request keeps the slices `host` and
/// `session_token`.
pub const Endpoint = struct {
    /// The host of the service, such as `cloudcontrolapi.us-east-1.amazonaws.com`, with a port when it
    /// is not the scheme's (RFC 9110 §7.2).
    host: []const u8,
    /// The region in the signature, such as `us-east-1`. A service with one host for all regions still
    /// needs one, such as `us-east-1` for IAM.
    region: []const u8,
    /// The name of the service in the signature, such as `cloudcontrolapi`, `ec2` or `sts`. Some
    /// services sign with a name that their host does not have. `s3` signs the requests of S3, whose
    /// signature follows other rules.
    service: []const u8,
    access_key_id: []const u8,
    /// Secret. A call reads it to sign one request, and wipes each value that it computed from it.
    secret_access_key: []const u8,
    /// Secret. The token that comes with short-lived credentials, or null for a key with no token.
    session_token: ?[]const u8 = null,
    /// The program's one `stdx.crypto.init(features, random)` (decision 175), which hashes. A request
    /// draws no random bytes.
    crypto: stdx_crypto.Context,
};

pub const Error = error{
    /// The host is empty, too long, or no `uri-host [ ":" port ]`.
    InvalidHost,
    /// The region, the service or a part of the key is empty or longer than its limit, or the session
    /// token is empty. Or one of them, but not the secret key, is no field value.
    InvalidCredentials,
};

/// Refuses an endpoint that no request can name.
pub fn check(endpoint: *const Endpoint) Error!void {
    const host = endpoint.host;
    // RFC 9110 §7.2: Host = uri-host [ ":" port ]. §4.2.2 refuses an empty host.
    if (host.len == 0 or host.len > limits.host_len_max or !http.uri.is_host_port(host)) return error.InvalidHost;
    const lengths = has_length(endpoint.region, limits.region_len_max) and
        has_length(endpoint.service, limits.service_len_max) and
        has_length(endpoint.access_key_id, limits.access_key_id_len_max) and
        has_length(endpoint.secret_access_key, limits.secret_access_key_len_max);
    // AWS IAM User Guide, "Create a signed AWS API request": Credential has the first three.
    if (!lengths) return error.InvalidCredentials;
    for ([_][]const u8{ endpoint.region, endpoint.service, endpoint.access_key_id }) |part| {
        // RFC 9110 §5.5: a value with a line's end would add a line to the head.
        http.field.validate_value(part) catch return error.InvalidCredentials;
    }
    const token = endpoint.session_token orelse return;
    // AWS IAM User Guide, "Create a signed AWS API request": the field holds the token.
    if (token.len == 0) return error.InvalidCredentials;
    // RFC 9110 §5.5: the token is a field value of its own.
    http.field.validate_value(token) catch return error.InvalidCredentials;
}

fn has_length(value: []const u8, len_max: usize) bool {
    return value.len > 0 and value.len <= len_max;
}
