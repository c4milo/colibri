//! A presigned request: a GET with its signature in the query, not in `authorization` (decision
//! 212). One text then holds the whole request, and whoever has the text can send it until it expires.
const std = @import("std");
const core = @import("core");
const http = @import("http");
const constants = @import("constants.zig");
const endpoint_file = @import("endpoint.zig");
const request_target = @import("request_target.zig");
const signature = @import("signature.zig");

const Endpoint = endpoint_file.Endpoint;
const Writer = core.Writer;
const limits = constants.limits;
const protocol = constants.protocol;
const names = protocol.parameter_names;

pub const PresignOptions = struct {
    /// The path, and "?" with the query when it has one, in the form that `Message.path` asks for. No
    /// parameter has a name that starts with `X-Amz-`, in any case: `presign` writes those.
    path: []const u8 = "/",
    /// How long the request is valid after the time of its signature: 1 to 604,800 seconds (7 days).
    /// Short-lived credentials can end before that, and the request ends with them.
    expires_seconds: u32,
};

pub const Error = signature.Error || error{
    /// The path is not in the form that `PresignOptions.path` asks for, or is longer than
    /// `target_len_max`.
    InvalidTarget,
    /// `expires_seconds` is 0 or more than 7 days.
    InvalidExpiration,
    /// The service is one of S3's, which sign a presigned request under other rules.
    UnsupportedService,
};

/// Signs a GET with no body at `unix_seconds`, and returns its URL, a slice of `buffer`, with the signature
/// in the query. The signature holds the host and no other header.
///
/// The URL is a secret, because it gives access. It also holds the session token, when there is one.
/// `NoSpaceLeft` tells that `buffer` is too short: encoding can make a session token three times as long.
pub fn presign(buffer: []u8, endpoint: *const Endpoint, unix_seconds: u64, options: PresignOptions) Error![]const u8 {
    for (protocol.s3_services) |service| {
        // AWS IAM User Guide, "Create a signed AWS API request": S3 takes the text UNSIGNED-PAYLOAD.
        if (std.mem.eql(u8, endpoint.service, service)) return error.UnsupportedService;
    }
    // AWS IAM User Guide, "Authentication methods": X-Amz-Expires is 1 to 604800.
    if (options.expires_seconds == 0 or options.expires_seconds > protocol.expires_seconds_max) return error.InvalidExpiration;
    // AWS IAM User Guide, "Create a signed AWS API request": CanonicalUri and CanonicalQueryString.
    if (options.path.len > limits.target_len_max or !request_target.is_canonical(options.path)) return error.InvalidTarget;
    const path, const query = request_target.split(options.path);
    const before_len = try len_before_signature(query);
    const after = std.mem.trimStart(u8, query[before_len..], "&");

    var timestamp: [protocol.timestamp_len]u8 = undefined;
    var scope_buffer: [limits.scope_len_max]u8 = undefined;
    const scope = try signature.write_time_and_scope(&timestamp, &scope_buffer, endpoint, unix_seconds);

    var writer = Writer.init(buffer);
    for ([_][]const u8{ "https://", endpoint.host, path, "?" }) |part| try writer.write_bytes(part);
    const query_start = writer.written().len;
    // The names are in ascending order, which the signature needs.
    if (before_len > 0) {
        try writer.write_bytes(query[0..before_len]);
        try writer.write_byte('&');
    }
    try write_parameters(&writer, endpoint, &timestamp, scope, options.expires_seconds);
    if (after.len > 0) {
        try writer.write_byte('&');
        try writer.write_bytes(after);
    }

    const hex = try signature.compute(endpoint, &timestamp, scope, .{
        .method = "GET",
        .path = path,
        .path_encoding = .twice,
        .query = writer.written()[query_start..],
        .fields = &.{.{ .name = protocol.names.host, .value = endpoint.host }},
        .payload_hash = protocol.empty_payload_hash,
    });
    // A service leaves the signature out of the query that it signs, so it can stand at the end.
    try writer.write_bytes("&" ++ names.signature ++ "=");
    try writer.write_bytes(&hex);
    return writer.written();
}

/// The bytes of `query` before the "&" where the parameters of the signature belong: the parameters whose
/// names sort before `X-Amz-`. Refuses a name that starts with it.
fn len_before_signature(query: []const u8) error{InvalidTarget}!usize {
    const prefix = protocol.parameter_name_prefix;
    var before_len: usize = 0;
    var parameters = std.mem.splitScalar(u8, query, '&');
    while (parameters.next()) |parameter| {
        const name = std.mem.sliceTo(parameter, '=');
        // AWS IAM User Guide, "Authentication methods": the signature's parameters have these names.
        if (std.ascii.startsWithIgnoreCase(name, prefix)) return error.InvalidTarget;
        if (std.mem.lessThan(u8, name, prefix)) {
            before_len = if (parameters.index) |next| next - "&".len else query.len;
        }
    }
    return before_len;
}

/// Writes each parameter of the signature but the signature itself, in ascending order of name.
fn write_parameters(
    writer: *Writer,
    endpoint: *const Endpoint,
    timestamp: *const [protocol.timestamp_len]u8,
    scope: []const u8,
    expires_seconds: u32,
) Writer.Error!void {
    try writer.write_bytes(names.algorithm ++ "=" ++ protocol.algorithm ++ "&" ++ names.credential ++ "=");
    for ([_][]const u8{ endpoint.access_key_id, "/", scope }) |part| {
        try http.uri.write_encoded(writer, part, .unreserved);
    }
    try writer.write_bytes("&" ++ names.date ++ "=");
    try writer.write_bytes(timestamp);
    var decimal: [limits.decimal_len_max]u8 = undefined;
    try writer.write_bytes("&" ++ names.expires ++ "=");
    try writer.write_bytes(std.fmt.bufPrint(&decimal, "{d}", .{expires_seconds}) catch unreachable);
    if (endpoint.session_token) |token| {
        try writer.write_bytes("&" ++ names.security_token ++ "=");
        try http.uri.write_encoded(writer, token, .unreserved);
    }
    try writer.write_bytes("&" ++ names.signed_headers ++ "=" ++ protocol.names.host);
}
