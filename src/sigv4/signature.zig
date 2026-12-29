//! The signature of a request, AWS Signature Version 4: four HMAC-SHA256 calls for its key, and one
//! over a text that holds the hash of the request (decisions 201, 210 and 212). `sign` writes it as
//! `authorization`, and `presign.zig` writes it in the query.
//!
//! A service builds the same text from the request that it got. So each byte of the request that this
//! file hashes must be a byte that goes on the wire, or follow from one.
//!
//! chapulin computes each hash and HMAC (CLAUDE.md non-negotiable 2). The secret key is the caller's.
//! Each value that a call computes from it is on the stack, and the call wipes it before it returns.
const std = @import("std");
const assert = std.debug.assert;
const stdx_crypto = @import("stdx").crypto;
const core = @import("core");
const http = @import("http");
const constants = @import("constants.zig");
const endpoint_file = @import("endpoint.zig");
const signing_time = @import("signing_time.zig");

const Writer = core.Writer;
const Hash = stdx_crypto.hash.Sha256;
const limits = constants.limits;
const protocol = constants.protocol;

const Mac = [protocol.sha256_len]u8;

/// The parts of a request that its signature holds, each as it goes on the wire.
pub const Signed = struct {
    method: []const u8,
    path: []const u8,
    /// How the service encodes the path that it got before it hashes it.
    path_encoding: PathEncoding,
    query: []const u8,
    /// With names in lowercase, and one line for each name. `sign` takes any order, and `compute` the
    /// ascending one. No value starts or ends with a space. For `sign`, `x-amz-date` is one of them, and so
    /// is `x-amz-security-token` when the endpoint has a token. `presign` has both in the query.
    fields: []const http.Field,
    /// The SHA-256 of the body in hex, or the text that takes its place in `x-amz-content-sha256`.
    payload_hash: []const u8,
};

/// The path in the signature.
pub const PathEncoding = enum {
    /// The path as it goes on the wire, for S3.
    once,
    /// The path percent-encoded again, for each other service. The path on the wire has unreserved
    /// bytes, "/" and percent-encoded bytes alone, so each "%" becomes "%25" and no other byte changes.
    twice,
};

pub const Error = endpoint_file.Error || Writer.Error || error{
    /// The time is in the year 10000 or later.
    InvalidTime,
    /// chapulin refused a value or a length, or `Signed.fields` has none or too many.
    Invalid,
};

/// Checks `endpoint`, writes the time to `timestamp`, and then writes the value of `authorization`.
/// Returns the slice of `buffer` that holds it. The `x-amz-date` of `signed.fields` is `timestamp`.
pub fn sign(timestamp: *[protocol.timestamp_len]u8, buffer: []u8, endpoint: *const endpoint_file.Endpoint, unix_seconds: u64, signed: Signed) Error![]const u8 {
    var scope_buffer: [limits.scope_len_max]u8 = undefined;
    const scope = try write_time_and_scope(timestamp, &scope_buffer, endpoint, unix_seconds);

    var ordered_buffer: [limits.signed_fields_max]http.Field = undefined;
    // AWS IAM User Guide, "Create a signed AWS API request": CanonicalHeaders has the host at least.
    if (signed.fields.len == 0 or signed.fields.len > ordered_buffer.len) return error.Invalid;
    const ordered = ordered_buffer[0..signed.fields.len];
    @memcpy(ordered, signed.fields);
    std.sort.insertion(http.Field, ordered, {}, is_before);
    var in_order = signed;
    in_order.fields = ordered;
    const signature = try compute(endpoint, timestamp, scope, in_order);

    var writer = Writer.init(buffer);
    const start = [_][]const u8{ protocol.algorithm, " Credential=", endpoint.access_key_id, "/", scope, ", SignedHeaders=" };
    for (start) |part| try writer.write_bytes(part);
    for (ordered, 0..) |field, index| {
        if (index > 0) try writer.write_byte(';');
        try writer.write_bytes(field.name);
    }
    try writer.write_bytes(", Signature=");
    try writer.write_bytes(&signature);
    return writer.written();
}

/// Checks `endpoint`, writes the time to `timestamp`, and returns the scope of the signature, a slice
/// of `scope_buffer`.
pub fn write_time_and_scope(
    timestamp: *[protocol.timestamp_len]u8,
    scope_buffer: *[limits.scope_len_max]u8,
    endpoint: *const endpoint_file.Endpoint,
    unix_seconds: u64,
) Error![]const u8 {
    try endpoint_file.check(endpoint);
    // AWS IAM User Guide, "Create a signed AWS API request": the time has the form YYYYMMDDTHHMMSSZ.
    if (unix_seconds >= protocol.unix_seconds_end) return error.InvalidTime;
    signing_time.write(timestamp, unix_seconds);
    var scope = Writer.init(scope_buffer);
    const date = timestamp[0..protocol.date_len];
    const parts = [_][]const u8{ date, "/", endpoint.region, "/", endpoint.service, "/", protocol.scope_end };
    for (parts) |part| try scope.write_bytes(part);
    return scope.written();
}

/// The signature in hex of `signed`, whose fields are in ascending order of name. `timestamp` and
/// `scope` are those that `write_time_and_scope` wrote for `endpoint`.
pub fn compute(
    endpoint: *const endpoint_file.Endpoint,
    timestamp: *const [protocol.timestamp_len]u8,
    scope: []const u8,
    signed: Signed,
) Error![protocol.sha256_hex_len]u8 {
    // Both callers order the fields: `sign` sorts them, and `presign` has one.
    assert(std.sort.isSorted(http.Field, signed.fields, {}, is_before));
    const request_hash = try hash_request(endpoint.crypto, signed);
    var text_buffer: [limits.string_to_sign_len_max]u8 = undefined;
    var text = Writer.init(&text_buffer);
    const parts = [_][]const u8{ protocol.algorithm, "\n", timestamp, "\n", scope, "\n", &request_hash };
    for (parts) |part| try text.write_bytes(part);

    // A function that returned the key would leave a copy on its stack, so it writes the key here.
    var key: Mac = undefined;
    defer std.crypto.secureZero(u8, &key);
    try write_signing_key(&key, endpoint, timestamp[0..protocol.date_len]);
    var mac: Mac = undefined;
    try hmac(&mac, &endpoint.crypto, &key, text.written());
    return std.fmt.bytesToHex(mac, .lower);
}

fn is_before(_: void, first: http.Field, second: http.Field) bool {
    return std.mem.order(u8, first.name, second.name) == .lt;
}

/// The hash in hex of the canonical request: the method, the path, the query, each field on a line,
/// an empty line, the names of the fields, and the hash of the body.
fn hash_request(crypto: stdx_crypto.Context, signed: Signed) error{Invalid}![protocol.sha256_hex_len]u8 {
    var hash = try Hash.init(crypto);
    for ([_][]const u8{ signed.method, "\n" }) |part| hash.update(part);
    hash_path(&hash, signed.path, signed.path_encoding);
    for ([_][]const u8{ "\n", signed.query, "\n" }) |part| hash.update(part);
    for (signed.fields) |field| {
        for ([_][]const u8{ field.name, ":", field.value, "\n" }) |part| hash.update(part);
    }
    hash.update("\n");
    for (signed.fields, 0..) |field, index| {
        if (index > 0) hash.update(";");
        hash.update(field.name);
    }
    hash.update("\n");
    hash.update(signed.payload_hash);
    var digest: Mac = undefined;
    hash.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

fn hash_path(hash: *Hash, path: []const u8, encoding: PathEncoding) void {
    if (encoding == .once) return hash.update(path);
    var parts = std.mem.splitScalar(u8, path, '%');
    hash.update(parts.first());
    while (parts.next()) |part| {
        hash.update("%25");
        hash.update(part);
    }
}

/// Writes the key of a day, a region and a service: four HMACs, each under the result of the one
/// before. The caller wipes `key`, after an error too.
fn write_signing_key(key: *Mac, endpoint: *const endpoint_file.Endpoint, date: []const u8) Error!void {
    var first_buffer: [protocol.secret_prefix.len + limits.secret_access_key_len_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &first_buffer);
    var first = Writer.init(&first_buffer);
    try first.write_bytes(protocol.secret_prefix);
    try first.write_bytes(endpoint.secret_access_key);

    try hmac(key, &endpoint.crypto, first.written(), date);
    // chapulin does not say that a result may take the place of its key.
    var before: Mac = undefined;
    defer std.crypto.secureZero(u8, &before);
    for ([_][]const u8{ endpoint.region, endpoint.service, protocol.scope_end }) |part| {
        before = key.*;
        try hmac(key, &endpoint.crypto, &before, part);
    }
}

/// Writes the HMAC-SHA256 of `message` under `key`.
fn hmac(mac: *Mac, crypto: *const stdx_crypto.Context, key: []const u8, message: []const u8) error{Invalid}!void {
    try crypto.hash.hmac(mac, &.{ .algorithm = .sha256, .key = key, .message = message });
}
