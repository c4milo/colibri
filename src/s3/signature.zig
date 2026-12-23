//! The signature of a request, AWS Signature Version 4: `authorization` with four HMAC-SHA256 calls
//! for its key, and one over a text that holds the hash of the request (decision 201).
//!
//! A store builds the same text from the request that it got. So each byte of the request that this
//! file hashes must be a byte that goes on the wire.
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

const Writer = core.Writer;
const Hash = stdx_crypto.hash.Sha256;
const limits = constants.limits;
const protocol = constants.protocol;

const Mac = [protocol.sha256_len]u8;

/// The parts of a request that its signature holds, each as it goes on the wire.
pub const Signed = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    /// In ascending order of their names, which are in lowercase. No value starts or ends with a space.
    fields: []const http.Field,
    /// The value of `x-amz-content-sha256`.
    payload_hash: []const u8,
    timestamp: *const [protocol.timestamp_len]u8,
    service: []const u8,
};

pub const Error = Writer.Error || error{
    /// chapulin refused a value or a length.
    Invalid,
};

/// Writes the value of `authorization`, and returns the slice of `buffer` that holds it.
pub fn sign(buffer: *[limits.authorization_len_max]u8, endpoint: *const endpoint_file.Endpoint, signed: Signed) Error![]const u8 {
    assert(signed.fields.len > 0 and signed.fields.len <= limits.signed_fields_max);
    assert(are_in_order(signed.fields));
    var scope_buffer: [limits.scope_len_max]u8 = undefined;
    var scope = Writer.init(&scope_buffer);
    const date = signed.timestamp[0..protocol.date_len];
    const scope_parts = [_][]const u8{ date, "/", endpoint.region, "/", signed.service, "/", protocol.scope_end };
    for (scope_parts) |part| try scope.write_bytes(part);

    const request_hash = try hash_request(endpoint.crypto, signed);
    var text_buffer: [limits.string_to_sign_len_max]u8 = undefined;
    var text = Writer.init(&text_buffer);
    const text_parts = [_][]const u8{ protocol.algorithm, "\n", signed.timestamp, "\n", scope.written(), "\n", &request_hash };
    for (text_parts) |part| try text.write_bytes(part);

    var key = try signing_key(endpoint, date, signed.service);
    defer std.crypto.secureZero(u8, &key);
    const signature = std.fmt.bytesToHex(try hmac(&endpoint.crypto, &key, text.written()), .lower);

    var writer = Writer.init(buffer);
    const start = [_][]const u8{ protocol.algorithm, " Credential=", endpoint.access_key_id, "/", scope.written(), ", SignedHeaders=" };
    for (start) |part| try writer.write_bytes(part);
    for (signed.fields, 0..) |field, index| {
        if (index > 0) try writer.write_byte(';');
        try writer.write_bytes(field.name);
    }
    try writer.write_bytes(", Signature=");
    try writer.write_bytes(&signature);
    return writer.written();
}

fn are_in_order(fields: []const http.Field) bool {
    for (fields[1..], fields[0 .. fields.len - 1]) |field, before| {
        if (std.mem.order(u8, before.name, field.name) != .lt) return false;
    }
    return true;
}

/// The hash in hex of the canonical request: the method, the path, the query, each field on a line,
/// an empty line, the names of the fields, and the hash of the body.
fn hash_request(crypto: stdx_crypto.Context, signed: Signed) error{Invalid}![protocol.sha256_hex_len]u8 {
    var hash = try Hash.init(crypto);
    for ([_][]const u8{ signed.method, "\n", signed.path, "\n", signed.query, "\n" }) |part| hash.update(part);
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

/// The key of a day, a region and a service: four HMACs, each under the result of the one before.
fn signing_key(endpoint: *const endpoint_file.Endpoint, date: []const u8, service: []const u8) Error!Mac {
    var first_buffer: [protocol.secret_prefix.len + limits.secret_access_key_len_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &first_buffer);
    var first = Writer.init(&first_buffer);
    try first.write_bytes(protocol.secret_prefix);
    try first.write_bytes(endpoint.secret_access_key);

    var key = try hmac(&endpoint.crypto, first.written(), date);
    errdefer std.crypto.secureZero(u8, &key);
    for ([_][]const u8{ endpoint.region, service, protocol.scope_end }) |part| {
        key = try hmac(&endpoint.crypto, &key, part);
    }
    return key;
}

fn hmac(crypto: *const stdx_crypto.Context, key: []const u8, message: []const u8) error{Invalid}!Mac {
    var mac: Mac = undefined;
    try crypto.hash.hmac(&mac, &.{ .algorithm = .sha256, .key = key, .message = message });
    return mac;
}
