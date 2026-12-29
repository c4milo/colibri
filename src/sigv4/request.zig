//! One signed request to a service, in storage that the caller places (decision 210).
//!
//! The signature holds the method, the target, the program's headers, the host, the time, the session
//! token and the hash of the body. A service refuses a request in which someone changed one of them.
const std = @import("std");
const assert = std.debug.assert;
const stdx_crypto = @import("stdx").crypto;
const http = @import("http");
const constants = @import("constants.zig");
const endpoint_file = @import("endpoint.zig");
const request_target = @import("request_target.zig");
const signature = @import("signature.zig");

const Endpoint = endpoint_file.Endpoint;
const Field = http.Field;
const limits = constants.limits;
const protocol = constants.protocol;
const names = protocol.names;

/// The request that a program wants to sign. Its fields have the names that
/// `client.Request` gives them.
pub const Message = struct {
    method: []const u8,
    /// The path, and "?" with the query when it has one, as they go on the wire. A service signs one
    /// form alone, and `Request.sign` refuses each other one:
    /// - `http.uri.write_encoded` with `.unreserved` wrote each segment, name and value;
    /// - no segment is ".", ".." or empty, but the last one may be empty;
    /// - each parameter has a "=", and the parameters are in ascending order of name, then of value.
    path: []const u8 = "/",
    /// The program's own headers, with names in lowercase. `Request.sign` adds `content-length`,
    /// `host`, `x-amz-date`, `x-amz-security-token` and `authorization`, so these name none of them.
    headers: []const Field = &.{},
    /// The whole body, whose hash the signature holds.
    body: []const u8 = "",
};

/// The program places one, calls `sign`, and then sends `method`, `target()`, `fields()` and the body,
/// or `client_headers()` in place of `fields()` with `client`. The slices are of the request, of the
/// message and of the endpoint's host and token, so none of them changes or moves until the head is
/// sent.
pub const Request = struct {
    method: []const u8,
    path: []const u8,
    timestamp: [protocol.timestamp_len]u8,
    content_length: [limits.decimal_len_max]u8,
    authorization: [limits.authorization_len_max]u8,
    /// `content-length` when the request has one, `host`, the message's headers, the date, the token
    /// and `authorization`.
    fields_buffer: [limits.fields_max]Field,
    fields_len: usize,

    /// `NoSpaceLeft`, of `signature.Error`, tells that the names of the headers are too long together.
    pub const Error = signature.Error || error{
        /// The method is no token.
        InvalidMethod,
        /// The path is not in the form that `Message.path` asks for, or is longer than `target_len_max`.
        InvalidTarget,
        /// A header's name is no token in lowercase, is there twice, or is one that `sign` or the
        /// connection writes. Or its value is no field value, or has a tab or two spaces in a row, which
        /// a service signs in another form. Or there are more than `headers_max`.
        InvalidHeader,
    };

    /// Signs `message` at `unix_seconds`. It reads the whole body once, to hash it.
    pub fn sign(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, message: *const Message) Error!void {
        request.* = .{
            .method = message.method,
            .path = message.path,
            .timestamp = undefined,
            .content_length = undefined,
            .authorization = undefined,
            .fields_buffer = undefined,
            .fields_len = 0,
        };
        errdefer request.fields_len = 0;
        try check_message(message);
        if (has_content_length(message)) {
            const length = std.fmt.bufPrint(&request.content_length, "{d}", .{message.body.len}) catch unreachable;
            add(request, names.content_length, length);
        }
        const signed_start = request.fields_len;
        add(request, names.host, endpoint.host);
        for (message.headers) |header| add(request, header.name, header.value);
        add(request, names.date, &request.timestamp);
        if (endpoint.session_token) |token| add(request, names.security_token, token);
        const authorization = try authorize(request, endpoint, unix_seconds, message.body, request.fields()[signed_start..]);
        add(request, names.authorization, authorization);
    }

    /// The request's target in origin-form (RFC 9112 §3.2.1), or `:path` for h2 and h3.
    pub fn target(request: *const Request) []const u8 {
        return request.path;
    }

    /// Every field of the request. It is empty after a call that returned an error. h2 and h3 send the
    /// host in `:authority`, and a program then leaves `host` out.
    pub fn fields(request: *const Request) []const Field {
        return request.fields_buffer[0..request.fields_len];
    }

    /// The fields for `client.Request`: `fields()` without `content-length` and `host`, which the
    /// client writes itself. A service checks the host, so the client's authority must be
    /// `Endpoint.host`. The value goes in `client.Request.never_indexed`, and does not fit `headers`,
    /// because the token is a secret (decision 211).
    pub fn client_headers(request: *const Request) http.NeverIndexed {
        const all = request.fields();
        for (all, 0..) |field, index| {
            // `sign` writes the length and the host before each other field.
            if (std.mem.eql(u8, field.name, names.host)) return .{ .headers = all[index + 1 ..] };
        }
        assert(all.len == 0);
        return .{};
    }
};

fn add(request: *Request, name: []const u8, value: []const u8) void {
    assert(request.fields_len < limits.fields_max);
    request.fields_buffer[request.fields_len] = .{ .name = name, .value = value };
    request.fields_len += 1;
}

/// Hashes `body`, and writes the value of `authorization` over `fields`.
fn authorize(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, body: []const u8, fields: []const Field) signature.Error![]const u8 {
    var hash = try stdx_crypto.hash.Sha256.init(endpoint.crypto);
    hash.update(body);
    var digest: [protocol.sha256_len]u8 = undefined;
    hash.final(&digest);

    const path, const query = request_target.split(request.path);
    return signature.sign(&request.timestamp, &request.authorization, endpoint, unix_seconds, .{
        .method = request.method,
        .path = path,
        .path_encoding = .twice,
        .query = query,
        .fields = fields,
        .payload_hash = &std.fmt.bytesToHex(digest, .lower),
    });
}

/// RFC 9110 §8.6: a request states the length of its content. A POST or a PUT with none states 0.
fn has_content_length(message: *const Message) bool {
    if (message.body.len > 0) return true;
    const method = http.method.standard(message.method) orelse return false;
    return method == .post or method == .put;
}

fn check_message(message: *const Message) Request.Error!void {
    // RFC 9110 §9.1: a method is a token.
    http.method.validate(message.method) catch return error.InvalidMethod;
    const path = message.path;
    // AWS IAM User Guide, "Create a signed AWS API request": CanonicalUri and CanonicalQueryString.
    if (path.len > limits.target_len_max or !request_target.is_canonical(path)) return error.InvalidTarget;
    // RFC 9110 §5.4: no predefined limit, so colibri's limit applies.
    if (message.headers.len > limits.headers_max) return error.InvalidHeader;
    for (message.headers, 0..) |header, index| {
        // AWS IAM User Guide, "Create a signed AWS API request": CanonicalHeaders.
        if (!is_header(header)) return error.InvalidHeader;
        for (message.headers[0..index]) |before| {
            // AWS IAM User Guide, "Create a signed AWS API request": one line for each name.
            if (std.mem.eql(u8, before.name, header.name)) return error.InvalidHeader;
        }
    }
}

/// The names that `sign` writes itself.
const reserved_names = [_][]const u8{
    names.authorization, names.content_length, names.date, names.host, names.security_token,
};

/// Whether a service signs `header` as it is, and each hop on the way keeps it.
fn is_header(header: Field) bool {
    http.field.validate_name(header.name) catch return false;
    for (header.name) |byte| if (std.ascii.isUpper(byte)) return false;
    for (reserved_names) |reserved| if (std.mem.eql(u8, header.name, reserved)) return false;
    // RFC 9110 §7.6.1: a proxy removes a connection-specific field.
    if (http.connection_specific.classify(header.name) != null) return false;
    http.field.validate_value(header.value) catch return false;
    return std.mem.indexOfScalar(u8, header.value, '\t') == null and std.mem.indexOf(u8, header.value, "  ") == null;
}
