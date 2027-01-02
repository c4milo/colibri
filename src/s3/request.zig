//! One request to a store, whole in storage that the caller places: a write, a read, a delete or a
//! page of a listing, each signed (decision 201).
//!
//! The bucket is in the host, so a path is "/" and the object's key. A condition or a range is signed
//! too, so a store refuses a request in which someone changed it.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const sigv4 = @import("sigv4");
const constants = @import("constants.zig");
const content_checksum = @import("content_checksum.zig");
const endpoint_file = @import("endpoint.zig");
const entity_tag = @import("entity_tag.zig");
const object_range = @import("object_range.zig");

const Checksum = content_checksum.Checksum;
const Endpoint = endpoint_file.Endpoint;
const ObjectRange = object_range.ObjectRange;
const Writer = core.Writer;
const signature = sigv4.signature;
const signature_protocol = sigv4.constants.protocol;
const limits = constants.limits;
const protocol = constants.protocol;
const names = protocol.names;

/// What a write asks of the object that is at its key. The store answers 412 when it does not hold.
/// A write with a condition does no harm when a program sends it twice.
pub const Condition = union(enum) {
    /// Nothing: the write replaces the object.
    none,
    /// That no object is there: `if-none-match: *` (RFC 9110 §13.1.2).
    absent,
    /// That the object still has this strong entity tag: `if-match` (RFC 9110 §13.1.1).
    matches: []const u8,
};

/// The object that a write stores.
pub const Write = struct {
    key: []const u8,
    /// The bytes that the program sends after the head.
    content_len: u64,
    condition: Condition = .none,
    /// The store computes the checksum of the bytes that it receives, and stores no object when the two
    /// differ (S3 User Guide, "Checking object integrity for data uploads"). A store that does not know
    /// the field can ignore it, so hold the answer to `response.has_checksum`.
    checksum: ?Checksum = null,
};

/// The keys that a listing asks for: those that start with `prefix` and sort after `start_after`. A
/// page gives `keys_max` of them at most.
pub const Listing = struct {
    prefix: []const u8 = "",
    /// The last key of the page before, or empty for the first page.
    start_after: []const u8 = "",
    keys_max: u32 = protocol.listed_keys_max,
};

/// The program places one, calls `put`, `get`, `delete` or `list`, and then sends `method`,
/// `target()` and `fields()`, or `client_headers()` with `client`. The slices are of the request, of the
/// endpoint's host, token and bucket owner, and of the condition's tag, so none of them changes or moves until the head
/// is sent.
pub const Request = struct {
    method: []const u8,
    target_buffer: [limits.target_len_max]u8,
    target_len: usize,
    timestamp: [signature_protocol.timestamp_len]u8,
    content_length: [limits.decimal_len_max]u8,
    range: [limits.range_len_max]u8,
    checksum: [protocol.crc32c_text_len]u8,
    authorization: [limits.authorization_len_max]u8,
    fields_buffer: [limits.fields_max]http.Field,
    fields_len: usize,

    pub const Error = signature.Error || error{
        /// The key is empty, or longer than `key_len_max`.
        InvalidKey,
        /// The tag of `Condition.matches` is no strong entity tag of `entity_tag_len_max` bytes or fewer.
        InvalidEntityTag,
        /// The range has no bytes, or its last byte has no position in 64 bits.
        InvalidRange,
        /// `Endpoint.expected_bucket_owner` is not 12 digits.
        InvalidBucketOwner,
        /// `Listing.keys_max` is 0, or above `listed_keys_max`.
        InvalidListing,
    };

    /// A write of an object, whose content the program sends after the head. The signature holds no hash
    /// of it (`UNSIGNED-PAYLOAD`), so send the request over TLS.
    pub fn put(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, write: Write) Error!void {
        errdefer request.fields_len = 0;
        try start(request, "PUT", write.key);
        const length = std.fmt.bufPrint(&request.content_length, "{d}", .{write.content_len}) catch unreachable;
        add(request, names.content_length, length);
        add(request, names.host, endpoint.host);
        switch (write.condition) {
            .none => {},
            .absent => add(request, names.if_none_match, "*"),
            .matches => |tag| {
                // RFC 9110 §13.1.1: If-Match compares strong tags. §8.8.3 gives their form.
                if (!entity_tag.is_entity_tag(tag)) return error.InvalidEntityTag;
                add(request, names.if_match, tag);
            },
        }
        if (write.checksum) |checksum| {
            const field = content_checksum.field(checksum, &request.checksum);
            add(request, field.name, field.value);
        }
        try finish(request, endpoint, unix_seconds, protocol.unsigned_payload);
    }

    /// A read of an object, or of a range of it. Hold the 206 of a range to `ObjectRange.is_answered_by`.
    pub fn get(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, key: []const u8, range: ?ObjectRange) Error!void {
        errdefer request.fields_len = 0;
        try start(request, "GET", key);
        add(request, names.host, endpoint.host);
        if (range) |asked| {
            // RFC 9110 §14.1.1: a range has a first position, and a last one that is not below it.
            add(request, names.range, object_range.write(asked, &request.range) orelse return error.InvalidRange);
        }
        try finish(request, endpoint, unix_seconds, signature_protocol.empty_payload_hash);
    }

    /// A delete of an object. A store answers 204 whether or not the object was there.
    pub fn delete(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, key: []const u8) Error!void {
        errdefer request.fields_len = 0;
        try start(request, "DELETE", key);
        add(request, names.host, endpoint.host);
        try finish(request, endpoint, unix_seconds, signature_protocol.empty_payload_hash);
    }

    /// A page of a listing (ListObjectsV2). `ListedKeys` reads the keys of its response. A prefix and
    /// a key that need more than `query_len_max` bytes give `error.NoSpaceLeft`.
    pub fn list(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, listing: Listing) Error!void {
        errdefer request.fields_len = 0;
        const keys_max = listing.keys_max;
        // S3 API Reference, "ListObjectsV2": a response never holds more than 1,000 keys.
        if (keys_max == 0 or keys_max > protocol.listed_keys_max) return error.InvalidListing;
        start_at(request, "GET");
        // A signature needs the parameters in ascending order of their names.
        var writer = Writer.init(request.target_buffer[0 .. "/?".len + limits.query_len_max]);
        try writer.print("/?list-type=2&max-keys={d}&prefix=", .{keys_max});
        try http.uri.write_encoded(&writer, listing.prefix, .unreserved);
        if (listing.start_after.len > 0) {
            try writer.write_bytes("&start-after=");
            try http.uri.write_encoded(&writer, listing.start_after, .unreserved);
        }
        request.target_len = writer.written().len;
        add(request, names.host, endpoint.host);
        try finish(request, endpoint, unix_seconds, signature_protocol.empty_payload_hash);
    }

    /// The request's target in origin-form (RFC 9112 §3.2.1), or `:path` for h2 and h3.
    pub fn target(request: *const Request) []const u8 {
        return request.target_buffer[0..request.target_len];
    }

    /// The request's fields: those that are signed in ascending order, and then `authorization`. It is
    /// empty after a call that returned an error. h2 and h3 send the host in `:authority`, and a
    /// program then leaves `host` out.
    pub fn fields(request: *const Request) []const http.Field {
        return request.fields_buffer[0..request.fields_len];
    }

    /// The fields for `client.Request`: `fields()` without `content-length` and `host`, which
    /// the client writes itself. A store checks both, so the client's authority must be
    /// `Endpoint.host`, and its request body must have the `content_len` of the `Write`. The value goes in
    /// `client.Request.never_indexed`, and does not fit `headers`, because the token is a secret
    /// (decision 211).
    pub fn client_headers(request: *const Request) http.NeverIndexed {
        const all = request.fields();
        for (all, 0..) |field, index| {
            // The signed fields are in order of their names, and no name but `content-length` is before.
            if (std.mem.eql(u8, field.name, names.host)) return .{ .headers = all[index + 1 ..] };
        }
        assert(all.len == 0);
        return .{};
    }
};

/// A request with the path of `key`, and no field.
fn start(request: *Request, method: []const u8, key: []const u8) Request.Error!void {
    start_at(request, method);
    // S3 API Reference, "PutObject": the key has 1 byte or more. S3 takes 1,024 bytes at most.
    if (key.len == 0 or key.len > protocol.key_len_max) return error.InvalidKey;
    var writer = Writer.init(&request.target_buffer);
    try writer.write_byte('/');
    try http.uri.write_encoded(&writer, key, .unreserved_and_slash);
    request.target_len = writer.written().len;
}

fn start_at(request: *Request, method: []const u8) void {
    request.method = method;
    request.target_len = 0;
    request.fields_len = 0;
}

fn add(request: *Request, name: []const u8, value: []const u8) void {
    assert(request.fields_len < limits.fields_max);
    request.fields_buffer[request.fields_len] = .{ .name = name, .value = value };
    request.fields_len += 1;
}

/// AWS Account Management Reference Guide, "View AWS account identifiers": the identifier has 12 digits.
fn is_account_id(text: []const u8) bool {
    if (text.len != protocol.account_id_len) return false;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

/// The last signed fields, and the signature.
fn finish(request: *Request, endpoint: *const Endpoint, unix_seconds: u64, payload_hash: []const u8) Request.Error!void {
    add(request, names.content_sha256, payload_hash);
    add(request, names.date, &request.timestamp);
    if (endpoint.expected_bucket_owner) |owner| {
        // S3 API Reference, "PutObject": the field has the account ID of the expected bucket owner.
        if (!is_account_id(owner)) return error.InvalidBucketOwner;
        add(request, names.expected_bucket_owner, owner);
    }
    // S3 API Reference, "Signature Calculations for the Authorization Header": a request with
    // short-lived credentials signs their token.
    if (endpoint.session_token) |token| add(request, names.security_token, token);
    const path, const query = std.mem.cutScalar(u8, request.target(), '?') orelse .{ request.target(), "" };
    const authorization = try signature.sign(&request.timestamp, &request.authorization, &endpoint_file.signing_endpoint(endpoint), unix_seconds, .{
        .method = request.method,
        .path = path,
        .path_encoding = .once,
        .query = query,
        .fields = request.fields(),
        .payload_hash = payload_hash,
    });
    add(request, names.authorization, authorization);
}
