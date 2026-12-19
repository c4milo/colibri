//! What a client connection refuses before an exchange takes a slot (decision 100): a request no
//! protocol could send, one naming a field line the client writes itself, or a trailer field no
//! protocol may send (decision 152).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const event = @import("../event.zig");
const event_internal = @import("../event_internal.zig");

const Request = event.Request;

/// What `check_request` refuses, on a connection and on a pool.
pub const CheckError = error{
    /// The method or the path is empty, or the method is CONNECT, whose tunnel is no exchange of
    /// a request and a response (RFC 9110 §9.3.6). Also a request that asks the websocket
    /// upgrade in a shape the upgrade does not have, or of a pool that speaks h2 or h3
    /// (`Request.websocket`, decision 191).
    RequestUnsupported,
    /// A field line the client writes itself, Host or Content-Length, or a connection-specific
    /// one, which h2 forbids (RFC 9113 §8.2.2), so a request means the same in every version.
    FieldReserved,
    /// A trailer field that frames or routes the message, which RFC 9110 §6.5.1 forbids in a
    /// trailer section, or one that h2 or h3 would send malformed (decision 152). Also a trailer
    /// section larger than `field_section_size_max`, which no protocol of colibri sends.
    InvalidTrailer,
};

/// What a connection's `request` returns. The pool gives an exchange only to an open
/// connection, so the pool's own set has no `Draining` or `ConnectionClosed`.
pub const RequestError = CheckError || error{
    /// Every slot holds an exchange, until one's `finished` event is reported.
    Full,
    /// The connection takes no new request, as its `draining` event said.
    Draining,
    /// The connection is over.
    ConnectionClosed,
};

/// What `ConnectionPool.write_body` refuses (decision 153 ruling 7). A connection's own
/// `write_body` returns `BodyStopped` alone: the pool refuses the rest before it asks.
pub const WriteBodyError = error{
    /// No exchange of the pool has the id: its `finished` event went out, or the caller
    /// cancelled it.
    UnknownRequest,
    /// The last piece is still held, until its `body_taken` event.
    PieceHeld,
    /// A piece came after the one that ended the body.
    BodyEnded,
    /// No more of the body goes out: the exchange ended, the protocol refused the rest, or an h3
    /// server asked the client to stop sending (RFC 9114 §4.1). The exchange still finishes.
    /// A request that asked the websocket upgrade and got another status than 101 has no body.
    BodyStopped,
    /// The request asked the websocket upgrade, and the `headers` event of its response has not
    /// gone out. RFC 6455 §4.1: the client sends no data before the server's response, and the
    /// program holds that response to the handshake before it writes a frame (decision 191).
    TunnelNotOpen,
};

/// The names of the field lines `request` refuses, lowercase.
const reserved_names = [_][]const u8{
    // RFC 9112 §3.2 and RFC 9113 §8.3.1: the client names the authority itself.
    "host",
    // RFC 9110 §8.6: the client frames the content it sends.
    "content-length",
    // RFC 9113 §8.2.2: connection-specific fields.
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
};

/// Refuses a request no protocol could send, before its exchange takes a slot.
pub fn check_request(request: *const Request) CheckError!void {
    // Decision 153: a streamed body goes through `write_body`, so `body` is empty, and only a
    // streamed body states its length.
    assert(!request.streamed.request or request.body.len == 0);
    assert(request.streamed.request or request.streamed.request_len == null);
    // RFC 9110 §9.1: a method is a token, which is never empty.
    if (request.method.len == 0) return error.RequestUnsupported;
    // RFC 9113 §8.3.1: `:path` "MUST NOT be empty" for an http or https URI, and RFC 9112 §3.2.1's
    // origin form starts with its absolute path.
    if (request.path.len == 0) return error.RequestUnsupported;
    // RFC 9110 §9.3.6: CONNECT asks for a tunnel, which is no exchange of a request and a response.
    if (std.mem.eql(u8, request.method, "CONNECT")) return error.RequestUnsupported;
    if (request.websocket) try check_websocket(request);
    try check_headers(request.headers);
    try check_headers(request.never_indexed.headers);
    var trailers_size: u64 = 0;
    for (request.trailers) |field| {
        try check_trailer(field);
        trailers_size += @as(u64, field.name.len) + field.value.len + core.constants.protocol.field_line_overhead;
        // RFC 9113 §6.5.2 and RFC 9114 §4.2.2: a section's size counts each line's name, value
        // and 32 bytes. colibri encodes no section larger than its own limit, so h11, h2 and
        // h3 each hold one this size whole after an empty output (decision 152).
        if (trailers_size > core.constants.limits.field_section_size_max) return error.InvalidTrailer;
    }
}

/// Refuses a request that asks the websocket upgrade in a shape the upgrade does not have
/// (decision 191).
fn check_websocket(request: *const Request) CheckError!void {
    // RFC 6455 §4.1: "The method of the request MUST be GET".
    if (http.method.standard(request.method) != .get) return error.RequestUnsupported;
    const streamed = request.streamed;
    // RFC 9931 §7.1: the upgrade is specified for a GET with no content, so the request states
    // no length. The tunnel's bytes go and come in pieces after the 101 (decision 153).
    if (!streamed.request or !streamed.response or streamed.request_len != null) return error.RequestUnsupported;
    // RFC 9112 §7.1.2: a trailer section ends a chunked body, and this request has no content.
    if (request.trailers.len > 0) return error.RequestUnsupported;
    // RFC 9110 §10.1.4: a sender of TE names it in Connection, and RFC 6455 §4.1: the request's
    // Connection line names the upgrade, which is the one option the client writes there.
    if (event_internal.names_te(request)) return error.RequestUnsupported;
}

/// The names of the trailer fields `request` refuses beside the connection-specific ones,
/// lowercase. RFC 9110 §6.5.1: a sender must not generate a trailer field that frames the message,
/// routes it or says how to process its trailers.
const trailer_forbidden_names = [_][]const u8{
    // RFC 9110 §6.5.1 and §8.6: the content's length.
    "content-length",
    // RFC 9110 §6.5.1 and §7.2: the request's routing.
    "host",
    // RFC 9110 §6.6.2: the client names the trailer fields itself.
    "trailer",
};

/// Refuses a header that names what the client adds itself.
fn check_headers(headers: []const event.Header) CheckError!void {
    for (headers) |field| {
        for (reserved_names) |reserved| {
            // RFC 9113 §8.2.2, RFC 9112 §3.2 and RFC 9110 §8.6: see `reserved_names`. Field names
            // are case-insensitive (RFC 9110 §5.1).
            if (std.ascii.eqlIgnoreCase(field.name, reserved)) return error.FieldReserved;
        }
    }
}

/// Refuses a trailer field that no protocol may send, before the exchange takes a slot. The pool
/// chooses the protocol, so a trailer section goes out on h11, h2 or h3 alike.
fn check_trailer(field: event.Header) CheckError!void {
    // RFC 9110 §5.1: a field name is a token.
    http.field.validate_name(field.name) catch return error.InvalidTrailer;
    // RFC 9110 §5.5 and RFC 9113 §8.2.1: the bytes a field value admits.
    http.field.validate_value(field.value) catch return error.InvalidTrailer;
    for (field.name) |octet| {
        // RFC 9113 §8.2.1 and RFC 9114 §4.2: a field name with an uppercase letter is malformed.
        if (std.ascii.isUpper(octet)) return error.InvalidTrailer;
    }
    // RFC 9110 §6.5.1, RFC 9113 §8.2.2 and RFC 9114 §4.2: a connection-specific field, TE
    // included, never goes in a trailer section.
    if (http.connection_specific.classify(field.name) != null) return error.InvalidTrailer;
    for (trailer_forbidden_names) |forbidden| {
        // RFC 9110 §6.5.1: see `trailer_forbidden_names`.
        if (std.mem.eql(u8, field.name, forbidden)) return error.InvalidTrailer;
    }
}
