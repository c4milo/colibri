//! The h11 half of a server connection (decision 100): h11's events turned into the server's, and
//! the server's responses framed as RFC 9112 §6 requires. A request's id is its place on the
//! connection, counting from 1, and h11 answers one request at a time, in order (RFC 9112 §9.3.2).
//!
//! The caller names no framing field. A final response that ends with its head carries
//! `Content-Length: 0`, and one whose content follows is chunked when the request came as HTTP/1.1
//! (RFC 9112 §7.1) and runs until the close when it came as HTTP/1.0 (RFC 9112 §6.3 rule 8). A
//! caller that gives its own Content-Length or Transfer-Encoding keeps it.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const h11 = @import("h11");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const reason = @import("../reason.zig");
const alt_svc = @import("../alt_svc.zig");
const connection_module = @import("connection.zig");
const internal = @import("connection_internal.zig");

const Connection = connection_module.Connection;
const SendError = connection_module.SendError;
const Error = connection_module.Error;
const Field = http.Field;
const ConnectionEvent = event.ConnectionEvent;
const ConnectionResult = event.ConnectionResult;
const Number = event.Number;
const Code = http.Status;

/// The framing fields colibri adds (RFC 9112 §6.1, RFC 9110 §8.6).
const content_length_zero: Field = .{ .name = "content-length", .value = "0" };
const transfer_encoding_chunked: Field = .{ .name = "transfer-encoding", .value = "chunked" };

/// The schemes of a target URI h11 reconstructs (RFC 9112 §3.3).
const scheme_http = "http";
const scheme_https = "https";

/// The separator between an absolute-URI's scheme and its authority (RFC 3986 §3).
const authority_prefix = "://";

/// RFC 9110 §4.2.3: an empty path is the same as "/".
const path_empty = "/";

/// Reads at most one event from `plaintext`. h11 reports one event a call at most, and takes the
/// bytes of none at times, such as an empty line before a request (RFC 9112 §2.2).
pub fn receive(connection: *Connection, plaintext: []const u8) Error!ConnectionResult {
    const session = &connection.session.h11;
    // h11 requires each call's bytes to start with every byte it left unconsumed. The caller
    // passes them again (decision 119 as amended), so a call with none waits for that one.
    if (plaintext.len == 0 and connection.unread_len > 0) return .{ .consumed = 0, .event = null };
    var consumed: usize = 0;
    defer connection.unread_len = plaintext.len - consumed;
    // Bounded: a pass that reports nothing takes a byte at least, or ends the loop.
    for (0..plaintext.len + 1) |_| {
        const received = session.receive(plaintext[consumed..], connection.config.decoded) catch return internal.fail(connection);
        consumed += received.consumed;
        if (received.event) |h11_event| return .{ .consumed = consumed, .event = report(connection, h11_event) };
        if (received.consumed == 0) break;
    }
    return .{ .consumed = consumed, .event = null };
}

fn report(connection: *Connection, h11_event: h11.Connection.Event) ConnectionEvent {
    const session = &connection.session.h11;
    const id = event.id_of(connection.current_id);
    return switch (h11_event) {
        .request => |request| start_request(connection, request),
        .data, .tunnel => |octets| .{ .body = .{ .id = id, .bytes = octets, .end = false } },
        // RFC 9112 §7.1.2: a chunked body's trailer section ends it.
        .end => if (session.trailers.len() > 0) trailers_event(connection, id) else .{ .body = .{ .id = id, .bytes = &.{}, .end = true } },
        // A server's h11 connection reads requests alone.
        .interim, .response => unreachable,
    };
}

/// The event of the trailer section that ended a chunked body. Its lines go into
/// `header_lines`, which the event's `Headers` points to.
fn trailers_event(connection: *Connection, id: event.RequestId) ConnectionEvent {
    const session = &connection.session.h11;
    assert(session.trailers.len() > 0);
    connection.header_lines = session.trailers.slice();
    assert(connection.header_lines.len() == session.trailers.len());
    return .{ .trailers = .{ .id = id, .headers = .{ .lines = &connection.header_lines, .first = 0 } } };
}

fn start_request(connection: *Connection, request: h11.Connection.Request) ConnectionEvent {
    const session = &connection.session.h11;
    connection.current_id = connection.next_id;
    connection.next_id += 1;
    // RFC 9112 §7.1: a recipient that is not HTTP/1.1 does not know the chunked coding.
    connection.chunked_allowed = request.line.version.minor > 0;
    connection.head_request = session.asked == .head;
    const target = target_of(request, &session.section, connection.config.tls != null);
    const parts = event.split_target(target.path);
    connection.header_lines = session.section.slice();
    // h11 reads no body for a request that declared none.
    const end = session.phase == .waiting;
    return .{
        .request = .{
            .id = event.id_of(connection.current_id),
            .method = request.line.method,
            .version = .{ .major = request.line.version.major, .minor = request.line.version.minor },
            .target = request.line.target,
            .scheme = target.scheme,
            .authority = target.authority,
            .path = parts.path,
            .query = parts.query,
            .headers = .{ .lines = &connection.header_lines, .first = 0 },
            .body = connection.body_readers.of(end),
            .end = end,
            .websocket = request.websocket,
        },
    };
}

const Target = struct {
    scheme: ?[]const u8,
    authority: ?[]const u8,
    path: ?[]const u8,
};

/// The parts of the target URI (RFC 9112 §3.3), from the request-target's form (§3.2).
fn target_of(request: h11.Connection.Request, section: *const http.FieldSection, secure: bool) Target {
    const target = request.line.target;
    const host = if (section.find("host")) |line| line.value else null;
    return switch (request.form) {
        // RFC 9112 §3.3: the scheme is https for a secured connection and http otherwise, and the
        // authority is Host's.
        .origin, .asterisk => .{ .scheme = if (secure) scheme_https else scheme_http, .authority = host, .path = target },
        // RFC 9112 §3.2.2: a server ignores Host for an absolute-form target, whose authority
        // replaces it.
        .absolute => absolute_target(target),
        // RFC 9112 §3.2.3: CONNECT's target is an authority alone.
        .authority => .{ .scheme = null, .authority = target, .path = null },
    };
}

fn absolute_target(target: []const u8) Target {
    const uri = http.uri.absolute_uri(target) orelse return .{ .scheme = null, .authority = null, .path = target };
    const authority = uri.authority orelse return .{ .scheme = uri.scheme, .authority = null, .path = target[uri.scheme.len + 1 ..] };
    const rest = target[uri.scheme.len + authority_prefix.len + authority.len ..];
    return .{ .scheme = uri.scheme, .authority = authority, .path = if (rest.len == 0) path_empty else rest };
}

pub fn respond(connection: *Connection, id: Number, status: u16, fields: []const Field, end: bool) SendError!void {
    try check_current(connection, id);
    const session = &connection.session.h11;
    defer note_done(connection, id);
    var lines: [core.constants.limits.field_count_max]Field = unfilled_lines();
    const framed = try complete(connection, status, fields, end, &lines);
    const interim = status >= http.constants.protocol.status_code_min and status < @intFromEnum(Code.ok);
    // A response that ends with its head keeps space for the last chunk a caller's own
    // Transfer-Encoding would need, so the end never fails after the head went out.
    const reserve: usize = if (end and !interim) constants.protocol.last_chunk_len else 0;
    const space = internal.space(connection);
    if (space.len <= reserve) return error.NoSpaceLeft;
    // RFC 9110 §15.2.2: h11 writes a 101 to a request that asked the websocket upgrade alone, and
    // the connection is a tunnel after it (decision 191). It refuses each other 101.
    const written = session.write_response(space[0 .. space.len - reserve], status, reason.of(status), framed) catch |failure| {
        return send_error(connection, failure);
    };
    internal.wrote(connection, written);
    // An interim response leaves no body open, and neither does one without content.
    if (!end or !session.writer.open()) return;
    internal.wrote(connection, session.write_end(internal.space(connection), &.{}) catch |failure| return send_error(connection, failure));
    end_tunnel(connection);
}

/// Stops the connection once the program ended a tunnel's bytes. RFC 9112 §9.6: h11 ends a
/// tunnel with the close of its connection alone, so the connection reads nothing more, and
/// closes once `send` wrote what the output holds.
fn end_tunnel(connection: *Connection) void {
    const session = &connection.session.h11;
    if (session.phase != .tunnel) return;
    assert(!session.writer.open());
    connection.stopped = true;
}

/// The array `respond` gives `complete`, with its bytes left as they are. ReleaseSafe would
/// fill all 4,096 bytes with 0xAA on every response, whether `complete` adds a line or not.
/// `complete` writes each line it returns, and code reads no other line. The owner ruled for
/// this on 2026-10-18.
fn unfilled_lines() [core.constants.limits.field_count_max]Field {
    @setRuntimeSafety(false);
    return undefined;
}

/// The caller's fields and the lines the server adds: the framing field the response needs when
/// it names none, and the Alt-Svc line that advertises h3.
pub fn complete(connection: *const Connection, status: u16, fields: []const Field, end: bool, lines: *[core.constants.limits.field_count_max]Field) SendError![]const Field {
    // RFC 9110 §15: a status code is three digits from 100 to 599.
    const code = http.Status.from_code(status) catch return error.StatusInvalid;
    var added: [lines_added_max]Field = undefined;
    var added_len: usize = 0;
    if (framing(connection, code, fields, end)) |line| {
        added[added_len] = line;
        added_len += 1;
    }
    // RFC 9110 §15.2.2: a 101 names the protocol in Upgrade, with the upgrade option in
    // Connection (RFC 9110 §7.8). The server writes both lines, and the caller names neither.
    // h11 refuses the 101 of a request that asked no websocket upgrade (decision 191).
    if (code == Code.switching_protocols) {
        added[added_len..][0..upgrade_lines.len].* = upgrade_lines;
        added_len += upgrade_lines.len;
    }
    // RFC 7838 §3: any response may carry Alt-Svc, and the server puts it on each final one.
    if (connection.advert.value()) |value| if (code.class() != .informational) {
        added[added_len] = .{ .name = alt_svc.field_name, .value = value };
        added_len += 1;
    };
    if (added_len == 0) return fields;
    // RFC 9110 §5.4: a section has no predefined limit, so colibri's applies to what it sends.
    if (fields.len + added_len > lines.len) return error.SectionTooLarge;
    @memcpy(lines[0..fields.len], fields);
    @memcpy(lines[fields.len..][0..added_len], added[0..added_len]);
    return lines[0 .. fields.len + added_len];
}

/// The framing field the response needs when the caller names none, or null.
fn framing(connection: *const Connection, code: http.Status, fields: []const Field, end: bool) ?Field {
    const session = &connection.session.h11;
    const status = @intFromEnum(code);
    // RFC 9112 §6.3 rules 1 and 2: an interim response, a response to HEAD, a 204 or 304, and a
    // 2xx to CONNECT have no content to frame.
    const unframed = code.class() == .informational or connection.head_request or
        status == @intFromEnum(Code.no_content) or status == @intFromEnum(Code.not_modified) or
        (session.asked == .connect and code.class() == .successful);
    if (unframed or names_framing(fields)) return null;
    if (end) return content_length_zero;
    return if (connection.chunked_allowed) transfer_encoding_chunked else null;
}

/// The framing field and the Alt-Svc line, or the two lines of a 101: the most the server adds
/// to a response's section. A 101 is an interim response, which takes neither of the first two.
const lines_added_max: usize = 2;

/// The lines that name the WebSocket Protocol in a 101 (RFC 6455 §4.2.2 item 5).
const upgrade_lines = [_]Field{ .{ .name = "upgrade", .value = "websocket" }, .{ .name = "connection", .value = "Upgrade" } };

/// Whether the caller framed the content itself (RFC 9112 §6.1, RFC 9110 §8.6).
fn names_framing(fields: []const Field) bool {
    for (fields) |field| {
        if (http.field.names_equal(field.name, content_length_zero.name)) return true;
        if (http.field.names_equal(field.name, transfer_encoding_chunked.name)) return true;
    }
    return false;
}

pub fn write_body(connection: *Connection, id: Number, octets: []const u8, end: bool) SendError!usize {
    try check_current(connection, id);
    const session = &connection.session.h11;
    defer note_done(connection, id);
    // RFC 9110 §9.3.2: the server MUST NOT send content in a response to HEAD. The final response
    // ended with its head (RFC 9112 §6.3 rule 1), so the call takes the bytes and writes none.
    if (connection.head_request and session.responded) return octets.len;
    // RFC 9112 §6: content follows only a final response that declared some, and ends once. h11
    // refuses the rest with `NoBody`.
    const chunked = session.writer.kind == .chunked;
    const framing_len: usize = if (chunked) constants.limits.chunk_framing_len_max else 0;
    const reserve: usize = if (end and chunked) constants.protocol.last_chunk_len else 0;
    const space = internal.space(connection);
    // RFC 9112 §7.1: a chunk is its size line, its data and a CRLF, so space for less holds none.
    if (space.len <= framing_len + reserve) return error.Blocked;
    const taken = @min(octets.len, space.len - framing_len - reserve);
    var written: usize = 0;
    if (taken > 0) written = session.write_body(space, octets[0..taken]) catch |failure| return send_error(connection, failure);
    internal.wrote(connection, written);
    if (end and taken == octets.len) {
        internal.wrote(connection, session.write_end(internal.space(connection), &.{}) catch |failure| return send_error(connection, failure));
        end_tunnel(connection);
    }
    return taken;
}

/// The space where the connection's next bytes go, for content of the response to request `id`,
/// or null when it holds fewer than `len_min` bytes or the content cannot go there as the
/// program writes it (decision 195): the response is not the current one, or its content has
/// not started or has ended. Chunked content gives none either.
pub fn body_space(connection: *Connection, id: Number, len_min: usize) ?[]u8 {
    // h11 alone names a current request, so a connection over h2 gets no space here.
    check_current(connection, id) catch return null;
    assert(connection.session == .h11);
    const writer = &connection.session.h11.writer;
    // RFC 9112 §6: content follows only a final response that declared some, and ends once.
    if (!writer.open()) return null;
    // RFC 9112 §7.1: a chunk's size line goes before its data, and `write_body` writes it. A
    // coded response is chunked, since an HTTP/1.0 request gets no coding (decision 101), so
    // its encoder reads each byte of its content.
    if (writer.kind == .chunked) return null;
    const space = internal.space(connection);
    return if (space.len < len_min) null else space;
}

/// Counts the `len` bytes that the caller wrote at the start of the space `body_space` gave, as
/// content of the response to request `id` (decision 195). h11 counts them as it counts a
/// client's own bytes (decision 95), and writes nothing.
pub fn body_placed(connection: *Connection, id: Number, len: usize) SendError!void {
    // h11 alone names a current request, so a connection over h2 counts no byte here.
    try check_current(connection, id);
    // The caller wrote the bytes in the space, which has not moved since `body_space` gave it.
    assert(len <= internal.space(connection).len);
    // RFC 9112 §6.2: the bytes count against the Content-Length that the head declared.
    connection.session.h11.count_body(len) catch |failure| return send_error(connection, failure);
    internal.wrote(connection, len);
}

pub fn write_trailers(connection: *Connection, id: Number, fields: []const Field) SendError!void {
    try check_current(connection, id);
    defer note_done(connection, id);
    // RFC 9110 §6.5: a trailer section follows the content, after a final response. h11 refuses
    // one anywhere else with `NoBody`.
    internal.wrote(connection, connection.session.h11.write_end(internal.space(connection), fields) catch |failure| return send_error(connection, failure));
    end_tunnel(connection);
}

/// h11 cannot end one request and keep the connection (RFC 9112 §9.6), so a cancel ends both.
pub fn cancel(connection: *Connection, id: Number) void {
    if (id != connection.current_id or connection.current_id == 0) return;
    connection.stopped = true;
}

/// Ends the connection after the current response, or now when no request is being read or
/// answered (RFC 9112 §9.6).
pub fn shutdown(connection: *Connection) void {
    if (idle(connection)) {
        connection.stopped = true;
        return;
    }
    connection.session.h11.close_after = true;
}

/// Whether no request is being read or answered.
pub fn idle(connection: *const Connection) bool {
    const session = &connection.session.h11;
    return session.phase == .head and session.scanner.scanned == 0;
}

/// Queues the `done` event of request `id` to report once its response is whole: h11 finished it,
/// and no `done` was queued for it yet (decision 103). h11 finishes a response with its head when
/// it has no content, such as a response to HEAD (RFC 9112 §6.3 rule 1).
fn note_done(connection: *Connection, id: Number) void {
    if (!connection.session.h11.responded or connection.done_id == id) return;
    connection.done_id = id;
    connection.done_unreported.push(id);
}

fn check_current(connection: *const Connection, id: Number) SendError!void {
    // RFC 9112 §9.3.2: h11 answers the request it read last, and no other.
    if (id == 0 or id != connection.current_id) return error.RequestUnknown;
}

fn send_error(connection: *const Connection, failure: h11.Connection.SendError) SendError {
    return switch (failure) {
        // A head that does not fit an empty output never will.
        error.OutputTooSmall => if (connection.output_len == 0) error.SectionTooLarge else error.NoSpaceLeft,
        error.StatusInvalid, error.UpgradeUnsupported => error.StatusInvalid,
        error.FieldNameInvalid, error.FieldValueInvalid, error.FramingInvalid => error.FieldLineInvalid,
        error.TrailerFieldForbidden, error.TrailersWithoutChunked => error.TrailersRefused,
        error.BodyTooLong, error.BodyIncomplete => error.ContentLengthMismatch,
        error.NoRequest, error.BodyInProgress, error.NoBody => error.SectionOutOfOrder,
        error.ConnectionClosed => error.ConnectionClosed,
        error.TooManyFields => error.SectionTooLarge,
        // A server writes no request line and no chunk head, and pipelines nothing.
        error.MethodInvalid, error.TargetInvalid, error.ReasonInvalid, error.HostInvalid => unreachable,
        error.BodyNotChunked, error.ChunkEmpty, error.ChunkIncomplete => unreachable,
        error.PipelineFull, error.PipelineBlocked => unreachable,
    };
}

/// Writes the 100 (Continue) the current request waits for (RFC 9110 §10.1.1), an interim
/// response.
pub fn write_continue(connection: *Connection) SendError!usize {
    return connection.session.h11.write_response(internal.space(connection), continue_status, reason.of(continue_status), &.{}) catch |failure| {
        return send_error(connection, failure);
    };
}

/// RFC 9110 §15.2.1: 100 (Continue).
const continue_status: u16 = @intFromEnum(Code.@"continue");
