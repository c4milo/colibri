//! A server's side of an h11 connection: requests read one at a time, and the responses the
//! application writes to them, in order (RFC 9112 §9.3.2, decision 92).
//!
//! The next request is read only after the current one's final response is written, so the bytes
//! of a pipelined request stay unread in the caller's buffer until then. RFC 9112 §9.3 has a
//! server read the whole request body or close. So a response written before the request's body
//! has all been read is followed by the `discard` phase, which reads the rest of the body and
//! reports none of it, when the rest has a known length that fits `Options.discard_len_max`
//! (decision 160). Otherwise the connection closes after the response, and the response's head
//! says so with `Connection: close` (RFC 9110 §10.1.1): the rest has a known length past the
//! bound, or is chunked, whose length no head can know. So a client never sends its next request
//! on a connection that closes (decision 160 ruling 5 as amended).
//!
//! A program that keeps reading the body after its head sets `Connection.request_body` to
//! `.keep_reading`, and that head says nothing: RFC 9110 §10.1.1 has a server say that it closes,
//! or continue to read. When such a response ends before the body does, the `discard` phase reads
//! a chunked rest too, to the bound, and the connection closes when the rest does not end within
//! it.
//!
//! A malformed request fails the connection, and `write_pending` writes the error response that
//! colibri has to send, with `Connection: close` (decision 92).
//!
//! A final response to CONNECT other than 2xx ends the connection too (RFC 9931 §8, decision 109).
//! A client may have sent the tunnel's first bytes before the answer, so nothing after a refused
//! CONNECT is read as a request.
//!
//! A 101 (Switching Protocols) answers a request that asked the websocket upgrade, and no other
//! (decision 191). The connection is then the tunnel that a 2xx to CONNECT opens. Any other
//! answer to such a request is an answer to a GET, and the connection reads the next request
//! (RFC 9931 §5): a client sends nothing after its handshake until the answer (RFC 6455 §4.1).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const constants = @import("../constants.zig");
const message = @import("../message/message.zig");
const connection = @import("connection.zig");
const connection_body = @import("connection_body.zig");

const Connection = connection.Connection;
const Received = connection.Connection.Received;
const Field = http.Field;
const Code = http.Status;

/// 431 Request Header Fields Too Large (RFC 6585 §5), which RFC 9110 §15 does not define.
const status_fields_too_large: u16 = 431;

/// The field line colibri adds to the last response on a connection (RFC 9112 §9.6).
const close_field: Field = .{ .name = "Connection", .value = "close" };

pub fn receive(target: *Connection, input: []const u8, decoded: []u8) connection.Connection.Error!Received {
    return switch (target.phase) {
        .closed, .waiting => .{ .consumed = 0, .event = null },
        .tunnel => .{ .consumed = input.len, .event = if (input.len == 0) null else .{ .tunnel = input } },
        .head => read_request(target, input),
        .body => read_body(target, input, decoded),
        .discard => discard_body(target, input),
    };
}

fn read_request(target: *Connection, input: []const u8) connection.Connection.Error!Received {
    const read = message.read_request(&target.scanner, input, &target.section) catch |failure| {
        return target.fail(failure, @enumFromInt(status_of(failure)));
    };
    const request = read orelse return .{ .consumed = 0, .event = null };
    // One pass over the lines reads the close option and finds an Upgrade line (decision 191).
    const lines = message.request_lines(&target.section);
    // RFC 9112 §9.3 and §9.6: a request with the close option is the last, and so is an HTTP/1.0
    // one, because colibri honours no HTTP/1.0 keep-alive (decision 92).
    target.close_after = request.line.version.minor == 0 or lines.close;
    target.asked = asked_of(&request, &target.section, lines.upgrade);
    target.answered = false;
    target.responded = false;
    target.request_body = .discard;
    // RFC 9112 §7.1.2: only a chunked body carries a trailer section, so a message's trailers never
    // hold the lines of the message before it.
    target.trailers.init();
    target.reader = connection_body.Reader.start(request.body.length);
    target.phase = if (target.reader.open()) .body else .waiting;
    // Decision 91: a body carrying gzip or deflate takes a decoder before its first byte.
    connection.begin_decoding(target, request.body) catch |failure| return target.fail(failure, @enumFromInt(status_of(failure)));
    return .{ .consumed = request.head_len, .event = .{ .request = .{
        .line = request.line,
        .form = request.form,
        .body = request.body,
        .websocket = target.asked == .websocket,
    } } };
}

/// What `request` asks of its response's body (RFC 9112 §6.3 rules 1 and 2), or that it asks
/// the websocket upgrade, which a 101 may answer (decision 191).
fn asked_of(request: *const message.Request, section: *const http.FieldSection, upgrade_line: bool) message.Asked {
    const asked = connection.asked_of(request.line.method);
    // Most requests have no Upgrade line, and the rules of the upgrade read none of those.
    if (asked != .other or !upgrade_line) return asked;
    return if (message.request_asks_websocket(request.line, request.body, section)) .websocket else .other;
}

fn read_body(target: *Connection, input: []const u8, decoded: []u8) connection.Connection.Error!Received {
    const read = connection.read_body(target, .request, input, decoded) catch |failure| {
        return target.fail(failure, @enumFromInt(status_of(failure)));
    };
    // decision 92: the next request waits for this one's final response.
    if (read.ended) target.phase = .waiting;
    if (read.data.len > 0) {
        target.end_unreported = read.ended;
        return .{ .consumed = read.consumed, .event = .{ .data = read.data } };
    }
    return .{ .consumed = read.consumed, .event = if (read.ended) .end else null };
}

/// Reads the rest of a body the response did not wait for, and reports none of it (decision 160).
/// The body ends within `discard_left` bytes, or the connection closes.
fn discard_body(target: *Connection, input: []const u8) connection.Connection.Error!Received {
    assert(target.phase == .discard and target.answered and target.responded);
    // Decision 160: the body must end within the bytes left, so no read takes more of them.
    const allowed = input[0..@intCast(@min(input.len, target.discard_left))];
    // RFC 9112 §9.3: the search for a line's end read these bytes while the program read the body.
    // A bound under them cannot hold the body's end, so the connection closes.
    if (target.reader.kind == .chunked and target.reader.decoder.search.scanned > allowed.len) {
        target.close_after = true;
        target.phase = .closed;
        return .{ .consumed = 0, .event = null };
    }
    // A decoder was given back when the phase began, so the bytes are read as they came.
    const read = connection_body.read(&target.reader, .request, allowed, &target.trailers) catch |failure| {
        return target.fail(failure, null);
    };
    target.discard_left -= read.consumed;
    if (read.ended) {
        end_discard(target);
    } else if (read.consumed == 0 and allowed.len < input.len) {
        // RFC 9112 §9.3: a body that does not end within the bound is not read whole, so the
        // connection closes.
        target.close_after = true;
        target.phase = .closed;
    }
    return .{ .consumed = read.consumed, .event = null };
}

/// The body that the `discard` phase read ended: the connection reads the next request, or closes.
fn end_discard(target: *Connection) void {
    assert(target.phase == .discard and !target.reader.open());
    target.answered = false;
    target.phase = if (target.close_after) .closed else .head;
}

/// Writes a response head to the request read last. An interim response (1xx) may come first;
/// the final one decides how the body is framed (RFC 9112 §6.3), and the connection's last final
/// response carries `Connection: close` (RFC 9112 §9.6).
pub fn write_response(target: *Connection, output: []u8, status: u16, reason: []const u8, fields: []const Field) connection.Connection.SendError!usize {
    // RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
    if (target.phase == .closed or target.failure != null) return error.ConnectionClosed;
    // RFC 9112 §9.2: each response answers the request read last, and one final response does.
    if (target.phase == .head or target.phase == .tunnel or target.answered) return error.NoRequest;
    // RFC 9110 §15.2.2: 101 switches to the protocol that its Upgrade names (decision 191).
    if (status == @intFromEnum(Code.switching_protocols)) return switch_protocols(target, output, reason, fields);
    // RFC 9110 §15: a status code is three digits from 100 to 599.
    const code = http.Status.from_code(status) catch return error.StatusInvalid;
    if (code.class() == .informational) return message.write_response_head(output, status, reason, fields);
    // Each rule below reads this one pass over the lines, and none reads the lines again.
    var checked: message.Checked = .{};
    checked.add(fields);
    const refuses_connect = target.asked == .connect and try answer_connect(target, code, &checked);
    const writer = try response_body(target, code, &checked);
    // RFC 9112 §6.3 rule 8: a response with no declared length ends with the connection. RFC 9112
    // §9.6: a server that sends the close option closes after this response.
    const close_after = target.close_after or writer.kind == .close_delimited or checked.close or
        leaves_body(target) or refuses_connect;
    const written = try write_final_head(close_after, output, status, reason, fields, &checked);
    // The head is written, so the response's state changes now and not on a refusal.
    target.close_after = close_after;
    target.answered = true;
    target.writer = writer;
    if (writer.kind == .tunnel) target.phase = .tunnel;
    if (!writer.open()) finish_response(target);
    return written;
}

/// Writes the 101 (Switching Protocols) that answers a request that asked the websocket upgrade
/// (decision 191). The bytes after its head are the tunnel's in each direction, as after a 2xx to
/// CONNECT. A refusal changes nothing, so the program may answer with another status.
fn switch_protocols(target: *Connection, output: []u8, reason: []const u8, fields: []const Field) connection.Connection.SendError!usize {
    // RFC 9110 §7.8: a server MUST NOT switch to a protocol that was not indicated by the client
    // in the corresponding request's Upgrade header field. Decision 191 takes `websocket` alone.
    if (target.asked != .websocket) return error.UpgradeUnsupported;
    var checked: message.Checked = .{};
    checked.add(fields);
    // RFC 9110 §15.2.2: the server MUST generate an Upgrade header field that names the protocol
    // in effect after the 101, and RFC 9110 §7.8: with the upgrade option in Connection.
    if (!checked.upgrade.names_websocket_alone()) return error.UpgradeUnsupported;
    // `asked_of` gave `.websocket` to a request with no content alone, so no body of it is open.
    assert(target.phase == .waiting and !target.answered);
    const written = try message.write_response_head_checked(output, @intFromEnum(Code.switching_protocols), reason, fields, &checked);
    // The head is written, so the connection's state changes now and not on a refusal.
    target.answered = true;
    target.writer = .{ .kind = .tunnel };
    target.phase = .tunnel;
    return written;
}

/// Whether a final response whose head goes out while the request body is open leaves a body
/// that the `discard` phase is not known to read, so the connection closes after it (decision 160
/// ruling 5 as amended). The rule holds for a response whose own body is open too: a head that
/// says nothing lets a client send its next request on a connection that then closes.
fn leaves_body(target: *const Connection) bool {
    if (target.phase != .body) return false;
    // RFC 9110 §10.1.1: a server that answers before it reads the whole content SHOULD say
    // whether it closes or continues to read the content. A program that reads on says nothing.
    if (target.request_body == .keep_reading) return false;
    // The program reads no more, so this head carries `Connection: close` (RFC 9112 §9.6).
    return !rest_fits(target);
}

/// What a final response to CONNECT decides besides its framing (decision 109): a 2xx opens the
/// tunnel and names no framing field, and any other status ends the connection. Returns whether
/// the response refuses the CONNECT. It changes nothing, so a head that `output` does not hold
/// leaves the connection as it was.
fn answer_connect(target: *const Connection, code: http.Status, checked: *const message.Checked) connection.Connection.SendError!bool {
    assert(target.asked == .connect and code.class() != .informational);
    // RFC 9931 §8: a server that refuses a CONNECT closes the connection and processes no further
    // request on it, whether or not the request carried the close option.
    if (code.class() != .successful) return true;
    // RFC 9110 §8.6 and RFC 9112 §6.1: a server MUST NOT send Content-Length or Transfer-Encoding
    // in a 2xx to CONNECT.
    if (checked.names_framing()) return error.FramingInvalid;
    return false;
}

/// How the final response's body is framed (RFC 9112 §6.3 rules 1 and 2, then its own fields).
fn response_body(target: *const Connection, code: http.Status, checked: *const message.Checked) error{FramingInvalid}!connection_body.Writer {
    // RFC 9112 §6.3 rule 2 and RFC 9110 §6.4.1: every 2xx to CONNECT makes the connection a
    // tunnel, a 204 too. Rule 1 ends a 204 at the empty line as well, so only the tunnel is new.
    if (target.asked == .connect and code.class() == .successful) return .{ .kind = .tunnel };
    const no_content = @intFromEnum(code) == @intFromEnum(Code.no_content) or @intFromEnum(code) == @intFromEnum(Code.not_modified);
    // RFC 9112 §6.3 rule 1: a response to HEAD, and a 204 or 304, has no body.
    if (target.asked == .head or no_content) return .{ .kind = .none };
    return connection_body.declared(checked, .close_delimited);
}

/// The final head, with `Connection: close` added when the connection closes after it and the
/// fields do not say so already (RFC 9112 §9.6).
fn write_final_head(close_after: bool, output: []u8, status: u16, reason: []const u8, fields: []const Field, checked: *const message.Checked) connection.Connection.SendError!usize {
    if (!close_after or checked.close) {
        return message.write_response_head_checked(output, status, reason, fields, checked);
    }
    var with_close: [core.constants.limits.field_count_max]Field = unfilled_lines();
    return write_head_with_close(output, status, reason, fields, checked, &with_close);
}

/// The array `write_final_head` gives `write_head_with_close`, with its bytes left as they are.
/// ReleaseSafe would fill all 4,096 bytes with 0xAA on each response that adds `close_field`.
/// `write_head_with_close` writes each line it gives the head writer, and code reads no other
/// line. The owner ruled for this method on 2026-10-18 and for this array on 2026-10-20.
fn unfilled_lines() [core.constants.limits.field_count_max]Field {
    @setRuntimeSafety(false);
    return undefined;
}

/// Writes the final head with `close_field` after the caller's fields, which it copies into
/// `with_close` first. `checked` is the pass over `fields`.
pub fn write_head_with_close(output: []u8, status: u16, reason: []const u8, fields: []const Field, checked: *const message.Checked, with_close: *[core.constants.limits.field_count_max]Field) connection.Connection.SendError!usize {
    // RFC 9110 §5.4: no predefined limit on a section, so colibri's applies to what it sends.
    if (fields.len >= with_close.len) return error.TooManyFields;
    @memcpy(with_close[0..fields.len], fields);
    with_close[fields.len] = close_field;
    // `close_field` is valid and names no framing field or Host, so the pass over `fields` with
    // the close set is the pass over `with_close`. A test below pins this.
    var with_close_checked = checked.*;
    with_close_checked.close = true;
    return message.write_response_head_checked(output, status, reason, with_close[0 .. fields.len + 1], &with_close_checked);
}

/// The final response is written whole. The connection reads the next request, or closes.
pub fn finish_response(target: *Connection) void {
    assert(target.role == .server and target.answered);
    target.responded = true;
    if (target.phase == .tunnel) return;
    if (target.phase == .body) start_discard(target);
    if (target.close_after) {
        target.phase = .closed;
        connection.release_decoding(target);
        return;
    }
    // The body's rest is read in the `discard` phase, which ends the request.
    if (target.phase == .discard) return;
    assert(target.phase == .waiting);
    target.phase = .head;
    target.answered = false;
}

/// Starts the `discard` phase of a body the response did not wait for, or closes the connection
/// after the response when the body's rest may not fit `discard_len_max` (decision 160).
fn start_discard(target: *Connection) void {
    assert(target.phase == .body and target.reader.open());
    // The head went out while the body was open, and a fixed rest only shrinks. So the head of a
    // program that reads no more said the close for each rest that is not known to fit. A program
    // that set `request_body` to `.discard` after a head that said nothing left a rest that no
    // head judged, and RFC 9112 §9.3 then closes the connection.
    if (target.request_body == .discard and !rest_fits(target)) target.close_after = true;
    // Decision 160: nothing reads what the body decodes to, so its decoder goes back now.
    connection.release_decoding(target);
    // RFC 9112 §9.3: a server MUST read the whole request body or close after its response. A
    // program that read on and ended its response first left a rest that no head judged.
    if (target.close_after or !rest_may_fit(target)) {
        target.close_after = true;
        return;
    }
    target.phase = .discard;
    target.discard_left = target.discard_len_max;
}

/// Whether the rest of the body has a known length of `discard_len_max` bytes at most.
fn rest_fits(target: *const Connection) bool {
    return switch (target.reader.kind) {
        // RFC 9112 §6.2: the Content-Length says how many bytes are left.
        .fixed => target.reader.remaining <= target.discard_len_max,
        // RFC 9112 §7.1: a chunked body says where it ends only as it arrives, so no head knows
        // whether it fits.
        .chunked => false,
        // RFC 9112 §6.3: a request body has a length or is chunked, and a tunnel is no body.
        .none, .close_delimited, .tunnel => false,
    };
}

/// Whether the rest of the body may end within `discard_len_max` bytes, so the `discard` phase
/// reads it.
fn rest_may_fit(target: *const Connection) bool {
    return switch (target.reader.kind) {
        // RFC 9112 §7.1: a chunked body says where it ends only as it arrives, so the read judges.
        .chunked => target.discard_len_max > 0,
        .fixed, .none, .close_delimited, .tunnel => rest_fits(target),
    };
}

/// The error response colibri has to send for a refused request (decision 92): no content, and
/// the close.
pub fn write_error_response(output: []u8, status: u16) message.WriteError!usize {
    const fields = [_]Field{ close_field, .{ .name = "Content-Length", .value = "0" } };
    return message.write_response_head(output, status, reason_of(status), &fields);
}

/// The status a refusal is answered with (decision 92).
fn status_of(failure: anyerror) u16 {
    return switch (failure) {
        // RFC 9112 §3: a request-target longer than the server will parse is a 414.
        error.StartLineTooLong => @intFromEnum(Code.uri_too_long),
        // RFC 6585 §5: header fields too large, in total or one at a time.
        error.HeadTooLarge, error.SectionTooLarge, error.TooManyLines => status_fields_too_large,
        // RFC 9112 §6.1: a transfer coding the server does not understand is a 501, and so is a
        // coding it has no decoder pool for, and a feature of one that stdx refuses (decision 91).
        error.CodingUnsupported, error.CodingsStacked, error.CodingUndecoded, error.CodingFeatureRefused => @intFromEnum(Code.not_implemented),
        // RFC 9110 §15.6.4: every decoder is taken, a temporary overload (decision 91).
        error.DecodersExhausted => @intFromEnum(Code.service_unavailable),
        // RFC 9110 §15.6.6: a major version the server does not support.
        error.VersionUnsupported => @intFromEnum(Code.http_version_not_supported),
        // RFC 9112 §2.2, §3.2, §5.1 and §6.3, and RFC 9110 §9.3.6: a malformed request is a 400.
        else => @intFromEnum(Code.bad_request),
    };
}

/// The reason phrase of each status `status_of` returns (RFC 9110 §15, RFC 6585 §5).
fn reason_of(status: u16) []const u8 {
    if (status == status_fields_too_large) return "Request Header Fields Too Large";
    return switch (@as(Code, @enumFromInt(status))) {
        .uri_too_long => "URI Too Long",
        .request_timeout => "Request Timeout",
        .not_implemented => "Not Implemented",
        .service_unavailable => "Service Unavailable",
        .http_version_not_supported => "HTTP Version Not Supported",
        else => "Bad Request",
    };
}

test "the close option colibri adds is a valid line that names no framing field or Host" {
    var checked: message.Checked = .{};
    checked.add(&.{close_field});
    try std.testing.expect(checked.invalid == null and checked.close);
    try std.testing.expect(!checked.names_framing() and checked.host.value == null);
    try std.testing.expect(!checked.upgrade.present and !checked.upgrade.option);
}
