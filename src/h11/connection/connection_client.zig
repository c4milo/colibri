//! A client's side of an h11 connection: requests written in order, kept in a queue until each
//! has its final response, and responses given to the oldest one (RFC 9112 §9.2).
//!
//! The client pipelines as decision 88 rules it (RFC 9112 §9.3.2): it writes no request while one
//! whose method is not idempotent waits for its final response, and none after the first on a
//! connection opened to retry, until that first request has its final response. A request's body
//! goes out before the next head. A request carrying `Connection: close` is the last (§9.6).
//!
//! A response that arrives with no request outstanding is refused, unless it is only CRLF, which
//! §2.2 lets the client discard (§9.2).
//!
//! The one upgrade a request may ask is `websocket`, on a GET with no content (decision 191,
//! which amends decision 109). The client writes no request after it until its final response
//! (RFC 6455 §4.1, RFC 9931 §6.2). A 101 that names `websocket` in answer to it opens the tunnel,
//! and any other 101 fails the connection. A request that names another protocol in Upgrade is
//! refused before it is written.
//!
//! After a CONNECT, the client writes nothing until the answer: CONNECT is not idempotent, so
//! nothing is pipelined after it, and the tunnel opens only on a 2xx (RFC 9931 §8).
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

pub const Error = error{
    /// Bytes other than CRLF with no request outstanding (RFC 9112 §9.2).
    ResponseUnexpected,
    /// A 101 (Switching Protocols) to a request that asked no websocket upgrade, or one that
    /// does not name `websocket` (RFC 9110 §7.8, decision 191).
    UpgradeUnsupported,
};

/// The line end a client may discard before a response it has no request for (RFC 9112 §2.2).
const line_end = "\r\n";

/// RFC 9112 §7.4: a client that decodes gzip and deflate names them in TE, and names TE in
/// Connection, so no intermediary forwards it.
const te_fields = [_]Field{
    .{ .name = "TE", .value = "gzip, deflate" },
    .{ .name = "Connection", .value = "TE" },
};

/// Writes a request head and puts the request at the back of the queue.
pub fn write_request(target: *Connection, output: []u8, method: []const u8, target_uri: []const u8, fields: []const Field) connection.Connection.SendError!usize {
    // RFC 9112 §9.6: a client that sent the close option sends no further request.
    if (target.phase == .closed or target.failure != null or target.close_sent) return error.ConnectionClosed;
    // RFC 9112 §9.3.2: requests go out in order, so a body is finished before the next head.
    if (target.writer.open()) return error.BodyInProgress;
    // RFC 9112 §9.2: a client keeps its outstanding requests in order, in a queue colibri bounds.
    if (target.outstanding_len == constants.limits.pipeline_depth_max) return error.PipelineFull;
    if (target.outstanding_len > 0) try check_pipelining(target);
    // The head writer, the body, the close option and the upgrade read this one pass over the
    // lines.
    var checked: message.Checked = .{};
    checked.add(fields);
    const upgrades = checked.upgrade.present;
    if (upgrades) try check_upgrade(method, &checked);
    const written = try write_head(target, output, method, target_uri, fields, &checked);
    // RFC 6455 §4.1: once the client's opening handshake has been sent, the client MUST wait for
    // a response from the server before sending any further data. So the request counts as one
    // that is not idempotent, and decision 88 pipelines nothing after it.
    const idempotent = !upgrades and connection.is_idempotent(method);
    push(target, .{ .asked = if (upgrades) .websocket else connection.asked_of(method), .idempotent = idempotent });
    // write_head refused a Content-Length that is not 1*DIGIT in a u64 (RFC 9110 §8.6).
    target.writer = connection_body.declared(&checked, .none) catch unreachable;
    target.close_sent = checked.close;
    return written;
}

/// The rule of a request that carries Upgrade (decision 191): it asks the websocket upgrade as
/// RFC 6455 §4.1 has a client ask it, and no other.
fn check_upgrade(method: []const u8, checked: *const message.Checked) error{UpgradeUnsupported}!void {
    // RFC 9110 §7.8: a server switches to a protocol of the client's list, and h11 follows a
    // switch to `websocket` alone. A sender of Upgrade MUST also send the upgrade option, and
    // RFC 9931 §4.1: a server that read what follows in another protocol could take it wrongly.
    if (!checked.upgrade.names_websocket_alone()) return error.UpgradeUnsupported;
    // RFC 6455 §4.1: the method of the request MUST be GET.
    if (http.method.standard(method) != .get) return error.UpgradeUnsupported;
    // The head writer refuses a Content-Length that is no count of bytes.
    const content_len = checked.content_length_octets orelse 0;
    // RFC 9931 §7.1: the websocket upgrade token is specified only for a GET with no content.
    if (checked.transfer_encoding.value != null or content_len > 0) return error.UpgradeUnsupported;
}

/// The request head, with TE when the connection has decoders to offer (decision 91). A request
/// that asks the upgrade names no TE: the answer it waits for is a 101, which has no content.
fn write_head(target: *const Connection, output: []u8, method: []const u8, target_uri: []const u8, fields: []const Field, checked: *const message.Checked) connection.Connection.SendError!usize {
    const offers_codings = target.decoders != null and !checked.upgrade.present;
    if (!offers_codings) return message.write_request_head_checked(output, method, target_uri, fields, checked);
    var with_te: [core.constants.limits.field_count_max]Field = undefined;
    // RFC 9110 §5.4: no predefined limit on a section, so colibri's applies to what it sends.
    if (fields.len + te_fields.len > with_te.len) return error.TooManyFields;
    @memcpy(with_te[0..fields.len], fields);
    @memcpy(with_te[fields.len..][0..te_fields.len], &te_fields);
    // `te_fields` are valid, and name no field the pass records, so the pass over `fields` is the
    // pass over `with_te`. A test below pins this.
    return message.write_request_head_checked(output, method, target_uri, with_te[0 .. fields.len + te_fields.len], checked);
}

/// Decision 88: whether another request may follow those outstanding (RFC 9112 §9.3.2).
fn check_pipelining(target: *const Connection) connection.Connection.SendError!void {
    // RFC 9112 §9.3.2: after a failed connection, a client MUST NOT pipeline immediately.
    if (target.retrying) return error.PipelineBlocked;
    for (0..target.outstanding_len) |offset| {
        // RFC 9112 §9.3.2: a user agent SHOULD NOT pipeline after a non-idempotent method until
        // its final response arrives; colibri does not.
        if (!at(target, @intCast(offset)).idempotent) return error.PipelineBlocked;
    }
}

pub fn receive(target: *Connection, input: []const u8, decoded: []u8) connection.Connection.Error!Received {
    return switch (target.phase) {
        .closed => .{ .consumed = 0, .event = null },
        .tunnel => .{ .consumed = input.len, .event = if (input.len == 0) null else .{ .tunnel = input } },
        .head => read_response(target, input),
        .body => read_body(target, input, decoded),
        // A client writes no response, so it neither waits to write one nor discards a body.
        .waiting, .discard => unreachable,
    };
}

fn read_response(target: *Connection, input: []const u8) connection.Connection.Error!Received {
    if (target.outstanding_len == 0) return read_unrequested(target, input);
    const oldest = at(target, 0);
    const read = message.read_response(&target.scanner, oldest.asked, input, &target.section) catch |failure| {
        return target.fail(failure, null);
    };
    const response = read orelse return .{ .consumed = 0, .event = null };
    if (@intFromEnum(response.line.status) == @intFromEnum(Code.switching_protocols)) {
        // RFC 9110 §7.8: a server MUST NOT switch to a protocol that the client did not
        // indicate, and RFC 6455 §4.1: a 101 whose Upgrade is not `websocket`, or whose
        // Connection lacks the upgrade option, fails the connection. `response_body` gave the
        // tunnel to a request that asked the websocket upgrade alone (decision 191).
        const switches = response.body.length == .tunnel and message.upgrade_of_section(&target.section).names_websocket_alone();
        if (!switches) return target.fail(error.UpgradeUnsupported, null);
    } else if (response.line.status.class() == .informational) {
        // RFC 9112 §9.2: an interim response precedes the final one to the same request.
        return .{ .consumed = response.head_len, .event = .{ .interim = response.line } };
    }
    // RFC 9112 §7.4: with no TE sent, chunked is the only acceptable coding, and a client sends TE
    // only when it has decoders; with them, a coded body takes one (decision 91).
    connection.begin_decoding(target, response.body) catch |failure| return target.fail(failure, null);
    // RFC 9112 §9.3: a response with the close option, or an HTTP/1.0 one, is the last.
    if (response.line.version.minor == 0 or connection.section_asks_close(&target.section)) target.close_after = true;
    // RFC 9112 §7.1.2: only a chunked body carries a trailer section, so a message's trailers never
    // hold the lines of the message before it.
    target.trailers.init();
    target.reader = connection_body.Reader.start(response.body.length);
    if (response.body.length == .tunnel) {
        // RFC 9112 §6.3 rule 2: after a 2xx to CONNECT, every byte each way is the tunnel's, and
        // RFC 9110 §15.2.2: after a 101 too, in the protocol that it names.
        pop(target);
        target.phase = .tunnel;
        target.writer = .{ .kind = .tunnel };
    } else if (target.reader.open()) {
        target.phase = .body;
    } else {
        complete_response(target);
    }
    return .{ .consumed = response.head_len, .event = .{ .response = .{ .line = response.line, .body = response.body } } };
}

/// Bytes that arrived with no request outstanding (RFC 9112 §9.2).
fn read_unrequested(target: *Connection, input: []const u8) connection.Connection.Error!Received {
    if (input.len == 0) return .{ .consumed = 0, .event = null };
    // RFC 9112 §2.2 and §9.2: CRLF alone may be discarded; anything else is no valid response.
    if (std.mem.startsWith(u8, input, line_end)) return .{ .consumed = line_end.len, .event = null };
    // RFC 9112 §9.2: a CR that may begin a CRLF waits for its LF.
    if (std.mem.eql(u8, input, "\r")) return .{ .consumed = 0, .event = null };
    return target.fail(error.ResponseUnexpected, null);
}

fn read_body(target: *Connection, input: []const u8, decoded: []u8) connection.Connection.Error!Received {
    const read = connection.read_body(target, .response, input, decoded) catch |failure| {
        return target.fail(failure, null);
    };
    if (read.ended) complete_response(target);
    if (read.data.len > 0) {
        target.end_unreported = read.ended;
        return .{ .consumed = read.consumed, .event = .{ .data = read.data } };
    }
    return .{ .consumed = read.consumed, .event = if (read.ended) .end else null };
}

/// The oldest request has its whole final response: it leaves the queue, and the connection reads
/// the next response or closes (RFC 9112 §9.3, §9.6).
fn complete_response(target: *Connection) void {
    pop(target);
    target.retrying = false;
    // RFC 9112 §9.6: a client that sent the close option closes after the final response to that
    // request, which is the last one it sent.
    if (target.close_sent and target.outstanding_len == 0) target.close_after = true;
    target.phase = if (target.close_after) .closed else .head;
}

fn at(target: *const Connection, offset: u32) connection.Outstanding {
    assert(offset < target.outstanding_len);
    return target.outstanding[(target.outstanding_first + offset) % constants.limits.pipeline_depth_max];
}

fn push(target: *Connection, request: connection.Outstanding) void {
    assert(target.outstanding_len < constants.limits.pipeline_depth_max);
    const index = (target.outstanding_first + target.outstanding_len) % constants.limits.pipeline_depth_max;
    target.outstanding[index] = request;
    target.outstanding_len += 1;
}

fn pop(target: *Connection) void {
    assert(target.outstanding_len > 0);
    target.outstanding_first = (target.outstanding_first + 1) % constants.limits.pipeline_depth_max;
    target.outstanding_len -= 1;
}

test "the TE lines colibri adds are valid, and name no field the pass records" {
    var checked: message.Checked = .{};
    checked.add(&te_fields);
    try std.testing.expect(checked.invalid == null and !checked.close);
    try std.testing.expect(!checked.names_framing() and checked.host.value == null);
    try std.testing.expect(!checked.upgrade.present and !checked.upgrade.option);
}
