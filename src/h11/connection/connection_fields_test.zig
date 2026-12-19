//! The agreement of a connection's head writes with the writes they replaced (design §8 step 17).
//! Before `message.Checked.add`, `write_response` and `write_request` scanned the field lines for
//! each rule. `reference` keeps that code, test-only, over the head writers of
//! `message_write_test.zig`. The tests require the same bytes or error from both, and the same
//! state of the connection after each.
const std = @import("std");
const core = @import("core");
const http = @import("http");
const connection = @import("connection.zig");
const connection_body = @import("connection_body.zig");
const connection_server = @import("connection_server.zig");
const message_write_test = @import("../message/message_write_test.zig");

const testing = std.testing;
const Connection = connection.Connection;
const SendError = connection.Connection.SendError;
const Field = http.Field;
const Code = http.Status;
const message_reference = message_write_test.reference;
const atoms = message_write_test.atoms;
const atom = message_write_test.atom;
const list_len_max = message_write_test.list_len_max;
const lists_len = message_write_test.lists_len;
const list_at = message_write_test.list_at;

/// A connection's head writes as they were before the pass, each rule with its own scan.
const reference = struct {
    const close_field: Field = .{ .name = "Connection", .value = "close" };
    const switching_protocols: u16 = @intFromEnum(http.Status.switching_protocols);

    fn write_response(target: *Connection, output: []u8, status: u16, reason: []const u8, fields: []const Field) SendError!usize {
        // RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
        if (target.phase == .closed or target.failure != null) return error.ConnectionClosed;
        // RFC 9112 §9.2: each response answers the request read last, and one final response does.
        if (target.phase == .head or target.phase == .tunnel or target.answered) return error.NoRequest;
        // RFC 9110 §15.2.2: 101 switches to the protocol Upgrade names (decision 191).
        if (status == switching_protocols) return switch_protocols(target, output, reason, fields);
        // RFC 9110 §15: a status code is three digits from 100 to 599.
        const code = http.Status.from_code(status) catch return error.StatusInvalid;
        if (code.class() == .informational) return message_reference.write_response_head(output, status, reason, fields);
        const refuses_connect = target.asked == .connect and try answer_connect(code, fields);
        const writer = try response_body(target, code, fields);
        const close_after = target.close_after or writer.kind == .close_delimited or fields_ask_close(fields) or
            (target.phase == .body and !discard_fits(target)) or refuses_connect;
        const written = try write_final_head(close_after, output, status, reason, fields);
        target.close_after = close_after;
        target.answered = true;
        target.writer = writer;
        if (writer.kind == .tunnel) target.phase = .tunnel;
        if (!writer.open()) connection_server.finish_response(target);
        return written;
    }

    /// Decision 191: a 101 answers the request that asked the websocket upgrade, names
    /// `websocket` alone, and opens the tunnel.
    fn switch_protocols(target: *Connection, output: []u8, reason: []const u8, fields: []const Field) SendError!usize {
        // RFC 9110 §7.8: no switch to a protocol that the request did not name.
        if (target.asked != .websocket) return error.UpgradeUnsupported;
        // RFC 9110 §15.2.2: the 101 names the protocol in effect after it.
        if (!upgrade_is_websocket(fields) or !fields_name_option(fields, "upgrade")) return error.UpgradeUnsupported;
        const written = try message_reference.write_response_head(output, switching_protocols, reason, fields);
        target.answered = true;
        target.writer = .{ .kind = .tunnel };
        target.phase = .tunnel;
        return written;
    }

    /// Whether an Upgrade line of `fields` lists `websocket`, and none lists another protocol
    /// (RFC 9110 §7.8).
    fn upgrade_is_websocket(fields: []const Field) bool {
        var found = false;
        for (fields) |line| {
            if (!http.field.names_equal(line.name, "Upgrade")) continue;
            var members = std.mem.splitScalar(u8, line.value, ',');
            for (0..line.value.len + 1) |_| {
                const member = std.mem.trim(u8, members.next() orelse break, " \t");
                if (member.len == 0) continue;
                if (!std.ascii.eqlIgnoreCase(member, "websocket")) return false;
                found = true;
            }
        }
        return found;
    }

    /// RFC 9110 §10.1.1 and decision 160: whether the `discard` phase may read the rest of the
    /// body, or the head says the connection closes.
    fn discard_fits(target: *const Connection) bool {
        return switch (target.reader.kind) {
            .fixed => target.reader.remaining <= target.discard_len_max,
            .chunked => false,
            .none, .close_delimited, .tunnel => false,
        };
    }

    /// Whether the response refuses the CONNECT. A refused write changes nothing (design §8
    /// step 112).
    fn answer_connect(code: http.Status, fields: []const Field) SendError!bool {
        if (code.class() != .successful) return true;
        const framed = message_reference.find(fields, "Content-Length") != null or message_reference.find(fields, "Transfer-Encoding") != null;
        // RFC 9110 §8.6 and RFC 9112 §6.1: no Content-Length or Transfer-Encoding in a 2xx to CONNECT.
        if (framed) return error.FramingInvalid;
        return false;
    }

    fn response_body(target: *const Connection, code: http.Status, fields: []const Field) error{FramingInvalid}!connection_body.Writer {
        if (target.asked == .connect and code.class() == .successful) return .{ .kind = .tunnel };
        const no_content = @intFromEnum(code) == @intFromEnum(http.Status.no_content) or @intFromEnum(code) == @intFromEnum(http.Status.not_modified);
        if (target.asked == .head or no_content) return .{ .kind = .none };
        return declared(fields, .close_delimited);
    }

    fn write_final_head(close_after: bool, output: []u8, status: u16, reason: []const u8, fields: []const Field) SendError!usize {
        if (!close_after or fields_ask_close(fields)) {
            return message_reference.write_response_head(output, status, reason, fields);
        }
        var with_close: [core.constants.limits.field_count_max]Field = undefined;
        // RFC 9110 §5.4: no predefined limit on a section, so colibri's applies to what it sends.
        if (fields.len >= with_close.len) return error.TooManyFields;
        @memcpy(with_close[0..fields.len], fields);
        with_close[fields.len] = close_field;
        return message_reference.write_response_head(output, status, reason, with_close[0 .. fields.len + 1]);
    }

    fn write_request(target: *Connection, output: []u8, method: []const u8, target_uri: []const u8, fields: []const Field) SendError!usize {
        // Decision 191: a request that carries Upgrade asks the websocket upgrade, and no other.
        if (message_reference.find(fields, "Upgrade") != null) try check_upgrade(method, fields);
        const written = try message_reference.write_request_head(output, method, target_uri, fields);
        target.writer = declared(fields, .none) catch unreachable;
        target.close_sent = fields_ask_close(fields);
        return written;
    }

    /// RFC 6455 §4.1 and RFC 9931 §7.1: `websocket` alone, with the upgrade option, on a GET
    /// with no content.
    fn check_upgrade(method: []const u8, fields: []const Field) error{UpgradeUnsupported}!void {
        // RFC 9110 §7.8: Upgrade goes with the upgrade option, and decision 191 takes one name.
        if (!upgrade_is_websocket(fields) or !fields_name_option(fields, "upgrade")) return error.UpgradeUnsupported;
        // RFC 6455 §4.1: the method of the request MUST be GET.
        if (!std.mem.eql(u8, method, "GET")) return error.UpgradeUnsupported;
        // RFC 9931 §7.1: the upgrade is specified for a GET with no content.
        if (message_reference.find(fields, "Transfer-Encoding") != null) return error.UpgradeUnsupported;
        const length = message_reference.find(fields, "Content-Length") orelse return;
        const octets = std.fmt.parseUnsigned(u64, length, http.constants.protocol.content_length_radix) catch return;
        // RFC 9931 §7.1: a length above 0 declares content.
        if (octets > 0) return error.UpgradeUnsupported;
    }

    fn declared(fields: []const Field, otherwise: connection_body.Writer.Kind) error{FramingInvalid}!connection_body.Writer {
        if (message_reference.find(fields, "Transfer-Encoding") != null) return .{ .kind = .chunked };
        const value = message_reference.find(fields, "Content-Length") orelse return .{ .kind = otherwise };
        // RFC 9110 §8.6: Content-Length = 1*DIGIT, and colibri counts a length a u64 holds.
        const octets = std.fmt.parseUnsigned(u64, value, http.constants.protocol.content_length_radix) catch return error.FramingInvalid;
        return .{ .kind = if (octets == 0) .none else .fixed, .remaining = octets };
    }

    fn fields_ask_close(fields: []const Field) bool {
        return fields_name_option(fields, "close");
    }

    /// Whether a Connection line of `fields` carries the option `named` (RFC 9110 §7.6.1).
    fn fields_name_option(fields: []const Field, named: []const u8) bool {
        for (fields) |line| {
            if (!http.field.names_equal(line.name, "Connection")) continue;
            var options = std.mem.splitScalar(u8, line.value, ',');
            for (0..line.value.len + 1) |_| {
                const option = options.next() orelse break;
                if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, option, " \t"), named)) return true;
            }
        }
        return false;
    }
};

/// The two connections and buffers of each case, placed outside any stack frame.
var test_new: Connection align(@alignOf(Connection)) = undefined;
var test_old: Connection align(@alignOf(Connection)) = undefined;
var test_output_new: [test_output_len]u8 = undefined;
var test_output_old: [test_output_len]u8 = undefined;
const test_output_len = 8192;

/// The requests a response answers: each `asked`, the close option, and a body not read.
const requests = [_][]const u8{
    "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
    "HEAD / HTTP/1.1\r\nHost: h\r\n\r\n",
    "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
};
/// A status below 100.
const status_below_min: u16 = 99;
const statuses = [_]u16{
    status_below_min,             @intFromEnum(Code.@"continue"), @intFromEnum(Code.switching_protocols),
    @intFromEnum(Code.ok),        @intFromEnum(Code.no_content),  @intFromEnum(Code.not_modified),
    @intFromEnum(Code.not_found),
};
const reasons = [_][]const u8{ "OK", "O\r\nK" };

/// The lines of the lists of three: the faults that a connection's rules read before the head
/// writer does, and the lines those rules read.
const connection_atoms = [_]Field{
    atom.plain,   atom.content_length,    atom.content_length_letter, atom.content_length_underscore,
    atom.chunked, atom.close,             atom.name_invalid,          atom.value_invalid,
    atom.upgrade, atom.upgrade_websocket, atom.upgrade_option,
};

fn expect_same_state(new: *const Connection, old: *const Connection) !void {
    try testing.expectEqual(old.phase, new.phase);
    try testing.expectEqual(old.close_after, new.close_after);
    try testing.expectEqual(old.close_sent, new.close_sent);
    try testing.expectEqual(old.answered, new.answered);
    try testing.expectEqual(old.responded, new.responded);
    try testing.expectEqual(old.writer, new.writer);
}

fn expect_same_response(request: []const u8, status: u16, reason: []const u8, fields: []const Field) !void {
    errdefer std.debug.print("request \"{s}\", status {d}, reason \"{s}\", fields {any}\n", .{ request, status, reason, fields });
    for ([_]*Connection{ &test_new, &test_old }) |target| {
        target.init(.{ .cpu_features = .none(), .role = .server });
        _ = try target.receive(request, &.{});
    }
    const new = test_new.write_response(&test_output_new, status, reason, fields);
    const old = reference.write_response(&test_old, &test_output_old, status, reason, fields);
    try message_write_test.expect_same(new, &test_output_new, old, &test_output_old);
    try expect_same_state(&test_new, &test_old);
}

fn expect_same_responses(set: []const Field, len_max: usize) !void {
    var lines: [list_len_max]Field = undefined;
    for (0..lists_len(set.len, len_max)) |index| {
        const fields = list_at(set, index, &lines);
        for (requests) |request| {
            for (statuses) |status| {
                for (reasons) |reason| try expect_same_response(request, status, reason, fields);
            }
        }
    }
}

test "every final response of up to two lines, and of three from the connection's faults, is written as the scans wrote it" {
    try expect_same_responses(&atoms, 2);
    try expect_same_responses(&connection_atoms, list_len_max);
}

/// A section as long as `with_close` holds, and one line shorter, each with a fault.
var test_many: [core.constants.limits.field_count_max]Field align(@alignOf(Field)) = undefined;

test "a section too long for the close option is refused as the scans refused it, whatever its faults" {
    for ([_]Field{ atom.plain, atom.content_length_letter, atom.name_invalid }) |fault| {
        @memset(&test_many, atom.plain);
        test_many[test_many.len / 2] = fault;
        for ([_]usize{ test_many.len - 1, test_many.len }) |len| {
            try expect_same_response(requests[3], 200, "OK", test_many[0..len]);
            try expect_same_response(requests[0], 200, "OK", test_many[0..len]);
        }
    }
}

const methods = [_][]const u8{ "GET", "POST", "CONNECT" };
const targets = [_][]const u8{ "/", "a:1" };

/// The lines of the requests of three lines: a Host, and the lines the client's rules read.
const client_atoms = [_]Field{
    atom.host,              atom.host_port,      atom.content_length,      atom.content_length_letter,
    atom.chunked,           atom.close,          atom.name_invalid,        atom.upgrade,
    atom.upgrade_websocket, atom.upgrade_option, atom.content_length_zero,
};

fn expect_same_request(method: []const u8, target: []const u8, fields: []const Field) !void {
    errdefer std.debug.print("method \"{s}\", target \"{s}\", fields {any}\n", .{ method, target, fields });
    test_new.init(.{ .cpu_features = .none(), .role = .client });
    test_old.init(.{ .cpu_features = .none(), .role = .client });
    const new = test_new.write_request(&test_output_new, method, target, fields);
    const old = reference.write_request(&test_old, &test_output_old, method, target, fields);
    try message_write_test.expect_same(new, &test_output_new, old, &test_output_old);
    try testing.expectEqual(test_old.writer, test_new.writer);
    try testing.expectEqual(test_old.close_sent, test_new.close_sent);
}

fn expect_same_requests(set: []const Field, len_max: usize) !void {
    var lines: [list_len_max]Field = undefined;
    for (0..lists_len(set.len, len_max)) |index| {
        const fields = list_at(set, index, &lines);
        for (methods) |method| {
            for (targets) |target| try expect_same_request(method, target, fields);
        }
    }
}

test "every request of up to two lines, and of three from a Host and the client's faults, is written as the scans wrote it" {
    try expect_same_requests(&atoms, 2);
    try expect_same_requests(&client_atoms, list_len_max);
}
