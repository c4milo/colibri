//! What a head's Upgrade and Connection lines say of the one upgrade h11 takes part in:
//! `websocket` (RFC 6455 §4), as decision 191 rules. It amends decision 109.
//!
//! RFC 9110 §7.8: Upgrade lists the protocols that a client offers, or those that a 101
//! (Switching Protocols) switches to, and its sender names the "upgrade" option in Connection.
//! h11 reads those two fields and no other field of the handshake. `Sec-WebSocket-Key`, the
//! version, the subprotocols and the extensions are the caller's to read (RFC 6455 §4.2).
//!
//! A request offers the upgrade when its Upgrade lists `websocket`, among other protocols or
//! alone. A head that colibri writes, and a 101 that a client reads, names `websocket` and no
//! other protocol: RFC 9110 §7.8 has a 101 list each protocol that takes effect, and h11 follows
//! a switch to no other.
const std = @import("std");
const http = @import("http");
const message_start = @import("message_start.zig");
const message_body = @import("message_body.zig");
const message_write_fields = @import("message_write_fields.zig");

const Field = http.Field;
const FieldSection = http.FieldSection;

/// The field that offers a switch of protocol, or names it (RFC 9110 §7.8). Names compare
/// case-insensitively (RFC 9110 §5.1).
pub const name = "Upgrade";

const connection_name = "Connection";

/// The field of the 100-continue expectation (RFC 9110 §10.1.1).
const expect_name = "Expect";

/// The protocol's name in Upgrade (RFC 6455 §11.2), compared case-insensitively (RFC 6455 §4.2.1
/// item 3).
const websocket = "websocket";

/// The connection option that an Upgrade's sender names (RFC 9110 §7.8), compared
/// case-insensitively (RFC 9110 §7.6.1).
const upgrade_option = "upgrade";

/// The Upgrade and Connection lines of one head. The record of a head starts as `.{}`.
pub const Upgrade = struct {
    /// The head has an Upgrade line.
    present: bool = false,
    /// An Upgrade line lists `websocket`.
    websocket: bool = false,
    /// An Upgrade line lists a protocol that is not `websocket`.
    other: bool = false,
    /// A Connection line carries the upgrade option.
    option: bool = false,

    /// Records `line` when its name is Upgrade or Connection.
    pub fn add(upgrade: *Upgrade, line: Field) void {
        if (http.field.names_equal(line.name, name)) {
            upgrade.present = true;
            upgrade.add_protocols(line.value);
        } else if (http.field.names_equal(line.name, connection_name)) {
            upgrade.add_options(line.value);
        }
    }

    /// Whether a request's lines offer the websocket upgrade: Upgrade lists `websocket`, and
    /// Connection carries the upgrade option (RFC 6455 §4.2.1 items 3 and 4).
    pub fn offers_websocket(upgrade: Upgrade) bool {
        return upgrade.websocket and upgrade.option;
    }

    /// Whether the lines name `websocket` and no other protocol, with the upgrade option: what a
    /// client's request and a 101 name (RFC 6455 §4.1 and §4.2.2).
    pub fn names_websocket_alone(upgrade: Upgrade) bool {
        return upgrade.websocket and !upgrade.other and upgrade.option;
    }

    /// Upgrade = #protocol (RFC 9110 §7.8).
    fn add_protocols(upgrade: *Upgrade, value: []const u8) void {
        var members = std.mem.splitScalar(u8, value, ',');
        // Bounded: a value of n bytes holds at most n + 1 members.
        for (0..value.len + 1) |_| {
            const member = std.mem.trim(u8, members.next() orelse return, " \t");
            // RFC 9110 §5.6.1.2: a recipient MUST accept and ignore empty list members.
            if (member.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(member, websocket)) {
                upgrade.websocket = true;
            } else {
                upgrade.other = true;
            }
        }
    }

    /// Connection = #connection-option (RFC 9110 §7.6.1).
    fn add_options(upgrade: *Upgrade, value: []const u8) void {
        var options = std.mem.splitScalar(u8, value, ',');
        // Bounded: a value of n bytes holds at most n + 1 members.
        for (0..value.len + 1) |_| {
            const option = std.mem.trim(u8, options.next() orelse return, " \t");
            if (std.ascii.eqlIgnoreCase(option, upgrade_option)) upgrade.option = true;
        }
    }
};

/// The Upgrade and Connection lines of a head that was read into `section`.
pub fn of_section(section: *const FieldSection) Upgrade {
    var upgrade: Upgrade = .{};
    var iterator = section.iterator();
    // Bounded by the section's lines.
    for (0..section.len()) |_| upgrade.add(iterator.next() orelse break);
    return upgrade;
}

/// What a server reads of each request's lines in one pass: the close option (RFC 9110 §7.6.1),
/// and whether a line is Upgrade.
pub const RequestLines = struct {
    /// A Connection line carries the close option.
    close: bool = false,
    /// The request has an Upgrade line, so `request_asks_websocket` judges it.
    upgrade: bool = false,
};

/// Reads the close option and finds an Upgrade line. Most requests have neither. So the pass
/// compares the length of each name, and reads the bytes of a Connection or an Upgrade line
/// alone: an Upgrade line costs each other request one comparison a line.
pub fn request_lines(section: *const FieldSection) RequestLines {
    var lines: RequestLines = .{};
    // Bounded by the section's lines.
    for (0..section.len()) |index| {
        const line = section.get(@intCast(index));
        switch (line.name.len) {
            connection_name.len => lines.close = lines.close or message_write_fields.line_asks_close(line),
            name.len => lines.upgrade = lines.upgrade or http.field.names_equal(line.name, name),
            else => {},
        }
    }
    return lines;
}

comptime {
    // `request_lines` picks the name it compares by the length of a line's name.
    std.debug.assert(name.len != connection_name.len);
}

/// Whether a request that a server read asks the websocket upgrade, so that a 101 may answer
/// it (decision 191). A request that does not is answered as its method asks, and its Upgrade
/// is ignored, as RFC 9110 §7.8 lets a server ignore one.
pub fn request_asks_websocket(line: message_start.RequestLine, body: message_body.Body, section: *const FieldSection) bool {
    // RFC 9110 §7.8: a server MUST ignore an Upgrade header field that is received in an
    // HTTP/1.0 request. RFC 6455 §4.1: the HTTP version MUST be at least 1.1.
    if (line.version.minor == 0) return false;
    // RFC 6455 §4.1: the method of the request MUST be GET.
    if (http.method.standard(line.method) != .get) return false;
    // RFC 9931 §7.1: the websocket upgrade token is specified only for a GET with no content.
    if (message_body.declares_content(body)) return false;
    // RFC 9110 §7.8: a server that receives both Expect and Upgrade MUST send a 100 (Continue)
    // before a 101. h11 keeps no record of the interim responses that it wrote, so it ignores
    // the Upgrade of such a request.
    if (section.find(expect_name) != null) return false;
    // RFC 6455 §4.2.1 items 3 and 4: Upgrade lists websocket, and Connection the upgrade option.
    return of_section(section).offers_websocket();
}

const testing = std.testing;

test "RFC 9110 §7.6.1, §7.8: one pass reads the close option and finds an Upgrade line" {
    test_section.init();
    try test_section.append("Host", "a");
    try test_section.append("Trailer", "websocket");
    try test_section.append("Keep-Alive", "close");
    try testing.expectEqual(RequestLines{}, request_lines(&test_section));
    try test_section.append("upgrade", "h2c");
    try testing.expectEqual(RequestLines{ .upgrade = true }, request_lines(&test_section));
    try test_section.append("connection", "Upgrade, Close");
    try test_section.append("Connection", "keep-alive");
    try testing.expectEqual(RequestLines{ .close = true, .upgrade = true }, request_lines(&test_section));
}

fn upgrade_of(fields: []const Field) Upgrade {
    var upgrade: Upgrade = .{};
    for (fields) |line| upgrade.add(line);
    return upgrade;
}

test "RFC 6455 §4.2.1: a request offers websocket in any case, in a list, and with the upgrade option" {
    const plain = upgrade_of(&.{ .{ .name = "Upgrade", .value = "websocket" }, .{ .name = "Connection", .value = "Upgrade" } });
    try testing.expect(plain.offers_websocket() and plain.names_websocket_alone() and plain.present);
    const listed = upgrade_of(&.{ .{ .name = "upgrade", .value = "h2c, , WebSocket" }, .{ .name = "CONNECTION", .value = "keep-alive,\tUPGRADE" } });
    try testing.expect(listed.offers_websocket() and !listed.names_websocket_alone() and listed.other);
    const split = upgrade_of(&.{
        .{ .name = "Connection", .value = "close" },
        .{ .name = "Upgrade", .value = "WEBSOCKET" },
        .{ .name = "Connection", .value = "upgrade" },
    });
    try testing.expect(split.offers_websocket() and split.names_websocket_alone());
}

test "RFC 9110 §7.8: no upgrade option, another protocol, or a version on the name offers no websocket" {
    const no_option = upgrade_of(&.{ .{ .name = "Upgrade", .value = "websocket" }, .{ .name = "Connection", .value = "close" } });
    try testing.expect(!no_option.offers_websocket() and no_option.present);
    const no_protocol = upgrade_of(&.{.{ .name = "Connection", .value = "Upgrade" }});
    try testing.expect(!no_protocol.offers_websocket() and !no_protocol.present);
    for ([_][]const u8{ "h2c", "websocket/13", "websockets", "web socket", "TLS/1.2" }) |value| {
        const other = upgrade_of(&.{ .{ .name = "Upgrade", .value = value }, .{ .name = "Connection", .value = "Upgrade" } });
        try testing.expect(!other.offers_websocket() and !other.names_websocket_alone() and other.other);
    }
    // A name of the same length as Upgrade or Connection is no such line.
    const near = upgrade_of(&.{ .{ .name = "Upgradx", .value = "websocket" }, .{ .name = "Connectiox", .value = "Upgrade" } });
    try testing.expect(!near.present and !near.option);
    // An Upgrade line that lists no protocol is present, and names no websocket.
    const empty = upgrade_of(&.{ .{ .name = "Upgrade", .value = " , " }, .{ .name = "Connection", .value = "Upgrade" } });
    try testing.expect(empty.present and !empty.websocket and !empty.other and empty.option);
}

/// The section the tests fill, placed outside any stack frame.
threadlocal var test_section: FieldSection align(@alignOf(FieldSection)) = undefined;

test "a section's lines give what the same field lines give" {
    test_section.init();
    try test_section.append("Host", "a");
    try test_section.append("Upgrade", "websocket");
    try test_section.append("Connection", "keep-alive, Upgrade");
    try testing.expectEqual(Upgrade{ .present = true, .websocket = true, .option = true }, of_section(&test_section));
    test_section.init();
    try testing.expectEqual(Upgrade{}, of_section(&test_section));
}

const http11: message_start.Version = .{ .major = 1, .minor = 1 };
const no_body: message_body.Body = .{ .length = .none };

fn asks(method: []const u8, version: message_start.Version, body: message_body.Body, fields: []const Field) !bool {
    test_section.init();
    for (fields) |line| try test_section.append(line.name, line.value);
    return request_asks_websocket(.{ .method = method, .target = "/", .version = version }, body, &test_section);
}

const handshake = [_]Field{ .{ .name = "Upgrade", .value = "websocket" }, .{ .name = "Connection", .value = "Upgrade" } };

test "RFC 6455 §4.1: a GET of HTTP/1.1 with no content that offers websocket asks the upgrade" {
    try testing.expect(try asks("GET", http11, no_body, &handshake));
    try testing.expect(try asks("GET", http11, .{ .length = .{ .fixed = 0 } }, &handshake));
    try testing.expect(try asks("GET", .{ .major = 1, .minor = 2 }, no_body, &handshake));
}

test "RFC 9110 §7.8: another method, HTTP/1.0, content, an expectation or no offer asks none" {
    try testing.expect(!try asks("POST", http11, no_body, &handshake));
    try testing.expect(!try asks("HEAD", http11, no_body, &handshake));
    try testing.expect(!try asks("get", http11, no_body, &handshake));
    try testing.expect(!try asks("GET", .{ .major = 1, .minor = 0 }, no_body, &handshake));
    try testing.expect(!try asks("GET", http11, .{ .length = .{ .fixed = 1 } }, &handshake));
    try testing.expect(!try asks("GET", http11, .{ .length = .chunked }, &handshake));
    try testing.expect(!try asks("GET", http11, no_body, &(handshake ++ [_]Field{.{ .name = "Expect", .value = "100-continue" }})));
    try testing.expect(!try asks("GET", http11, no_body, &.{}));
    try testing.expect(!try asks("GET", http11, no_body, handshake[0..1]));
    try testing.expect(!try asks("GET", http11, no_body, handshake[1..]));
    try testing.expect(!try asks("GET", http11, no_body, &.{ .{ .name = "Upgrade", .value = "h2c" }, handshake[1] }));
}
