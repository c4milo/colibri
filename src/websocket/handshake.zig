//! The fields of the opening handshake that are WebSocket's own (RFC 6455 §4): the key, the
//! accept value, the version and the subprotocol. h11 reads Upgrade and Connection, and the
//! request's method, version and content (decision 191 ruling 1). `deflate.zig` reads
//! Sec-WebSocket-Extensions.
//!
//! Each call that reads a request or a response takes its field lines as `lines`: a value, or
//! a pointer to one, whose `iterator()` gives each line as an `http.Field` in arrival order. An
//! `http.FieldSection`, its `Slice`, the `Headers` of a server's request and the `Headers` of a
//! client's response are such values. So a program passes the lines as it holds them.
//!
//! The accept value is the base64 of the SHA-1 of the key and a fixed text (RFC 6455 §4.2.2).
//! The hash is Zig's `std.crypto.hash.Sha1`: both inputs are public, so the hash holds no key,
//! and chapulin hashes SHA-1 for DNSSEC's digests alone (decision 191).
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const constants = @import("constants.zig");

const protocol = constants.protocol;
const Sha1 = std.crypto.hash.Sha1;
const base64 = std.base64.standard;

/// The names of the handshake's fields, as RFC 6455 §11.3 registers them.
pub const names = struct {
    pub const key = "Sec-WebSocket-Key";
    pub const accept = "Sec-WebSocket-Accept";
    pub const version = "Sec-WebSocket-Version";
    pub const protocol = "Sec-WebSocket-Protocol";
    pub const extensions = "Sec-WebSocket-Extensions";
};

/// The one version colibri speaks, as Sec-WebSocket-Version names it (RFC 6455 §4.1 item 9).
pub const version = protocol.version;

/// The 16 bytes a client draws at random for one handshake (RFC 6455 §4.1 item 7).
pub const Nonce = [protocol.nonce_len]u8;
/// A Sec-WebSocket-Key.
pub const Key = [protocol.key_len]u8;
/// A Sec-WebSocket-Accept.
pub const Accept = [protocol.accept_len]u8;

/// The space and the tab that surround a member of a list (RFC 9110 §5.6.1).
const list_padding = " \t";

/// The most field lines one section holds, which bounds each walk of `lines`.
const lines_max: usize = core.constants.limits.field_count_max;

/// The iterator of `Lines`, a type that a handshake call takes as its `lines`.
pub fn Iterator(comptime Lines: type) type {
    const Holder = switch (@typeInfo(Lines)) {
        .pointer => |pointer| pointer.child,
        else => Lines,
    };
    const Walk = @typeInfo(@TypeOf(Holder.iterator)).@"fn".return_type.?;
    comptime assert(@typeInfo(@TypeOf(Walk.next)).@"fn".return_type.? == ?http.Field);
    return Walk;
}

/// The Sec-WebSocket-Key of `nonce`: its base64 (RFC 6455 §4.1 item 7). The nonce comes from
/// the caller's random source, a new one for each connection.
pub fn key_of(nonce: *const Nonce) Key {
    var key: Key = undefined;
    const text = base64.Encoder.encode(&key, nonce);
    assert(text.len == key.len);
    return key;
}

/// The Sec-WebSocket-Accept that answers `key` (RFC 6455 §4.2.2 item 5.4): the base64 of the
/// SHA-1 of the key, as text, joined to the protocol's fixed text.
pub fn accept_of(key: []const u8) Accept {
    var hash = Sha1.init(.{});
    hash.update(key);
    hash.update(protocol.accept_guid);
    var digest: [protocol.digest_len]u8 = undefined;
    hash.final(&digest);
    var accept: Accept = undefined;
    const text = base64.Encoder.encode(&accept, &digest);
    assert(text.len == accept.len);
    return accept;
}

comptime {
    assert(Sha1.digest_length == protocol.digest_len);
}

/// Why a server refuses a handshake request, with the status that answers it.
pub const RequestError = error{
    /// No Sec-WebSocket-Key: 400.
    KeyMissing,
    /// A second Sec-WebSocket-Key: 400.
    KeyRepeated,
    /// A key that is not the base64 of 16 bytes: 400.
    KeyInvalid,
    /// No Sec-WebSocket-Version, a second one, or one that is not 13: 426, with a
    /// Sec-WebSocket-Version field that names 13.
    VersionUnsupported,
};

/// The status that answers a request `read_request` refused (RFC 6455 §4.2.1, §4.2.2 item 4).
pub fn status_of(failure: RequestError) http.Status {
    return switch (failure) {
        error.KeyMissing, error.KeyRepeated, error.KeyInvalid => .bad_request,
        error.VersionUnsupported => .upgrade_required,
    };
}

/// What a server reads of a handshake request.
pub const Request = struct {
    /// The Sec-WebSocket-Key, which `accept_of` answers.
    key: []const u8,
};

/// Reads the key and the version of a request whose Upgrade h11 judged (decision 191).
pub fn read_request(lines: anytype) RequestError!Request {
    var key: ?[]const u8 = null;
    var versions: u32 = 0;
    var version_ours = false;
    var each: Iterator(@TypeOf(lines)) = lines.iterator();
    // Bounded by the section's lines.
    for (0..lines_max) |_| {
        const line = each.next() orelse break;
        if (http.field.names_equal(line.name, names.key)) {
            // RFC 6455 §11.3.1: the field MUST NOT appear more than once in a request.
            if (key != null) return error.KeyRepeated;
            key = line.value;
        } else if (http.field.names_equal(line.name, names.version)) {
            versions += 1;
            version_ours = std.mem.eql(u8, line.value, version);
        }
    }
    // RFC 6455 §4.2.1 item 5: the request holds a Sec-WebSocket-Key.
    const text = key orelse return error.KeyMissing;
    // RFC 6455 §4.2.1 item 5: the key's base64, when decoded, is 16 bytes in length.
    if (!key_is_valid(text)) return error.KeyInvalid;
    // RFC 6455 §4.2.1 item 6 and §11.3.5: one Sec-WebSocket-Version, with the value 13. §4.2.2
    // item 4: a server answers another version with an error and the versions it speaks.
    if (versions != 1 or !version_ours) return error.VersionUnsupported;
    return .{ .key = text };
}

/// Whether `text` is the base64 of 16 bytes (RFC 6455 §4.2.1 item 5).
pub fn key_is_valid(text: []const u8) bool {
    if (text.len != protocol.key_len) return false;
    var nonce: Nonce = undefined;
    const len = base64.Decoder.calcSizeForSlice(text) catch return false;
    if (len != nonce.len) return false;
    base64.Decoder.decode(&nonce, text) catch return false;
    return true;
}

/// Why a client fails the connection at a server's 101.
pub const ResponseError = error{
    /// No Sec-WebSocket-Accept.
    AcceptMissing,
    /// An accept value that does not answer the client's key.
    AcceptWrong,
    /// A second Sec-WebSocket-Protocol.
    ProtocolRepeated,
    /// A subprotocol that the client did not offer.
    ProtocolUnoffered,
};

/// Checks the Sec-WebSocket-Accept of a 101 against the key the client sent.
pub fn check_accept(lines: anytype, key: *const Key) ResponseError!void {
    // RFC 6455 §4.1: a response that lacks Sec-WebSocket-Accept fails the connection.
    const value = first_value(lines, names.accept) orelse return error.AcceptMissing;
    const expected = accept_of(key);
    // RFC 6455 §4.1: the value is the base64 of the SHA-1 of the key and the fixed text, with
    // leading and trailing whitespace ignored. Any other value fails the connection.
    if (!std.mem.eql(u8, std.mem.trim(u8, value, list_padding), &expected)) return error.AcceptWrong;
}

/// The value of the first line of `lines` that `name` names, or null (RFC 9110 §5.1: names
/// compare with no case).
fn first_value(lines: anytype, name: []const u8) ?[]const u8 {
    var each: Iterator(@TypeOf(lines)) = lines.iterator();
    // Bounded by the section's lines.
    for (0..lines_max) |_| {
        const line = each.next() orelse return null;
        if (http.field.names_equal(line.name, name)) return line.value;
    }
    return null;
}

/// Walks the members of each line of one list field, in the order the section holds them. RFC
/// 9110 §5.3: several lines of one name are one list, whose members commas separate (§5.6.1).
/// `Lines` is the type of the lines, as a handshake call takes them.
pub fn Members(comptime Lines: type) type {
    return struct {
        lines: Iterator(Lines),
        /// The name of the field.
        name: []const u8,
        /// What is left of the line being read.
        rest: ?[]const u8 = null,

        /// The next member, or null after the last. RFC 9110 §5.6.1.2: a recipient ignores a
        /// member of no bytes.
        pub fn next(members: *@This()) ?[]const u8 {
            return next_member(&members.lines, members.name, &members.rest);
        }
    };
}

/// The next member of the lines that `name` names, or null after the last. `rest` is what is left
/// of the line being read.
fn next_member(lines: anytype, name: []const u8, rest: *?[]const u8) ?[]const u8 {
    // Bounded: each pass takes one member of a line, or one line of the section.
    for (0..core.constants.limits.field_section_size_max + 1) |_| {
        const value = rest.* orelse {
            const line = lines.next() orelse return null;
            if (http.field.names_equal(line.name, name)) rest.* = line.value;
            continue;
        };
        const end = std.mem.indexOfScalar(u8, value, ',');
        rest.* = if (end) |comma| value[comma + 1 ..] else null;
        const member = std.mem.trim(u8, value[0 .. end orelse value.len], list_padding);
        // RFC 9110 §5.6.1.2: a recipient ignores a member of no bytes.
        if (member.len > 0) return member;
    }
    unreachable;
}

/// The subprotocols of each Sec-WebSocket-Protocol line, in the client's order of preference
/// (RFC 6455 §4.1 item 10, §11.3.4: several lines are one list).
pub const Protocols = Members;

/// The subprotocols a request offers.
pub fn protocols(lines: anytype) Protocols(@TypeOf(lines)) {
    return .{ .lines = lines.iterator(), .name = names.protocol };
}

/// The subprotocol a 101 selects, or null when it selects none. `offered` is the value of the
/// Sec-WebSocket-Protocol the client sent, or null when it sent none.
pub fn response_protocol(lines: anytype, offered: ?[]const u8) ResponseError!?[]const u8 {
    var selected: ?[]const u8 = null;
    var each: Iterator(@TypeOf(lines)) = lines.iterator();
    // Bounded by the section's lines.
    for (0..lines_max) |_| {
        const line = each.next() orelse break;
        if (!http.field.names_equal(line.name, names.protocol)) continue;
        // RFC 6455 §11.3.4: the field MUST NOT appear more than once in a response.
        if (selected != null) return error.ProtocolRepeated;
        selected = std.mem.trim(u8, line.value, list_padding);
    }
    const name = selected orelse return null;
    // RFC 6455 §4.1: a subprotocol that was not present in the client's handshake fails the
    // connection.
    if (!offers(offered orelse return error.ProtocolUnoffered, name)) return error.ProtocolUnoffered;
    return name;
}

/// Whether the list `offered` holds `name`. Subprotocols compare as written (RFC 6455 §4.1).
fn offers(offered: []const u8, name: []const u8) bool {
    var members = std.mem.splitScalar(u8, offered, ',');
    // Bounded: a value of n bytes holds at most n + 1 members.
    for (0..offered.len + 1) |_| {
        const member = std.mem.trim(u8, members.next() orelse return false, list_padding);
        if (member.len > 0 and std.mem.eql(u8, member, name)) return true;
    }
    return false;
}

const testing = std.testing;

/// The section the tests fill, placed outside any stack frame.
threadlocal var test_section: http.FieldSection align(@alignOf(http.FieldSection)) = undefined;

fn section_of(lines: []const http.Field) !*const http.FieldSection {
    test_section.init();
    for (lines) |line| try test_section.append(line.name, line.value);
    return &test_section;
}

test "RFC 6455 §1.3: the accept value of the sample key" {
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept_of("dGhlIHNhbXBsZSBub25jZQ=="));
    // The key of the sample nonce, "the sample nonce".
    try testing.expectEqualStrings("dGhlIHNhbXBsZSBub25jZQ==", &key_of("the sample nonce"));
    // The accept value reads the key as text: another key gives another value.
    try testing.expect(!std.mem.eql(u8, &accept_of("dGhlIHNhbXBsZSBub25jZQ=="), &accept_of("dGhlIHNhbXBsZSBub25jZR==")));
}

test "RFC 6455 §4.2.1: a request with one key of 16 bytes and version 13 is read" {
    const request = try read_request(try section_of(&.{
        .{ .name = "host", .value = "server.example.com" },
        .{ .name = "sec-websocket-key", .value = "dGhlIHNhbXBsZSBub25jZQ==" },
        .{ .name = "Sec-WebSocket-Version", .value = "13" },
    }));
    try testing.expectEqualStrings("dGhlIHNhbXBsZSBub25jZQ==", request.key);
}

test "RFC 6455 §4.2.1: no key, two keys, or a key that is not 16 bytes gets 400" {
    const version_line: http.Field = .{ .name = names.version, .value = "13" };
    try testing.expectError(error.KeyMissing, read_request(try section_of(&.{version_line})));
    try testing.expectError(error.KeyRepeated, read_request(try section_of(&.{
        .{ .name = names.key, .value = "dGhlIHNhbXBsZSBub25jZQ==" },
        .{ .name = names.key, .value = "dGhlIHNhbXBsZSBub25jZQ==" },
        version_line,
    })));
    // 15 bytes, 17 bytes, no padding, a character outside base64, and the empty value.
    for ([_][]const u8{ "dGhlIHNhbXBsZSBub25j", "dGhlIHNhbXBsZSBub25jZWU=", "dGhlIHNhbXBsZSBub25jZQ", "dGhlIHNhbXBsZSBub25jZ!==", "" }) |key| {
        try testing.expect(!key_is_valid(key));
        try testing.expectError(error.KeyInvalid, read_request(try section_of(&.{ .{ .name = names.key, .value = key }, version_line })));
    }
    try testing.expectEqual(http.Status.bad_request, status_of(error.KeyMissing));
    try testing.expectEqual(http.Status.bad_request, status_of(error.KeyRepeated));
    try testing.expectEqual(http.Status.bad_request, status_of(error.KeyInvalid));
}

test "RFC 6455 §4.2.2 item 4: no version, another version, or two versions gets 426" {
    const key_line: http.Field = .{ .name = names.key, .value = "dGhlIHNhbXBsZSBub25jZQ==" };
    try testing.expectError(error.VersionUnsupported, read_request(try section_of(&.{key_line})));
    for ([_][]const u8{ "8", "12", "14", "13, 8", "013", "" }) |other| {
        try testing.expectError(error.VersionUnsupported, read_request(try section_of(&.{ key_line, .{ .name = names.version, .value = other } })));
    }
    try testing.expectError(error.VersionUnsupported, read_request(try section_of(&.{
        key_line,
        .{ .name = names.version, .value = "13" },
        .{ .name = names.version, .value = "13" },
    })));
    try testing.expectEqual(http.Status.upgrade_required, status_of(error.VersionUnsupported));
}

test "RFC 6455 §4.1: a client takes the accept value of its own key alone" {
    const key = key_of("the sample nonce");
    try check_accept(try section_of(&.{.{ .name = "sec-websocket-accept", .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" }}), &key);
    try check_accept(try section_of(&.{.{ .name = names.accept, .value = " s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\t" }}), &key);
    try testing.expectError(error.AcceptMissing, check_accept(try section_of(&.{}), &key));
    for ([_][]const u8{ "S3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo", "", "dGhlIHNhbXBsZSBub25jZQ==" }) |other| {
        try testing.expectError(error.AcceptWrong, check_accept(try section_of(&.{.{ .name = names.accept, .value = other }}), &key));
    }
}

test "RFC 6455 §11.3.4: the subprotocols of several lines are one list, in order" {
    var offered = protocols(try section_of(&.{
        .{ .name = names.protocol, .value = "chat, superchat" },
        .{ .name = "origin", .value = "http://example.com" },
        .{ .name = "sec-websocket-protocol", .value = " ,v2.chat ,," },
        .{ .name = names.protocol, .value = "" },
    }));
    for ([_][]const u8{ "chat", "superchat", "v2.chat" }) |expected| try testing.expectEqualStrings(expected, offered.next().?);
    try testing.expectEqual(null, offered.next());
    try testing.expectEqual(null, offered.next());
    var none = protocols(try section_of(&.{}));
    try testing.expectEqual(null, none.next());
}

test "RFC 6455 §4.1: a client takes a subprotocol it offered alone, from one line" {
    const chosen: http.Field = .{ .name = names.protocol, .value = "superchat" };
    try testing.expectEqualStrings("superchat", (try response_protocol(try section_of(&.{chosen}), "chat, superchat")).?);
    try testing.expectEqual(null, try response_protocol(try section_of(&.{}), "chat"));
    try testing.expectEqual(null, try response_protocol(try section_of(&.{}), null));
    try testing.expectError(error.ProtocolUnoffered, response_protocol(try section_of(&.{chosen}), "chat"));
    try testing.expectError(error.ProtocolUnoffered, response_protocol(try section_of(&.{chosen}), null));
    // Subprotocols compare as written, and a part of an offered name is not offered.
    try testing.expectError(error.ProtocolUnoffered, response_protocol(try section_of(&.{chosen}), "SuperChat"));
    try testing.expectError(error.ProtocolUnoffered, response_protocol(try section_of(&.{.{ .name = names.protocol, .value = "chat" }}), "superchat"));
    try testing.expectError(error.ProtocolUnoffered, response_protocol(try section_of(&.{.{ .name = names.protocol, .value = "" }}), "chat"));
    try testing.expectError(error.ProtocolRepeated, response_protocol(try section_of(&.{ chosen, chosen }), "chat, superchat"));
}

/// Field lines in an array, as a program's own type may hold them: a client's `Headers` is such
/// a type, with an iterator of its own.
const ArrayLines = struct {
    fields: []const http.Field,

    const Walk = struct {
        fields: []const http.Field,
        index: usize = 0,

        fn next(walk: *Walk) ?http.Field {
            if (walk.index == walk.fields.len) return null;
            walk.index += 1;
            return walk.fields[walk.index - 1];
        }
    };

    fn iterator(lines: *const ArrayLines) Walk {
        return .{ .fields = lines.fields };
    }
};

test "decision 191: each call reads a section, its slice, and a program's own lines alike" {
    const fields = [_]http.Field{
        .{ .name = names.key, .value = "dGhlIHNhbXBsZSBub25jZQ==" },
        .{ .name = names.version, .value = "13" },
        .{ .name = names.protocol, .value = "chat" },
        .{ .name = names.accept, .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" },
    };
    const section = try section_of(&fields);
    const slice = section.slice();
    const array: ArrayLines = .{ .fields = &fields };
    const key = key_of("the sample nonce");
    inline for (.{ section, slice, &slice, array, &array }) |lines| {
        try testing.expectEqualStrings(&key, (try read_request(lines)).key);
        try check_accept(lines, &key);
        try testing.expectEqualStrings("chat", (try response_protocol(lines, "chat")).?);
        var offered = protocols(lines);
        try testing.expectEqualStrings("chat", offered.next().?);
        try testing.expectEqual(null, offered.next());
    }
    // A second key is found in a program's own lines too.
    const twice: ArrayLines = .{ .fields = &.{ fields[0], fields[0], fields[1] } };
    try testing.expectError(error.KeyRepeated, read_request(twice));
}
