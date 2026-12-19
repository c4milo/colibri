//! The negotiation of permessage-deflate (RFC 7692 §5 and §7.1) in Sec-WebSocket-Extensions
//! (RFC 6455 §9.1).
//!
//! colibri runs the extension one way (decision 191 ruling 3): each side starts each message
//! with an empty window. So a server's response always names `server_no_context_takeover` and
//! `client_no_context_takeover`, and a client's offer names both. stdx's encoder holds a window
//! of 32,768 bytes and no smaller one, so a server declines an offer that asks its window under
//! that, and a client offers no `client_max_window_bits`.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const http = @import("http");
const constants = @import("constants.zig");
const handshake = @import("handshake.zig");

const protocol = constants.protocol;
const limits = constants.limits;

/// The extension's registered name (RFC 7692 §7).
pub const name = "permessage-deflate";

const server_no_context_takeover = "server_no_context_takeover";
const client_no_context_takeover = "client_no_context_takeover";
const server_max_window_bits = "server_max_window_bits";
const client_max_window_bits = "client_max_window_bits";

/// The value of the Sec-WebSocket-Extensions a client sends to offer the extension.
pub const offer = name ++ "; " ++ client_no_context_takeover ++ "; " ++ server_no_context_takeover;

/// The most bytes of a server's response value.
pub const response_len_max = (name ++ "; " ++ server_no_context_takeover ++ "; " ++ client_no_context_takeover ++ "; " ++ server_max_window_bits ++ "=15").len;

/// The space and the tab around a member of a list or a parameter (RFC 9110 §5.6.1).
const padding = " \t";

/// What both sides agreed. Each side compresses each message from an empty window.
pub const Agreed = struct {
    /// The base-2 logarithm of the window that the peer's compressor uses at most, which bounds
    /// the distances this side's decoder takes (RFC 7692 §7.2.2).
    peer_window_bits: u4 = protocol.window_bits_max,
    /// A server alone: the offer named `server_max_window_bits`, so the response names it too.
    echo_server_window_bits: bool = false,
};

/// The parameters of one extension element.
const Parameters = struct {
    server_no_context_takeover: bool = false,
    client_no_context_takeover: bool = false,
    server_max_window_bits: ?u4 = null,
    /// Present, with a value or with none.
    client_max_window_bits: bool = false,
};

const Parameter = enum { server_no_context_takeover, client_no_context_takeover, server_max_window_bits, client_max_window_bits };

/// Reads the parameters after an element's name, or null when one of them is not defined, is
/// there twice, or has an invalid value (RFC 7692 §7: each is a reason to decline an offer, and
/// to fail a response). `text` is null for an element with a name alone.
fn read_parameters(text: ?[]const u8) ?Parameters {
    var parameters: Parameters = .{};
    var seen: [std.meta.fields(Parameter).len]bool = @splat(false);
    var parts = std.mem.splitScalar(u8, text orelse return parameters, ';');
    // Bounded: an element holds `extension_parameters_max` parameters at most.
    for (0..limits.extension_parameters_max + 1) |_| {
        const part = std.mem.trim(u8, parts.next() orelse return parameters, padding);
        const equals = std.mem.indexOfScalar(u8, part, '=');
        const parameter = std.meta.stringToEnum(Parameter, part[0 .. equals orelse part.len]) orelse return null;
        if (seen[@intFromEnum(parameter)]) return null;
        seen[@intFromEnum(parameter)] = true;
        const value: ?[]const u8 = if (equals) |at| unquoted(part[at + 1 ..]) else null;
        if (!set_parameter(&parameters, parameter, value)) return null;
    }
    return null;
}

/// A parameter's value without the quotes of RFC 6455 §9.1's quoted-string form, whose content
/// is a token.
fn unquoted(value: []const u8) []const u8 {
    const quoted = value.len >= "\"\"".len and value[0] == '"' and value[value.len - 1] == '"';
    return if (quoted) value[1 .. value.len - 1] else value;
}

/// Sets one parameter. False when its value is invalid.
fn set_parameter(parameters: *Parameters, parameter: Parameter, value: ?[]const u8) bool {
    switch (parameter) {
        // RFC 7692 §7.1.1.1 and §7.1.1.2: the two context takeover parameters have no value.
        .server_no_context_takeover => {
            if (value != null) return false;
            parameters.server_no_context_takeover = true;
        },
        .client_no_context_takeover => {
            if (value != null) return false;
            parameters.client_no_context_takeover = true;
        },
        // RFC 7692 §7.1.2.1: the parameter has a value, a decimal integer from 8 to 15.
        .server_max_window_bits => parameters.server_max_window_bits = window_bits(value orelse return false) orelse return false,
        // RFC 7692 §7.1.2.2: the parameter has no value, or one from 8 to 15.
        .client_max_window_bits => {
            if (value) |bits| _ = window_bits(bits) orelse return false;
            parameters.client_max_window_bits = true;
        },
    }
    return true;
}

/// The base of a window's size in an offer (RFC 7692 §7.1.2.1).
const decimal = 10;

/// RFC 7692 §7.1.2.1: a decimal integer without leading zeroes, from 8 to 15.
fn window_bits(text: []const u8) ?u4 {
    if (text.len == 0 or text.len > "15".len or text[0] == '0') return null;
    const value = std.fmt.parseInt(u8, text, decimal) catch return null;
    if (value < protocol.window_bits_min or value > protocol.window_bits_max) return null;
    return @intCast(value);
}

/// One element of Sec-WebSocket-Extensions: an extension's name, and its parameters as text.
const Element = struct { name: []const u8, parameters: ?[]const u8 };

/// Walks the elements of each Sec-WebSocket-Extensions line (RFC 6455 §9.1). `Lines` is the
/// type of the lines, as `handshake.zig` describes it.
fn Elements(comptime Lines: type) type {
    return struct {
        members: handshake.Members(Lines),

        fn init(lines: Lines) @This() {
            return .{ .members = .{ .lines = lines.iterator(), .name = handshake.names.extensions } };
        }

        fn next(elements: *@This()) ?Element {
            const member = elements.members.next() orelse return null;
            const name_end = std.mem.indexOfScalar(u8, member, ';') orelse member.len;
            return .{
                .name = std.mem.trim(u8, member[0..name_end], padding),
                .parameters = if (name_end == member.len) null else member[name_end + 1 ..],
            };
        }
    };
}

/// A server's reading of a request: the first offer of the extension that colibri takes, in the
/// client's order of preference (RFC 7692 §5), or null when it takes none. A server ignores each
/// other extension, which declines it (RFC 6455 §9.1).
pub fn accept(lines: anytype) ?Agreed {
    var elements = Elements(@TypeOf(lines)).init(lines);
    // Bounded: a request offers `extensions_max` elements at most.
    for (0..limits.extensions_max) |_| {
        const element = elements.next() orelse return null;
        if (!std.ascii.eqlIgnoreCase(element.name, name)) continue;
        // RFC 7692 §7: a server MUST decline an offer with a parameter that is not defined, that
        // has an invalid value, or that is there twice.
        const parameters = read_parameters(element.parameters) orelse continue;
        // RFC 7692 §7.1.2.1: a server declines an offer with `server_max_window_bits` if it does
        // not support it. stdx's encoder holds a window of 2^15 bytes and no smaller one.
        if (parameters.server_max_window_bits) |bits| {
            if (bits < protocol.window_bits_max) continue;
        }
        return .{ .echo_server_window_bits = parameters.server_max_window_bits != null };
    }
    return null;
}

/// Writes the Sec-WebSocket-Extensions value of a server's 101 that accepts the offer `agreed`
/// came from.
pub fn write_response(agreed: Agreed, buffer: []u8) error{NoSpaceLeft}![]const u8 {
    // RFC 7692 §7.1.1.1 and §7.1.1.2: a server MAY include each context takeover parameter in
    // its response, whether the offer named it or not. colibri names both (decision 191).
    const fixed = name ++ "; " ++ server_no_context_takeover ++ "; " ++ client_no_context_takeover;
    // RFC 7692 §7.1.2.1: a server accepts `server_max_window_bits` by naming it in its
    // response, with the same value or a smaller one.
    const echo = "; " ++ server_max_window_bits ++ "=15";
    const text: []const u8 = if (agreed.echo_server_window_bits) fixed ++ echo else fixed;
    if (text.len > buffer.len) return error.NoSpaceLeft;
    @memcpy(buffer[0..text.len], text);
    return buffer[0..text.len];
}

/// Why a client fails the connection at the extensions of a server's 101.
pub const ResponseError = error{
    /// An extension that the client did not offer (RFC 6455 §9.1, RFC 7692 §5).
    ExtensionUnoffered,
    /// The extension twice, so two elements would use RSV1 (RFC 7692 §5).
    ExtensionRepeated,
    /// A parameter that is not defined for a response, that is there twice, or whose value is
    /// invalid (RFC 7692 §7).
    ExtensionParameterInvalid,
    /// A configuration that colibri does not run (RFC 7692 §7).
    ExtensionUnsupported,
};

/// A client's reading of a 101: what the server accepted, or null when it accepted no
/// extension. `offered` says whether the client sent `offer`.
pub fn read_response(lines: anytype, offered: bool) ResponseError!?Agreed {
    var elements = Elements(@TypeOf(lines)).init(lines);
    var agreed: ?Agreed = null;
    // Bounded: a response of more elements than `extensions_max` holds one that the client did
    // not offer, or the extension twice.
    for (0..limits.extensions_max) |_| {
        const element = elements.next() orelse return agreed;
        // RFC 6455 §9.1 and RFC 7692 §5: a response that accepts an extension that the client
        // did not offer fails the connection.
        if (!offered or !std.ascii.eqlIgnoreCase(element.name, name)) return error.ExtensionUnoffered;
        // RFC 7692 §5: two elements that both use RSV1 fail the connection.
        if (agreed != null) return error.ExtensionRepeated;
        agreed = try agreed_of_response(element.parameters);
    }
    // RFC 7692 §5: a response accepts the extension once, so one that holds more elements than
    // `extensions_max` names it twice or names another.
    return error.ExtensionRepeated;
}

fn agreed_of_response(text: ?[]const u8) ResponseError!Agreed {
    // RFC 7692 §7: a response with a parameter that is not defined, that is there twice, or
    // that has an invalid value fails the connection.
    const parameters = read_parameters(text) orelse return error.ExtensionParameterInvalid;
    // RFC 7692 §7.1.2.2: a response to an offer without `client_max_window_bits` MUST NOT
    // include it, and colibri's offer names none.
    if (parameters.client_max_window_bits) return error.ExtensionParameterInvalid;
    // RFC 7692 §7.1.1.1: a server accepts an offer that names `server_no_context_takeover` by
    // naming it in its response. Without it the server may take its window over, which colibri
    // does not decode (RFC 7692 §7: the client does not support the configuration).
    if (!parameters.server_no_context_takeover) return error.ExtensionUnsupported;
    return .{ .peer_window_bits = parameters.server_max_window_bits orelse protocol.window_bits_max };
}

const testing = std.testing;

/// The section the tests fill, placed outside any stack frame.
threadlocal var test_section: http.FieldSection align(@alignOf(http.FieldSection)) = undefined;

fn section_of(values: []const []const u8) !*const http.FieldSection {
    test_section.init();
    for (values) |value| try test_section.append(handshake.names.extensions, value);
    return &test_section;
}

test "RFC 7692 §7.1.3: a server takes the simplest offer, and names both context takeover parameters" {
    const agreed = accept(try section_of(&.{"permessage-deflate"})).?;
    try testing.expectEqual(Agreed{}, agreed);
    var buffer: [response_len_max]u8 = undefined;
    try testing.expectEqualStrings("permessage-deflate; server_no_context_takeover; client_no_context_takeover", try write_response(agreed, &buffer));
    // The offer colibri's client sends, a browser's offer, and each parameter that asks nothing
    // of the server's window.
    for ([_][]const u8{ offer, "permessage-deflate; client_max_window_bits", "PerMessage-Deflate ;client_max_window_bits=10; server_no_context_takeover", "permessage-deflate; client_max_window_bits=\"15\"" }) |value| {
        try testing.expectEqual(Agreed{}, accept(try section_of(&.{value})).?);
    }
    try testing.expectEqual(null, accept(try section_of(&.{})));
    try testing.expectEqual(null, accept(try section_of(&.{ "", " , " })));
}

test "RFC 7692 §7.1.2.1: a server takes server_max_window_bits at 15 alone, and names it back" {
    const agreed = accept(try section_of(&.{"permessage-deflate; server_max_window_bits=15"})).?;
    try testing.expect(agreed.echo_server_window_bits);
    var buffer: [response_len_max]u8 = undefined;
    const text = try write_response(agreed, &buffer);
    try testing.expectEqualStrings("permessage-deflate; server_no_context_takeover; client_no_context_takeover; server_max_window_bits=15", text);
    try testing.expectEqual(response_len_max, text.len);
    try testing.expectError(error.NoSpaceLeft, write_response(agreed, buffer[0 .. response_len_max - 1]));
    for ([_][]const u8{ "8", "10", "14" }) |bits| {
        var value: [64]u8 = undefined;
        try testing.expectEqual(null, accept(try section_of(&.{try std.fmt.bufPrint(&value, "permessage-deflate; server_max_window_bits={s}", .{bits})})));
    }
}

test "RFC 7692 §5: a server takes the first offer it supports, in the client's order" {
    // RFC 7692 §7.1.3's offer with a fallback: the first element asks a window of 2^10.
    const agreed = accept(try section_of(&.{"permessage-deflate; client_max_window_bits; server_max_window_bits=10, permessage-deflate; client_max_window_bits"})).?;
    try testing.expect(!agreed.echo_server_window_bits);
    // Another extension is ignored, and the offer may come in a later line.
    try testing.expect(accept(try section_of(&.{ "x-webkit-deflate-frame, foo; bar=1", "permessage-deflate" })) != null);
    try testing.expectEqual(null, accept(try section_of(&.{"x-webkit-deflate-frame"})));
}

test "RFC 7692 §7: a server declines an offer with an unknown, repeated or invalid parameter" {
    for ([_][]const u8{
        "permessage-deflate; foo",
        "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
        "permessage-deflate; server_no_context_takeover=1",
        "permessage-deflate; client_no_context_takeover=true",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=7",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; server_max_window_bits=015",
        "permessage-deflate; server_max_window_bits=1x",
        "permessage-deflate; client_max_window_bits=7",
        "permessage-deflate; client_max_window_bits=",
        "permessage-deflate; client_max_window_bits; client_max_window_bits=15",
        "permessage-deflate;",
    }) |value| try testing.expectEqual(null, accept(try section_of(&.{value})));
}

test "RFC 7692 §7.1.1: a client takes a response that names server_no_context_takeover" {
    try testing.expectEqual(null, try read_response(try section_of(&.{}), true));
    try testing.expectEqual(null, try read_response(try section_of(&.{}), false));
    try testing.expectEqual(Agreed{}, (try read_response(try section_of(&.{"permessage-deflate; server_no_context_takeover"}), true)).?);
    try testing.expectEqual(Agreed{}, (try read_response(try section_of(&.{"permessage-deflate; client_no_context_takeover; server_no_context_takeover"}), true)).?);
    // RFC 7692 §7.1.2.1: a server MAY name its window whether the offer did or not.
    const smaller = (try read_response(try section_of(&.{"permessage-deflate; server_no_context_takeover; server_max_window_bits=9"}), true)).?;
    try testing.expectEqual(@as(u4, 9), smaller.peer_window_bits);
}

test "RFC 7692 §5 and §7: a client fails each response it did not ask for or does not run" {
    try testing.expectError(error.ExtensionUnoffered, read_response(try section_of(&.{"permessage-deflate; server_no_context_takeover"}), false));
    try testing.expectError(error.ExtensionUnoffered, read_response(try section_of(&.{"x-webkit-deflate-frame"}), true));
    try testing.expectError(error.ExtensionRepeated, read_response(try section_of(&.{"permessage-deflate; server_no_context_takeover, permessage-deflate; server_no_context_takeover"}), true));
    try testing.expectError(error.ExtensionUnsupported, read_response(try section_of(&.{"permessage-deflate"}), true));
    try testing.expectError(error.ExtensionUnsupported, read_response(try section_of(&.{"permessage-deflate; client_no_context_takeover"}), true));
    for ([_][]const u8{
        "permessage-deflate; server_no_context_takeover; client_max_window_bits=15",
        "permessage-deflate; server_no_context_takeover; client_max_window_bits",
        "permessage-deflate; server_no_context_takeover; foo",
        "permessage-deflate; server_no_context_takeover; server_max_window_bits=7",
        "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
    }) |value| try testing.expectError(error.ExtensionParameterInvalid, read_response(try section_of(&.{value}), true));
}
