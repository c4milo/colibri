//! What a reader's events must be, in the order its peer wrote them: the records of the
//! websocket hostile check (`websocket_hostile_check.zig`).
//!
//! A writer adds a record for each thing it wrote: a message's start, the bytes of the message,
//! its end, and each control frame. A reader's event takes the bytes of its record off the
//! start and compares them. A message's bytes hold no `tag_end`, so an `end` event that comes
//! early or late takes another byte than the tag.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const websocket = @import("websocket");

const limits = sim.constants.websocket_hostile;
const Connection = websocket.Connection;

/// The first byte of each record. A control frame's payload follows its length in one byte.
const tag_text: u8 = 0xf8;
const tag_binary: u8 = 0xf9;
const tag_ping: u8 = 0xfa;
const tag_pong: u8 = 0xfb;
const tag_close: u8 = 0xfc;
/// The byte that ends a message. No byte of a message's pattern is this one.
pub const tag_end: u8 = 0xff;

pub const Expected = struct {
    /// A ring: `len` bytes from `first`.
    bytes: [limits.expected_len]u8,
    first: usize,
    len: usize,

    pub fn reset(expected: *Expected) void {
        expected.first = 0;
        expected.len = 0;
    }

    /// The bytes the ring has space for.
    pub fn space(expected: *const Expected) usize {
        return expected.bytes.len - expected.len;
    }

    /// Takes the records back that were added since the ring held `len` bytes.
    pub fn truncate(expected: *Expected, len: usize) void {
        assert(len <= expected.len);
        expected.len = len;
    }

    fn push(expected: *Expected, bytes: []const u8) void {
        assert(bytes.len <= expected.space());
        const start = (expected.first + expected.len) % expected.bytes.len;
        const head_len = @min(bytes.len, expected.bytes.len - start);
        @memcpy(expected.bytes[start..][0..head_len], bytes[0..head_len]);
        @memcpy(expected.bytes[0 .. bytes.len - head_len], bytes[head_len..]);
        expected.len += bytes.len;
    }

    /// Takes `bytes.len` bytes off the start, and returns whether they are `bytes`.
    fn take(expected: *Expected, bytes: []const u8) bool {
        if (bytes.len > expected.len) return false;
        const head_len = @min(bytes.len, expected.bytes.len - expected.first);
        const head_equal = std.mem.eql(u8, expected.bytes[expected.first..][0..head_len], bytes[0..head_len]);
        const tail_equal = std.mem.eql(u8, expected.bytes[0 .. bytes.len - head_len], bytes[head_len..]);
        expected.first = (expected.first + bytes.len) % expected.bytes.len;
        expected.len -= bytes.len;
        return head_equal and tail_equal;
    }

    /// A message of `kind` starts.
    pub fn message(expected: *Expected, kind: websocket.Kind) void {
        expected.push(&.{kind_tag(kind)});
    }

    /// Bytes of the message.
    pub fn data(expected: *Expected, bytes: []const u8) void {
        expected.push(bytes);
    }

    /// The message ends.
    pub fn end(expected: *Expected) void {
        expected.push(&.{tag_end});
    }

    pub fn ping(expected: *Expected, payload: []const u8) void {
        expected.control(tag_ping, payload);
    }

    pub fn pong(expected: *Expected, payload: []const u8) void {
        expected.control(tag_pong, payload);
    }

    /// A Close frame with `body`: nothing, or a status code and a reason (RFC 6455 §5.5.1).
    pub fn close(expected: *Expected, body: []const u8) void {
        expected.control(tag_close, body);
    }

    fn control(expected: *Expected, tag: u8, payload: []const u8) void {
        expected.push(&.{ tag, @intCast(payload.len) });
        expected.push(payload);
    }

    fn takes_control(expected: *Expected, tag: u8, payload: []const u8) bool {
        if (payload.len > std.math.maxInt(u8)) return false;
        const head_equal = expected.take(&.{ tag, @intCast(payload.len) });
        return expected.take(payload) and head_equal;
    }

    /// Takes the record of `event` off the start, and returns whether the event is that record.
    pub fn takes(expected: *Expected, event: Connection.Event) bool {
        return switch (event) {
            .message => |kind| expected.take(&.{kind_tag(kind)}),
            .data => |bytes| expected.take(bytes),
            .end => expected.take(&.{tag_end}),
            .ping => |payload| expected.takes_control(tag_ping, payload),
            .pong => |payload| expected.takes_control(tag_pong, payload),
            .close => |closing| expected.takes_close(closing),
        };
    }

    fn takes_close(expected: *Expected, closing: websocket.Close) bool {
        const code = closing.code orelse return expected.takes_control(tag_close, "");
        var body: [websocket.constants.protocol.control_payload_len_max]u8 = undefined;
        if (closing.reason.len > body.len - @sizeOf(u16)) return false;
        std.mem.writeInt(u16, body[0..@sizeOf(u16)], @intFromEnum(code), .big);
        @memcpy(body[@sizeOf(u16)..][0..closing.reason.len], closing.reason);
        return expected.takes_control(tag_close, body[0 .. @sizeOf(u16) + closing.reason.len]);
    }
};

fn kind_tag(kind: websocket.Kind) u8 {
    return switch (kind) {
        .text => tag_text,
        .binary => tag_binary,
    };
}

const testing = std.testing;

/// The ring the tests write into, placed outside any stack frame.
var test_expected: Expected align(@alignOf(Expected)) = undefined;

test "websocket hostile check: a reader's events take the records its peer added, in order" {
    const expected = &test_expected;
    expected.reset();
    expected.message(.text);
    expected.data("Hel");
    expected.ping("p");
    expected.data("lo");
    expected.end();
    expected.close("\x03\xe8bye");
    try testing.expect(expected.takes(.{ .message = .text }));
    try testing.expect(expected.takes(.{ .data = "H" }));
    try testing.expect(expected.takes(.{ .data = "el" }));
    try testing.expect(expected.takes(.{ .ping = "p" }));
    try testing.expect(expected.takes(.{ .data = "lo" }));
    try testing.expect(expected.takes(.end));
    try testing.expect(expected.takes(.{ .close = .{ .code = .normal, .reason = "bye" } }));
    try testing.expectEqual(@as(usize, 0), expected.len);
    // An event with no record, and each event that is not its record, differ.
    try testing.expect(!expected.takes(.end));
    expected.message(.binary);
    try testing.expect(!expected.takes(.{ .message = .text }));
    expected.data("ab");
    try testing.expect(!expected.takes(.end));
    try testing.expect(!expected.takes(.{ .data = "bb" }));
    expected.pong("x");
    try testing.expect(!expected.takes(.{ .ping = "x" }));
    expected.close("");
    try testing.expect(!expected.takes(.{ .close = .{ .code = .normal } }));
}

test "websocket hostile check: the records go around the end of the ring, and a unit's go back" {
    const expected = &test_expected;
    expected.reset();
    expected.first = expected.bytes.len - 2;
    expected.message(.binary);
    expected.data("abcd");
    const kept = expected.len;
    expected.end();
    expected.ping("gone");
    expected.truncate(kept);
    try testing.expect(expected.takes(.{ .message = .binary }));
    try testing.expect(expected.takes(.{ .data = "abcd" }));
    try testing.expectEqual(@as(usize, 0), expected.len);
    try testing.expectEqual(expected.bytes.len, expected.space());
}
