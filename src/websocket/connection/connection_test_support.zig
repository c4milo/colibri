//! What the connection's tests share: a connection of each role, a feed that hands a
//! connection its peer's bytes in pieces, and a log of the events it returned. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("../constants.zig");
const deflate = @import("../deflate.zig");
const frame = @import("../frame/frame.zig");
const connection_module = @import("connection.zig");

const Connection = connection_module.Connection;
const Role = connection_module.Role;

/// The tests run each coder and the UTF-8 check on no CPU feature, so each host runs one path.
pub const cpu = deflate.CpuFeatures.none();

/// The payload lengths at each edge of the three forms of a header's length (RFC 6455 §5.2):
/// the 7-bit form holds 125 at most, and the 16-bit form 65,535.
pub const edge_lens = [_]usize{
    0,
    1,
    constants.protocol.length_short_max,
    constants.protocol.length_short_max + 1,
    std.math.maxInt(u16),
    std.math.maxInt(u16) + 1,
};

/// The masking key of RFC 6455 §5.7's masked examples.
pub const example_key: frame.MaskKey = "\x37\xfa\x21\x3d".*;

/// Bytes of a peer that a feed holds between two calls: a header and a control frame whole.
const held_len = 512;
/// Space for decompressed bytes of one call.
const decoded_len = 64;
/// Calls of `receive` one feed makes at most.
const steps_max = 65536;

/// The decoders the tests share: two, so a third compressed message at once finds none.
pub const pool_count = 2;
pub const TestPool = deflate.Pool(.{ .count = pool_count });
pub threadlocal var pool: TestPool align(@alignOf(TestPool)) = undefined;

pub fn init(role: Role) Connection {
    var connection: Connection = undefined;
    connection.init(.{ .role = role, .cpu_features = cpu });
    return connection;
}

/// A connection that agreed permessage-deflate, over the tests' pool, which the call starts.
pub fn init_deflate(role: Role, message_len_max: u64) Connection {
    pool.init();
    var connection: Connection = undefined;
    connection.init(.{
        .role = role,
        .message_len_max = message_len_max,
        .deflate = .{},
        .decoders = pool.storage(),
        .cpu_features = cpu,
    });
    return connection;
}

/// A connection of `role` that agreed permessage-deflate when `agreed` is set, over the tests'
/// pool, which the caller started.
pub fn connection_of(role: Role, agreed: bool, message_len_max: u64) Connection {
    var connection: Connection = undefined;
    connection.init(.{
        .role = role,
        .message_len_max = message_len_max,
        .deflate = if (agreed) .{} else null,
        .decoders = if (agreed) pool.storage() else null,
        .cpu_features = cpu,
    });
    return connection;
}

/// The unsent frame of a connection, or no byte.
pub fn unsent_frame_of(connection: *Connection, output: *[frame_space]u8) []const u8 {
    const key: ?frame.MaskKey = if (connection.role == .client) example_key else null;
    return output[0..connection.write_pending(output, key)];
}

/// The events of a connection as text: `text:<bytes>;` or `binary:<bytes>;` for a message,
/// `ping(<bytes>);`, `pong(<bytes>);`, and `close(<code>,<reason>);` or `close();`. The text is
/// the same however the feed cut the bytes.
pub const Log = struct {
    buffer: [log_len]u8 = undefined,
    len: usize = 0,

    const log_len = 4096;

    pub fn text(log: *const Log) []const u8 {
        return log.buffer[0..log.len];
    }

    fn print(log: *Log, comptime format: []const u8, arguments: anytype) void {
        const written = std.fmt.bufPrint(log.buffer[log.len..], format, arguments) catch unreachable;
        log.len += written.len;
    }

    pub fn add(log: *Log, event: Connection.Event) void {
        switch (event) {
            .message => |kind| log.print("{s}:", .{@tagName(kind)}),
            .data => |bytes| log.print("{s}", .{bytes}),
            .end => log.print(";", .{}),
            .ping => |bytes| log.print("ping({s});", .{bytes}),
            .pong => |bytes| log.print("pong({s});", .{bytes}),
            .close => |close| if (close.code) |code| {
                log.print("close({d},{s});", .{ @intFromEnum(code), close.reason });
            } else log.print("close();", .{}),
        }
    }
};

/// Hands `bytes` to the connection, `piece_len` at a time, and logs each event. Bytes that a
/// call did not consume are presented again with the next piece, as a transport's reader does.
pub fn feed(connection: *Connection, bytes: []const u8, piece_len: usize, log: *Log) Connection.Error!void {
    assert(piece_len > 0);
    var held: [held_len]u8 = undefined;
    var held_used: usize = 0;
    var offset: usize = 0;
    for (0..steps_max) |_| {
        const piece = @min(piece_len, bytes.len - offset, held.len - held_used);
        @memcpy(held[held_used..][0..piece], bytes[offset..][0..piece]);
        held_used += piece;
        offset += piece;
        held_used = try receive_all(connection, &held, held_used, log);
        if (offset == bytes.len) return;
    }
    unreachable;
}

/// Calls `receive` until it neither consumes a byte nor returns an event. Returns the bytes
/// that stay held.
fn receive_all(connection: *Connection, held: []u8, held_used: usize, log: *Log) Connection.Error!usize {
    var used = held_used;
    var decoded: [decoded_len]u8 = undefined;
    for (0..steps_max) |_| {
        const received = try connection.receive(held[0..used], &decoded);
        if (received.event) |event| log.add(event);
        @memmove(held[0 .. used - received.consumed], held[received.consumed..used]);
        used -= received.consumed;
        if (received.consumed == 0 and received.event == null) return used;
    }
    unreachable;
}

/// Feeds `bytes` whole, and then a byte at a time to a second connection of the same options,
/// and requires both to log `expected`.
pub fn expect_events(first: *Connection, second: *Connection, bytes: []const u8, expected: []const u8) !void {
    var whole: Log = .{};
    try feed(first, bytes, bytes.len + 1, &whole);
    try std.testing.expectEqualStrings(expected, whole.text());
    var cut: Log = .{};
    try feed(second, bytes, 1, &cut);
    try std.testing.expectEqualStrings(expected, cut.text());
}

/// Feeds `bytes`, and requires the connection to fail with `failure` and to hold the Close frame
/// with `code` unsent.
pub fn expect_failure(connection: *Connection, bytes: []const u8, failure: Connection.Failure, code: u16) !void {
    var log: Log = .{};
    try std.testing.expectError(error.ConnectionFailed, feed(connection, bytes, bytes.len + 1, &log));
    try std.testing.expectEqual(@as(?Connection.Failure, failure), connection.failure);
    try std.testing.expect(connection.has_unsent_frames());
    var output: [frame_space]u8 = undefined;
    const key: ?frame.MaskKey = if (connection.role == .client) example_key else null;
    const written = connection.write_pending(&output, key);
    const read = (try frame.read_header(output[0..written])).?;
    try std.testing.expectEqual(frame.Opcode.close, read.header.opcode);
    const body = output[read.len..written];
    if (read.header.mask_key) |mask_key| frame.mask(body, mask_key, 0);
    var reader = core.Reader.init(body);
    try std.testing.expectEqual(code, try reader.take_int_big(u16));
    // The failed connection reads nothing more.
    try std.testing.expectError(error.ConnectionFailed, feed(connection, "", 1, &log));
}

/// Space for one control frame.
pub const frame_space = 256;
