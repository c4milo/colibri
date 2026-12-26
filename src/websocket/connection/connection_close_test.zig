//! The closing handshake (RFC 6455 §5.5.1 and §7), and what a failed connection does (§7.1.7).
const std = @import("std");
const testing = std.testing;
const frame = @import("../frame/frame.zig");
const connection_module = @import("connection.zig");
const support = @import("connection_test_support.zig");

const Connection = connection_module.Connection;
const Log = support.Log;

/// Space for the frames a test writes.
const space = support.frame_space;

/// An unmasked Close frame with the status 1000 and the reason "bye".
const close_normal = "\x88\x05\x03\xe8bye";

test "RFC 6455 §5.5.1: a Close frame is an event, and the connection holds its echo unsent" {
    var connection = support.init(.client);
    var log: Log = .{};
    try support.feed(&connection, close_normal, 1, &log);
    try testing.expectEqualStrings("close(1000,bye);", log.text());
    try testing.expect(connection.has_unsent_frames() and !connection.closed());

    var output: [space]u8 = undefined;
    const written = connection.write_pending(&output, support.example_key);
    // The echo holds the status code, masked by the client, and no reason.
    var expected = [_]u8{ 0x88, 0x82, 0x37, 0xfa, 0x21, 0x3d, 0x03, 0xe8 };
    frame.mask(expected[6..], support.example_key, 0);
    try testing.expectEqualSlices(u8, &expected, output[0..written]);
    try testing.expect(connection.closed() and !connection.has_unsent_frames());
    try testing.expectEqual(true, connection.transport_closed().clean);
}

test "RFC 6455 §5.5.1: a Close frame with no body is answered with one" {
    var connection = support.init(.server);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0x88, 0x80, 1, 2, 3, 4 }, 1, &log);
    try testing.expectEqualStrings("close();", log.text());
    var output: [space]u8 = undefined;
    const written = connection.write_pending(&output, null);
    try testing.expectEqualSlices(u8, &.{ 0x88, 0x00 }, output[0..written]);
    try testing.expect(connection.closed());
}

test "RFC 6455 §1.4: the bytes after the peer's Close frame are discarded" {
    var connection = support.init(.client);
    var log: Log = .{};
    const bytes = close_normal ++ "\x81\x01x\xff\xff";
    try support.feed(&connection, bytes, bytes.len, &log);
    try testing.expectEqualStrings("close(1000,bye);", log.text());
    try testing.expectEqual(@as(?Connection.Failure, null), connection.failure);
}

test "RFC 6455 §7.1.2: this side's Close frame ends its data, and the peer's answer closes" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    const written = try connection.write_close(&output, .{ .code = .normal, .reason = "bye" }, null);
    try testing.expectEqualSlices(u8, close_normal, output[0..written]);
    try testing.expect(!connection.closed());
    // RFC 6455 §5.5.1: no data frame follows a Close frame.
    try testing.expectError(error.Closing, connection.write_data(&output, "x", .{ .kind = .text }));
    try testing.expectError(error.Closing, connection.write_ping(&output, "", null));
    try testing.expectError(error.Closing, connection.write_close(&output, .{}, null));

    // The peer's data that was on its way is still read, and a Ping then gets no Pong.
    var client = support.init(.client);
    var frames: [space]u8 = undefined;
    var len = (try client.write_data(&frames, "late", .{ .kind = .text, .mask_key = support.example_key })).written;
    len += try client.write_ping(frames[len..], "p", support.example_key);
    len += try client.write_close(frames[len..], .{ .code = .normal }, support.example_key);
    var log: Log = .{};
    try support.feed(&connection, frames[0..len], 1, &log);
    try testing.expectEqualStrings("text:late;ping(p);close(1000,);", log.text());
    try testing.expect(connection.closed() and !connection.has_unsent_frames());
}

test "RFC 6455 §7.4: a Close frame carries no code that an endpoint may not send" {
    const refused = [_]u16{ 0, 999, 1005, 1006, 1015, 5000, 65535 };
    for (refused) |code| {
        var connection = support.init(.client);
        const bytes = [_]u8{ 0x88, 0x02, @intCast(code >> 8), @truncate(code) };
        try support.expect_failure(&connection, &bytes, error.CloseCodeInvalid, 1002);
        var sender = support.init(.server);
        var output: [space]u8 = undefined;
        try testing.expectError(error.CloseCodeInvalid, sender.write_close(&output, .{ .code = @enumFromInt(code) }, null));
    }
    const taken = [_]u16{ 1000, 1001, 1004, 1011, 1014, 1016, 2999, 3000, 3102, 4000, 4999 };
    for (taken) |code| {
        var connection = support.init(.client);
        var log: Log = .{};
        try support.feed(&connection, &.{ 0x88, 0x02, @intCast(code >> 8), @truncate(code) }, 1, &log);
        try testing.expect(connection.has_unsent_frames());
        // The echo carries the peer's code.
        var output: [space]u8 = undefined;
        const written = connection.write_pending(&output, support.example_key);
        frame.mask(output[6..written], support.example_key, 0);
        try testing.expectEqualSlices(u8, &.{ @intCast(code >> 8), @truncate(code) }, output[6..written]);
    }
}

test "RFC 6455 §5.5.1: a Close body of one byte, and a reason that is not UTF-8, fail" {
    var short = support.init(.client);
    try support.expect_failure(&short, &.{ 0x88, 0x01, 0x03 }, error.CloseBodyInvalid, 1002);
    var reason = support.init(.client);
    try support.expect_failure(&reason, &.{ 0x88, 0x04, 0x03, 0xe8, 0xc3, 0x28 }, error.TextInvalid, 1007);
}

test "RFC 6455 §5.5.1: the Close frame a program writes is held to the same rules" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    try testing.expectError(error.CloseCodeInvalid, connection.write_close(&output, .{ .reason = "why" }, null));
    try testing.expectError(error.ReasonInvalid, connection.write_close(&output, .{ .code = .normal, .reason = "\xc3\x28" }, null));
    const long: [124]u8 = @splat('r');
    try testing.expectError(error.PayloadTooLong, connection.write_close(&output, .{ .code = .normal, .reason = &long }, null));
    try testing.expectError(error.NoSpaceLeft, connection.write_close(output[0..3], .{ .code = .normal }, null));
    // A refused call sends nothing, so the connection still closes.
    const written = try connection.write_close(&output, .{ .code = .going_away, .reason = long[0..123] }, null);
    try testing.expectEqual(@as(usize, 127), written);
    try testing.expectEqual(false, connection.transport_closed().clean);
}

test "RFC 6455 §7.1.7: a failed connection holds one unsent Close frame and writes no data" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    _ = try connection.write_data(&output, "part", .{ .kind = .text, .last = false });
    try support.expect_failure(&connection, &.{ 0x81, 0x00 }, error.FrameUnmasked, 1002);
    try testing.expect(!connection.has_unsent_frames());
    try testing.expectError(error.Closing, connection.write_data(&output, "x", .{ .kind = .text }));
    try testing.expectError(error.Closing, connection.write_close(&output, .{}, null));
    try testing.expectEqual(false, connection.transport_closed().clean);
}

test "RFC 6455 §7.1.7: a connection that sent its Close frame holds no unsent one for a failure" {
    var connection = support.init(.client);
    var output: [space]u8 = undefined;
    _ = try connection.write_close(&output, .{ .code = .normal }, support.example_key);
    var log: Log = .{};
    try testing.expectError(error.ConnectionFailed, support.feed(&connection, &.{ 0x81, 0x80, 0, 0, 0, 0 }, 1, &log));
    try testing.expectEqual(@as(?Connection.Failure, error.FrameMasked), connection.failure);
    try testing.expect(!connection.has_unsent_frames());
}

test "a frame the output does not hold stays unsent" {
    var connection = support.init(.client);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0x89, 0x01, 'p' }, 1, &log);
    var output: [space]u8 = undefined;
    // A masked Pong of one byte takes seven bytes.
    try testing.expectEqual(@as(usize, 0), connection.write_pending(output[0..6], support.example_key));
    try testing.expect(connection.has_unsent_frames());
    try testing.expectEqual(@as(usize, 7), connection.write_pending(output[0..7], support.example_key));
    // The Pong leaves before the Close that answers the peer's.
    try support.feed(&connection, &.{ 0x89, 0x01, 'q', 0x88, 0x00 }, 1, &log);
    try testing.expectEqualStrings("ping(p);ping(q);close();", log.text());
    // RFC 6455 §5.5.1: after the peer's Close frame, the Close that answers it is all that is
    // sent, so the Pong is dropped.
    const written = connection.write_pending(&output, support.example_key);
    try testing.expectEqual(frame.Opcode.close, (try frame.read_header(output[0..written])).?.header.opcode);
    try testing.expect(connection.closed());
}

test "RFC 6455 §5.5.1: a Ping after this side's Close frame gets no Pong" {
    var connection = support.init(.client);
    var output: [space]u8 = undefined;
    _ = try connection.write_close(&output, .{ .code = .normal }, support.example_key);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0x89, 0x01, 'p' }, 1, &log);
    try testing.expectEqualStrings("ping(p);", log.text());
    try testing.expect(!connection.has_unsent_frames());
    try testing.expectEqual(@as(usize, 0), connection.write_pending(&output, support.example_key));
}

test "RFC 6455 §7.1.7: a failed connection writes the Close frame of its failure alone" {
    var connection = support.init(.client);
    var log: Log = .{};
    try testing.expectError(error.ConnectionFailed, support.feed(&connection, &.{ 0x81, 0x80, 0, 0, 0, 0 }, 1, &log));
    // The Close frame that reports the failure did not leave yet.
    try testing.expect(connection.has_unsent_frames());
    var output: [space]u8 = undefined;
    try testing.expectError(error.Closing, connection.write_data(&output, "x", .{ .kind = .text, .mask_key = support.example_key }));
    try testing.expectError(error.Closing, connection.write_ping(&output, "", support.example_key));
    try testing.expectError(error.Closing, connection.write_close(&output, .{ .code = .normal }, support.example_key));
    try testing.expect(connection.has_unsent_frames());
}

test "RFC 6455 §5.5.1: after the peer's Close frame, a Close frame is all that leaves" {
    var connection = support.init(.server);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0x88, 0x80, 1, 2, 3, 4 }, 1, &log);
    var output: [space]u8 = undefined;
    try testing.expectError(error.Closing, connection.write_data(&output, "x", .{ .kind = .text }));
    try testing.expectError(error.Closing, connection.write_pong(&output, "", null));
    // The program may write the Close frame itself, with a code of its own.
    const written = try connection.write_close(&output, .{ .code = .going_away }, null);
    try testing.expectEqualSlices(u8, &.{ 0x88, 0x02, 0x03, 0xe9 }, output[0..written]);
    try testing.expect(connection.closed() and !connection.has_unsent_frames());
}

test "RFC 6455 §7.1.4: the transport's close ends the unsent frames, the reads and the writes" {
    var connection = support.init(.server);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0x89, 0x80, 1, 2, 3, 4 }, 1, &log);
    try testing.expect(connection.has_unsent_frames());
    try testing.expectEqual(false, connection.transport_closed().clean);
    try testing.expect(!connection.has_unsent_frames());
    var output: [space]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), connection.write_pending(&output, null));
    try testing.expectError(error.Closing, connection.write_data(&output, "x", .{ .kind = .text }));
    try testing.expectError(error.Closing, connection.write_close(&output, .{}, null));
    // Bytes that were on their way are discarded.
    try support.feed(&connection, &.{ 0x81, 0x80, 1, 2, 3, 4 }, 1, &log);
    try testing.expectEqualStrings("ping();", log.text());
}
