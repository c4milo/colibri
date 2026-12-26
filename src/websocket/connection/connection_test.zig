//! The data frames a connection reads and writes (RFC 6455 §5), over §5.7's examples.
const std = @import("std");
const testing = std.testing;
const frame = @import("../frame/frame.zig");
const connection_module = @import("connection.zig");
const support = @import("connection_test_support.zig");

const Connection = connection_module.Connection;
const Log = support.Log;

/// RFC 6455 §5.7: a single-frame unmasked text message that holds "Hello".
const hello_unmasked = "\x81\x05\x48\x65\x6c\x6c\x6f";
/// RFC 6455 §5.7: a single-frame masked text message that holds "Hello".
const hello_masked = "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";
/// RFC 6455 §5.7: a fragmented unmasked text message, "Hel" and then "lo".
const hello_fragments = "\x01\x03\x48\x65\x6c\x80\x02\x6c\x6f";
/// RFC 6455 §5.7: an unmasked Ping that holds "Hello".
const ping_unmasked = "\x89\x05\x48\x65\x6c\x6c\x6f";
/// RFC 6455 §5.7: the masked Pong that answers it.
const pong_masked = "\x8a\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";

/// Space for the frames a test writes.
const space = 512;
/// The space for decompressed bytes of a connection that reads no compressed message.
var no_space: [0]u8 = .{};

test "RFC 6455 §5.7: a client reads the unmasked text message" {
    var first = support.init(.client);
    var second = support.init(.client);
    try support.expect_events(&first, &second, hello_unmasked, "text:Hello;");
}

test "RFC 6455 §5.7: a server reads the masked text message" {
    var first = support.init(.server);
    var second = support.init(.server);
    try support.expect_events(&first, &second, hello_masked, "text:Hello;");
}

test "RFC 6455 §5.7: a client reads the fragmented text message" {
    var first = support.init(.client);
    var second = support.init(.client);
    try support.expect_events(&first, &second, hello_fragments, "text:Hello;");
}

test "RFC 6455 §5.4: a control frame between the fragments of a message is read in its place" {
    var first = support.init(.client);
    var second = support.init(.client);
    const bytes = hello_fragments[0..5] ++ ping_unmasked ++ hello_fragments[5..];
    try support.expect_events(&first, &second, bytes, "text:Helping(Hello);lo;");
    try testing.expect(first.has_unsent_frames());
}

test "RFC 6455 §5.5.3: the Pong carries the Ping's payload, masked by a client" {
    var connection = support.init(.client);
    var log: Log = .{};
    try support.feed(&connection, ping_unmasked, 1, &log);
    try testing.expectEqualStrings("ping(Hello);", log.text());
    var output: [space]u8 = undefined;
    const written = connection.write_pending(&output, support.example_key);
    try testing.expectEqualSlices(u8, pong_masked, output[0..written]);
    try testing.expect(!connection.has_unsent_frames());
    try testing.expectEqual(@as(usize, 0), connection.write_pending(&output, support.example_key));
}

test "RFC 6455 §5.5.3: a Pong answers the most recent Ping alone" {
    var connection = support.init(.server);
    var log: Log = .{};
    var frames: [space]u8 = undefined;
    var client = support.init(.client);
    var len = try client.write_ping(&frames, "one", support.example_key);
    len += try client.write_ping(frames[len..], "two", support.example_key);
    try support.feed(&connection, frames[0..len], len, &log);
    try testing.expectEqualStrings("ping(one);ping(two);", log.text());
    var output: [space]u8 = undefined;
    const written = connection.write_pending(&output, null);
    try testing.expectEqualSlices(u8, &.{ 0x8a, 0x03, 't', 'w', 'o' }, output[0..written]);
    try testing.expect(!connection.has_unsent_frames());
}

test "RFC 6455 §5.5.3: an unsolicited Pong is an event and asks for no frame" {
    var connection = support.init(.server);
    var log: Log = .{};
    try support.feed(&connection, pong_masked, 1, &log);
    try testing.expectEqualStrings("pong(Hello);", log.text());
    try testing.expect(!connection.has_unsent_frames());
}

test "RFC 6455 §5.1: a server fails an unmasked frame, and a client a masked one" {
    var server = support.init(.server);
    try support.expect_failure(&server, hello_unmasked, error.FrameUnmasked, 1002);
    var client = support.init(.client);
    try support.expect_failure(&client, hello_masked, error.FrameMasked, 1002);
}

test "RFC 6455 §5.2: a reserved bit with no extension fails the connection" {
    for ([_]u8{ 0xc1, 0xa1, 0x91 }) |first_byte| {
        var connection = support.init(.client);
        try support.expect_failure(&connection, &.{ first_byte, 0x00 }, error.ReservedBitSet, 1002);
    }
}

test "RFC 6455 §5.2: an opcode that the RFC reserves fails the connection" {
    var connection = support.init(.client);
    try support.expect_failure(&connection, &.{ 0x83, 0x00 }, error.OpcodeUnknown, 1002);
}

test "RFC 6455 §5.4: a continuation frame with no message fails the connection" {
    var connection = support.init(.client);
    try support.expect_failure(&connection, &.{ 0x80, 0x00 }, error.ContinuationUnexpected, 1002);
}

test "RFC 6455 §5.4: a new message inside a fragmented one fails the connection" {
    var connection = support.init(.client);
    const bytes = hello_fragments[0..5] ++ hello_unmasked;
    try support.expect_failure(&connection, bytes, error.MessageInterleaved, 1002);
}

test "RFC 6455 §5.5: a fragmented control frame and a long one fail the connection" {
    var fragmented = support.init(.client);
    try support.expect_failure(&fragmented, &.{ 0x09, 0x00 }, error.ControlFragmented, 1002);
    var long = support.init(.client);
    try support.expect_failure(&long, &.{ 0x89, 0x7e, 0x00, 0x7e }, error.ControlTooLong, 1002);
}

test "RFC 6455 §5.6 and §8.1: text that is not UTF-8 fails the connection with 1007" {
    var connection = support.init(.client);
    try support.expect_failure(&connection, &.{ 0x81, 0x02, 0xc3, 0x28 }, error.TextInvalid, 1007);
    // A binary message holds the same bytes.
    var binary = support.init(.client);
    var log: Log = .{};
    try support.feed(&binary, &.{ 0x82, 0x02, 0xc3, 0x28 }, 1, &log);
    try testing.expectEqualStrings("binary:\xc3\x28;", log.text());
}

test "RFC 6455 §5.6: a character that two frames cut is one character of the message" {
    // U+00E9 is 0xc3 0xa9, and U+20AC is 0xe2 0x82 0xac.
    const bytes = [_]u8{ 0x01, 0x02, 'a', 0xc3, 0x00, 0x02, 0xa9, 0xe2, 0x80, 0x02, 0x82, 0xac };
    var first = support.init(.client);
    var second = support.init(.client);
    try support.expect_events(&first, &second, &bytes, "text:a\u{e9}\u{20ac};");
}

test "RFC 6455 §5.6: a text message that ends inside a character fails the connection" {
    var connection = support.init(.client);
    try support.expect_failure(&connection, &.{ 0x01, 0x01, 0xc3, 0x80, 0x00 }, error.TextInvalid, 1007);
    var whole = support.init(.client);
    try support.expect_failure(&whole, &.{ 0x81, 0x01, 0xe2 }, error.TextInvalid, 1007);
}

test "RFC 6455 §10.4: a message past the limit fails the connection with 1009" {
    const message_len_max = 5;
    var at: Connection = undefined;
    at.init(.{ .role = .client, .message_len_max = message_len_max, .cpu_features = support.cpu });
    var log: Log = .{};
    try support.feed(&at, hello_unmasked, 1, &log);
    try testing.expectEqualStrings("text:Hello;", log.text());
    // The same limit holds for the next message, whose count starts again.
    try support.feed(&at, hello_fragments, 1, &log);
    try testing.expectEqualStrings("text:Hello;text:Hello;", log.text());

    var past: Connection = undefined;
    past.init(.{ .role = .client, .message_len_max = message_len_max, .cpu_features = support.cpu });
    try support.expect_failure(&past, &.{ 0x82, 0x06 }, error.MessageTooBig, 1009);
    // The fragments of one message count together.
    var fragments: Connection = undefined;
    fragments.init(.{ .role = .client, .message_len_max = message_len_max, .cpu_features = support.cpu });
    try support.expect_failure(&fragments, &.{ 0x02, 0x03, 1, 2, 3, 0x80, 0x03 }, error.MessageTooBig, 1009);
}

test "RFC 6455 §5.2: a message of no bytes, whole and in fragments" {
    var first = support.init(.client);
    var second = support.init(.client);
    try support.expect_events(&first, &second, &.{ 0x81, 0x00, 0x02, 0x00, 0x00, 0x00, 0x80, 0x00 }, "text:;binary:;");
}

test "RFC 6455 §5.7: each role writes the example's frame" {
    var output: [space]u8 = undefined;
    var server = support.init(.server);
    var sent = try server.write_data(&output, "Hello", .{ .kind = .text });
    try testing.expectEqualSlices(u8, hello_unmasked, output[0..sent.written]);
    try testing.expect(sent.ended and sent.consumed == "Hello".len);

    var client = support.init(.client);
    sent = try client.write_data(&output, "Hello", .{ .kind = .text, .mask_key = support.example_key });
    try testing.expectEqualSlices(u8, hello_masked, output[0..sent.written]);

    // The fragments: the first call names that more follows.
    sent = try server.write_data(&output, "Hel", .{ .kind = .text, .last = false });
    try testing.expect(!sent.ended);
    const first_len = sent.written;
    sent = try server.write_data(output[first_len..], "lo", .{ .kind = .text });
    try testing.expectEqualSlices(u8, hello_fragments, output[0 .. first_len + sent.written]);
}

test "RFC 6455 §5.4: a payload that the output does not hold leaves in fragments" {
    const text = "a message that is longer than the space of one frame";
    for ([_]connection_module.Role{ .client, .server }) |role| {
        var sender = support.init(role);
        var receiver = support.init(if (role == .client) .server else .client);
        const key: ?frame.MaskKey = if (role == .client) support.example_key else null;
        var log: Log = .{};
        var offset: usize = 0;
        var frames: usize = 0;
        for (0..text.len + 1) |_| {
            var output: [16]u8 = undefined;
            const sent = try sender.write_data(&output, text[offset..], .{ .kind = .binary, .mask_key = key });
            offset += sent.consumed;
            frames += 1;
            try support.feed(&receiver, output[0..sent.written], 3, &log);
            if (sent.ended) break;
        }
        try testing.expectEqual(text.len, offset);
        try testing.expect(frames > 1);
        try testing.expectEqualStrings("binary:" ++ text ++ ";", log.text());
    }
}

test "RFC 6455 §5.2: a frame that fills the space takes the header of its own length" {
    const payload: [1000]u8 = @splat('x');
    // Each case: the role, the space, the payload bytes the frame takes, and the frame's bytes.
    const Case = struct { role: connection_module.Role, space_len: usize, consumed: usize, written: usize };
    const cases = [_]Case{
        .{ .role = .server, .space_len = 200, .consumed = 196, .written = 200 },
        .{ .role = .server, .space_len = 129, .consumed = 125, .written = 127 },
        .{ .role = .server, .space_len = 125, .consumed = 123, .written = 125 },
        .{ .role = .client, .space_len = 200, .consumed = 192, .written = 200 },
    };
    for (cases) |case| {
        var sender = support.init(case.role);
        var output: [200]u8 = undefined;
        const key: ?frame.MaskKey = if (case.role == .client) support.example_key else null;
        const sent = try sender.write_data(output[0..case.space_len], &payload, .{ .kind = .binary, .mask_key = key });
        try testing.expectEqual(Connection.Sent{ .consumed = case.consumed, .written = case.written, .ended = false }, sent);
    }
}

test "RFC 6455 §5.2: the header's length takes two and eight bytes for longer payloads" {
    const lengths = [_]usize{ 125, 126, 65535, 65536 };
    for (lengths) |len| {
        var payload: [65536]u8 = undefined;
        @memset(&payload, 'x');
        var output: [65536 + 16]u8 = undefined;
        var sender = support.init(.server);
        const sent = try sender.write_data(&output, payload[0..len], .{ .kind = .binary });
        try testing.expect(sent.ended);
        try testing.expectEqual(frame.header_len(len, false) + len, sent.written);
        var receiver = support.init(.client);
        var received: usize = 0;
        var offset: usize = 0;
        for (0..len + 8) |_| {
            const got = try receiver.receive(output[offset..sent.written], &no_space);
            offset += got.consumed;
            const event = got.event orelse continue;
            if (event == .data) received += event.data.len;
            if (event == .end) break;
        }
        try testing.expectEqual(len, received);
    }
}

test "RFC 6455 §5.4: a message in progress refuses another kind, and no space is an error" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    _ = try connection.write_data(&output, "a", .{ .kind = .text, .last = false });
    try testing.expectError(error.MessageInProgress, connection.write_data(&output, "b", .{ .kind = .binary }));
    try testing.expectError(error.NoSpaceLeft, connection.write_data(output[0..2], "b", .{ .kind = .text }));
    try testing.expectError(error.NoSpaceLeft, connection.write_data(output[0..1], "", .{ .kind = .text }));
    // A control frame may leave between the fragments (RFC 6455 §5.4).
    _ = try connection.write_ping(&output, "", null);
    const sent = try connection.write_data(&output, "", .{ .kind = .text });
    try testing.expectEqualSlices(u8, &.{ 0x80, 0x00 }, output[0..sent.written]);
    // A call with no bytes that ends nothing writes no frame.
    const none = try connection.write_data(&output, "", .{ .kind = .text, .last = false });
    try testing.expectEqual(@as(usize, 0), none.written);
}

test "RFC 6455 §5.5: a Ping's payload holds 125 bytes at most" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    const payload: [126]u8 = @splat('p');
    try testing.expectError(error.PayloadTooLong, connection.write_ping(&output, &payload, null));
    try testing.expectError(error.PayloadTooLong, connection.write_pong(&output, &payload, null));
    const written = try connection.write_ping(&output, payload[0..125], null);
    try testing.expectEqual(@as(usize, 127), written);
    try testing.expectError(error.NoSpaceLeft, connection.write_ping(output[0..126], payload[0..125], null));
}
