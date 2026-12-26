//! `Connection.peek_message` and `take_message` (design §8 step 132): a message that one frame
//! holds whole, read in one call. The two are held to `receive`: a caller that takes each
//! message `peek_message` finds, and reads each other byte through `receive_into`, gets the
//! same events, the same failure and the same unsent frames.
const std = @import("std");
const testing = std.testing;
const core = @import("core");
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const connection_module = @import("connection.zig");
const support = @import("connection_test_support.zig");

const Connection = connection_module.Connection;
const Kind = connection_module.Kind;
const Role = connection_module.Role;
const Log = support.Log;
const protocol = constants.protocol;

/// RFC 6455 §5.7: a single-frame masked text message that holds "Hello".
const hello_masked = "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";
/// RFC 6455 §5.7: a single-frame unmasked text message that holds "Hello".
const hello_unmasked = "\x81\x05\x48\x65\x6c\x6c\x6f";
/// RFC 6455 §5.7: a fragmented unmasked text message, "Hel" and then "lo".
const hello_fragments = "\x01\x03\x48\x65\x6c\x80\x02\x6c\x6f";
/// RFC 6455 §5.7: an unmasked Ping that holds "Hello".
const ping_unmasked = "\x89\x05\x48\x65\x6c\x6c\x6f";
/// RFC 7692 §7.2.3.1: a compressed text message that holds "Hello", in one unmasked frame.
const hello_compressed = "\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00";

/// Space for the events one call gives.
const space = 512;
/// Calls one feed makes at most.
const steps_max = 65536;
/// The limit the property's connections hold a message to.
const fuzz_message_len_max = 256;
/// Most bytes one fuzz input carries: a frame with a 16-bit length, and a few short ones.
const fuzz_input_len_max = 192;

/// A feed that takes each message `peek_message` finds, and reads each other byte through
/// `receive_into`.
const Feed = struct {
    connection: *Connection,
    bytes: []const u8,
    read_len: usize = 0,
    /// The messages `take_message` read.
    taken: usize = 0,

    /// Hands the connection its peer's bytes `piece_len` at a time, and logs each event.
    fn run(self: *Feed, piece_len: usize, log: *Log) !void {
        std.debug.assert(piece_len > 0);
        var output: [space]u8 = undefined;
        var arrived_len: usize = @min(piece_len, self.bytes.len);
        for (0..steps_max) |_| {
            const input = self.bytes[self.read_len..arrived_len];
            if (self.connection.peek_message(input)) |message| {
                try self.take(input, message, &output, log);
                continue;
            }
            const received = try self.connection.receive_into(input, &output);
            self.read_len += received.consumed;
            if (received.event) |event| log.add(event);
            if (received.consumed > 0 or received.event != null) continue;
            if (arrived_len == self.bytes.len) return;
            arrived_len += @min(piece_len, self.bytes.len - arrived_len);
        }
        return error.TestUnexpectedResult;
    }

    /// Takes `message`, and logs the three events it stands for.
    fn take(self: *Feed, input: []const u8, message: Connection.Message, output: *[space]u8, log: *Log) !void {
        try testing.expect(message.frame_len <= input.len and message.len <= fuzz_message_len_max);
        const bytes = output[0..message.len];
        log.add(.{ .message = message.kind });
        try self.connection.take_message(input, message, bytes);
        if (bytes.len > 0) log.add(.{ .data = bytes });
        log.add(.end);
        self.read_len += message.frame_len;
        self.taken += 1;
        // The connection is between two messages again.
        try testing.expectEqual(@as(?u64, null), self.connection.message_len());
    }
};

/// Reads `bytes` through `receive`, and through the two calls with `receive_into` for the
/// rest, and requires the same of both: the events, the failure, and the unsent frame. Returns
/// the messages the two calls took.
fn expect_same(bytes: []const u8, role: Role, agreed: bool, piece_len: usize) !usize {
    support.pool.init();
    var reference = support.connection_of(role, agreed, fuzz_message_len_max);
    var reference_log: Log = .{};
    const reference_result = support.feed(&reference, bytes, piece_len, &reference_log);
    var subject = support.connection_of(role, agreed, fuzz_message_len_max);
    var subject_log: Log = .{};
    var subject_feed: Feed = .{ .connection = &subject, .bytes = bytes };
    const subject_result = subject_feed.run(piece_len, &subject_log);
    if (reference_result) |_| {
        try subject_result;
        try testing.expectEqualStrings(reference_log.text(), subject_log.text());
        try testing.expectEqual(@as(?Connection.Failure, null), subject.failure);
    } else |_| {
        try testing.expectError(error.ConnectionFailed, subject_result);
        const expected = reference.failure.?;
        const actual = subject.failure.?;
        // A compressed text message past the limit that is not UTF-8 either fails with the
        // rule its first run of bytes breaks.
        const either = agreed and (expected == error.TextInvalid or expected == error.MessageTooBig) and
            (actual == error.TextInvalid or actual == error.MessageTooBig);
        if (!either) try testing.expectEqual(expected, actual);
        if (expected != actual) return subject_feed.taken;
    }
    try testing.expectEqual(reference.closed(), subject.closed());
    var reference_unsent: [support.frame_space]u8 = undefined;
    var subject_unsent: [support.frame_space]u8 = undefined;
    try testing.expectEqualSlices(u8, support.unsent_frame_of(&reference, &reference_unsent), support.unsent_frame_of(&subject, &subject_unsent));
    _ = reference.transport_closed();
    _ = subject.transport_closed();
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    return subject_feed.taken;
}

/// The pieces a feed cuts a peer's bytes into: a byte, a few, and every byte at once.
const few_len = 3;
const more_len = 7;
const piece_lens = [_]usize{ 1, few_len, more_len, fuzz_input_len_max };

/// Reads the input's bytes in each role, with and without the extension, cut at each piece
/// length.
fn fuzz_same(_: void, smith: *std.testing.Smith) anyerror!void {
    var input: [fuzz_input_len_max]u8 = @splat(0);
    const bytes = input[0..smith.slice(&input)];
    for ([_]Role{ .client, .server }) |role| {
        for ([_]bool{ false, true }) |agreed| {
            for (piece_lens) |piece_len| _ = try expect_same(bytes, role, agreed, piece_len);
        }
    }
}

/// A binary frame of 126 bytes, the least length that a 16-bit length states (RFC 6455 §5.2).
const long_len = protocol.length_short_max + 1;
const long_frame = "\x82\x7e\x00\x7e" ++ "m" ** long_len;

test "fuzz: peek_message and take_message give what receive gives over the same bytes" {
    try testing.fuzz({}, fuzz_same, .{
        .corpus = &.{
            core.fuzz.input(hello_masked ++ hello_masked),
            core.fuzz.input(hello_unmasked ++ ping_unmasked ++ "\x82\x00" ++ hello_unmasked),
            core.fuzz.input(long_frame ++ hello_unmasked),
            core.fuzz.input(hello_fragments[0..5] ++ ping_unmasked ++ hello_fragments[5..] ++ hello_unmasked),
            core.fuzz.input(hello_compressed ++ hello_unmasked ++ "\x88\x02\x03\xe8" ++ hello_unmasked),
            // Text that is not UTF-8, masked and not, and text that ends inside a character.
            core.fuzz.input("\x81\x02\xc3\x28"),
            core.fuzz.input("\x81\x82\x01\x02\x03\x04\xc2\x2a"),
            core.fuzz.input("\x81\x01\xc3"),
            // A length in more bytes than it needs, a frame past the limit, a 64-bit length,
            // and a reserved bit.
            core.fuzz.input("\x82\x7e\x00\x05hello"),
            core.fuzz.input("\x82\x7e\x01\x01"),
            core.fuzz.input("\x82\x7f\x00\x00\x00\x00\x00\x01\x00\x00"),
            core.fuzz.input("\xa2\x01a"),
        },
    });
}

test "sweep: peek_message and take_message give what receive gives on every input of up to two bytes" {
    try core.fuzz.sweep(fuzz_same, null);
}

test "design §8 step 132: a feed takes each message of one frame that is whole in its bytes" {
    // Whole in one piece, the two calls read each message. A byte at a time, a message of no
    // bytes alone is whole when its header is.
    try testing.expectEqual(@as(usize, 2), try expect_same(hello_masked ++ hello_masked, .server, false, fuzz_input_len_max));
    try testing.expectEqual(@as(usize, 0), try expect_same(hello_masked ++ hello_masked, .server, false, 1));
    try testing.expectEqual(@as(usize, 3), try expect_same(hello_unmasked ++ ping_unmasked ++ "\x82\x00" ++ hello_unmasked, .client, false, fuzz_input_len_max));
    try testing.expectEqual(@as(usize, 1), try expect_same(hello_unmasked ++ "\x82\x00", .client, false, 1));
    try testing.expectEqual(@as(usize, 2), try expect_same(long_frame ++ hello_unmasked, .client, true, fuzz_input_len_max));
    // A compressed message and a message in fragments go through `receive_into`.
    try testing.expectEqual(@as(usize, 1), try expect_same(hello_compressed ++ hello_unmasked, .client, true, fuzz_input_len_max));
    try testing.expectEqual(@as(usize, 1), try expect_same(hello_fragments ++ hello_unmasked, .client, false, fuzz_input_len_max));
}

test "design §8 step 132: peek_message states a whole message's kind, its bytes and its frame's" {
    const server = support.init(.server);
    const message = server.peek_message(hello_masked ++ "rest").?;
    try testing.expectEqual(Kind.text, message.kind);
    try testing.expectEqual("Hello".len, message.len);
    try testing.expectEqual(hello_masked.len, message.frame_len);
    // Each shorter run of the frame's bytes holds no whole message.
    for (0..hello_masked.len) |short_len| try testing.expectEqual(@as(?Connection.Message, null), server.peek_message(hello_masked[0..short_len]));
    const client = support.init(.client);
    const binary = client.peek_message("\x82\x00").?;
    try testing.expectEqual(Kind.binary, binary.kind);
    try testing.expectEqual(@as(usize, 0), binary.len);
    try testing.expectEqual(protocol.frame_head_len, binary.frame_len);
}

const edge_lens = support.edge_lens;

test "RFC 6455 §5.2: peek_message and take_message read a message at each form of a length" {
    const payload_len_max = edge_lens[edge_lens.len - 1];
    const Frames = struct {
        var payload: [payload_len_max]u8 = undefined;
        var whole: [payload_len_max + protocol.frame_header_len_max]u8 = undefined;
        var read: [payload_len_max]u8 = undefined;
    };
    for (&Frames.payload, 0..) |*octet, index| octet.* = @truncate(index *% 31);
    for ([_]Role{ .server, .client }) |role| {
        // The peer of a server is a client, which masks each frame (RFC 6455 §5.1).
        const peer: Role = if (role == .server) .client else .server;
        const key: ?frame.MaskKey = if (peer == .client) support.example_key else null;
        for (edge_lens) |len| {
            var sender = support.init(peer);
            const sent = try sender.write_data(&Frames.whole, Frames.payload[0..len], .{ .kind = .binary, .mask_key = key });
            var connection = support.init(role);
            connection.message_len_max = payload_len_max;
            const message = connection.peek_message(Frames.whole[0..sent.written]).?;
            try testing.expectEqual(len, message.len);
            try testing.expectEqual(sent.written, message.frame_len);
            // One byte less of the frame is no whole message.
            try testing.expectEqual(@as(?Connection.Message, null), connection.peek_message(Frames.whole[0 .. sent.written - 1]));
            try connection.take_message(Frames.whole[0..sent.written], message, Frames.read[0..len]);
            try testing.expectEqualSlices(u8, Frames.payload[0..len], Frames.read[0..len]);
        }
    }
}

test "design §8 step 132: peek_message leaves to receive_into each frame that is no whole message" {
    const client = support.init(.client);
    // RFC 6455 §5.4: a fragment, and a continuation frame.
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message(hello_fragments));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x80\x02\x6c\x6f"));
    // RFC 6455 §5.5: a Ping, a Pong and a Close frame.
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message(ping_unmasked));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x8a\x00"));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x88\x00"));
    // RFC 6455 §5.2: each reserved bit, and a length in more bytes than it needs.
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\xc1\x05Hello"));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\xa1\x05Hello"));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x91\x05Hello"));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x82\x7e\x00\x05hello"));
    // RFC 6455 §5.1: a masked frame at a client, and one with no mask at a server.
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message(hello_masked));
    const server = support.init(.server);
    try testing.expectEqual(@as(?Connection.Message, null), server.peek_message(hello_unmasked));
    // RFC 7692 §6: a compressed message, on a connection that agreed the extension.
    var compressing = support.init_deflate(.client, space);
    try testing.expectEqual(@as(?Connection.Message, null), compressing.peek_message(hello_compressed));
    try testing.expect(compressing.peek_message(hello_unmasked) != null);
    _ = compressing.transport_closed();
}

test "RFC 6455 §5.2: peek_message leaves to receive_into a frame of a long length that is no whole message" {
    const client = support.init(.client);
    const rest = long_frame[1..];
    try testing.expect(client.peek_message(long_frame) != null);
    // RFC 6455 §5.4: a fragment, and a continuation frame.
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x02" ++ rest));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x80" ++ rest));
    // RFC 6455 §5.2: each reserved bit.
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\xc2" ++ rest));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\xa2" ++ rest));
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message("\x92" ++ rest));
    // RFC 6455 §5.1: a frame with no mask at a server, and a masked one at a client.
    const server = support.init(.server);
    const masked = "\x82\xfe\x00\x7e" ++ support.example_key ++ "m" ** long_len;
    try testing.expectEqual(@as(?Connection.Message, null), server.peek_message(long_frame));
    try testing.expect(server.peek_message(masked) != null);
    try testing.expectEqual(@as(?Connection.Message, null), client.peek_message(masked));
    // RFC 6455 §10.4: a message of the limit, and one of a byte more.
    var limited = support.init(.client);
    limited.message_len_max = long_len;
    try testing.expect(limited.peek_message(long_frame) != null);
    limited.message_len_max = long_len - 1;
    try testing.expectEqual(@as(?Connection.Message, null), limited.peek_message(long_frame));
    // RFC 7692 §6: a compressed message, on a connection that agreed the extension.
    var compressing = support.init_deflate(.client, space);
    try testing.expectEqual(@as(?Connection.Message, null), compressing.peek_message("\xc2" ++ rest));
    try testing.expect(compressing.peek_message(long_frame) != null);
    _ = compressing.transport_closed();
}

test "RFC 6455 §10.4: peek_message leaves a message past the limit to receive_into" {
    var connection = support.init(.client);
    connection.message_len_max = "Hello".len;
    try testing.expect(connection.peek_message(hello_unmasked) != null);
    connection.message_len_max = "Hello".len - 1;
    try testing.expectEqual(@as(?Connection.Message, null), connection.peek_message(hello_unmasked));
    try support.expect_failure(&connection, hello_unmasked, error.MessageTooBig, @intFromEnum(connection_module.CloseCode.message_too_big));
}

test "RFC 6455 §5.4: peek_message finds no message inside one, after a Close frame, or after a failure" {
    var output: [space]u8 = undefined;
    // Inside a message in fragments, and inside a message of one frame whose bytes wait.
    var fragments = support.init(.client);
    _ = try fragments.receive_into(hello_fragments[0..2], &output);
    try testing.expectEqual(@as(?Connection.Message, null), fragments.peek_message(hello_unmasked));
    _ = try fragments.receive_into(hello_fragments[2..5], &output);
    try testing.expectEqual(@as(?Connection.Message, null), fragments.peek_message(hello_unmasked));
    var waiting = support.init(.client);
    _ = try waiting.receive_into(hello_unmasked, &output);
    try testing.expectEqual(@as(?Connection.Message, null), waiting.peek_message(hello_unmasked));
    _ = try waiting.receive_into(hello_unmasked[protocol.frame_head_len..], &output);
    // Before the `end` event, the message is not over.
    try testing.expectEqual(@as(?Connection.Message, null), waiting.peek_message(hello_unmasked));
    _ = try waiting.receive_into("", &output);
    try testing.expect(waiting.peek_message(hello_unmasked) != null);
    // RFC 6455 §1.4: after the peer's Close frame, a connection reads nothing more.
    var closed = support.init(.client);
    _ = try closed.receive_into("\x88\x00", &output);
    try testing.expectEqual(@as(?Connection.Message, null), closed.peek_message(hello_unmasked));
    // RFC 6455 §7.1.7: neither does a failed one.
    var failed = support.init(.client);
    try testing.expectError(error.ConnectionFailed, failed.receive_into(hello_masked, &output));
    try testing.expectEqual(@as(?Connection.Message, null), failed.peek_message(hello_unmasked));
}

test "design §8 step 132: take_message writes no byte of its input, and unmasks into its output" {
    var connection = support.init(.server);
    const input: [hello_masked.len + 1]u8 = (hello_masked ++ "x").*;
    var output: [space]u8 = @splat(0xee);
    const message = connection.peek_message(&input).?;
    try connection.take_message(&input, message, output[0..message.len]);
    try testing.expectEqualStrings("Hello", output[0..message.len]);
    try testing.expectEqual(@as(u8, 0xee), output[message.len]);
    try testing.expectEqualSlices(u8, hello_masked ++ "x", &input);
    // No frame waits unsent, and the connection reads the next frame as its first.
    try testing.expect(!connection.has_unsent_frames());
    try testing.expect(connection.peek_message(&input) != null);
    // A client's frames carry no mask, so the bytes are copied as they came.
    var client = support.init(.client);
    const unmasked = client.peek_message(hello_unmasked).?;
    try client.take_message(hello_unmasked, unmasked, output[0..unmasked.len]);
    try testing.expectEqualStrings("Hello", output[0..unmasked.len]);
}

test "RFC 6455 §8.1: take_message fails the connection at a text message that is not UTF-8" {
    var output: [space]u8 = undefined;
    const invalid = "\x81\x02\xc3\x28";
    var connection = support.init(.client);
    const message = connection.peek_message(invalid).?;
    try testing.expectError(error.ConnectionFailed, connection.take_message(invalid, message, output[0..message.len]));
    try testing.expectEqual(@as(?Connection.Failure, error.TextInvalid), connection.failure);
    // RFC 6455 §7.4.1: 1007, data that is not consistent with the type of the message.
    const unsent = output[0..connection.write_pending(&output, support.example_key)];
    const read = (try frame.read_header(unsent)).?;
    try testing.expectEqual(frame.Opcode.close, read.header.opcode);
    frame.mask(unsent[read.len..], read.header.mask_key.?, 0);
    try testing.expectEqualSlices(u8, &.{ 0x03, 0xef }, unsent[read.len..]);
    // A text message that ends inside a character fails too (RFC 6455 §5.6).
    const cut = "\x81\x01\xc3";
    var cut_connection = support.init(.client);
    const cut_message = cut_connection.peek_message(cut).?;
    try testing.expectError(error.ConnectionFailed, cut_connection.take_message(cut, cut_message, output[0..cut_message.len]));
    // The same bytes are a binary message.
    const binary = "\x82\x02\xc3\x28";
    var binary_connection = support.init(.client);
    const binary_message = binary_connection.peek_message(binary).?;
    try binary_connection.take_message(binary, binary_message, output[0..binary_message.len]);
    try testing.expectEqual(@as(?Connection.Failure, null), binary_connection.failure);
}
