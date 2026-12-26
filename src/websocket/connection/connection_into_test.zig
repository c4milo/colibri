//! `Connection.receive_into`, `message_len` and `write_data_header` (design §8 step 132): a
//! caller that reads an input it does not write, and that places a message's bytes where a
//! frame of its own holds them. `receive_into` is held to `receive`: the same bytes give the
//! same events, the same failure and the same unsent frames.
const std = @import("std");
const testing = std.testing;
const core = @import("core");
const constants = @import("../constants.zig");
const deflate = @import("../deflate.zig");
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
/// RFC 6455 §5.7: a fragmented unmasked text message, "Hel" and then "lo".
const hello_fragments = "\x01\x03\x48\x65\x6c\x80\x02\x6c\x6f";
/// RFC 6455 §5.7: an unmasked Ping that holds "Hello".
const ping_unmasked = "\x89\x05\x48\x65\x6c\x6c\x6f";
/// RFC 7692 §7.2.3.1: a compressed text message that holds "Hello", in one unmasked frame.
const hello_compressed = "\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00";

/// Space for the frames a test writes, and for the events one call gives.
const space = 512;
/// Calls of `receive_into` one feed makes at most.
const steps_max = 65536;
/// The limit the property's connections hold a message to, so that a few bytes of DEFLATE
/// that decode to many meet it, and a log holds each message.
const fuzz_message_len_max = 256;
/// Most bytes one fuzz input carries: a few frames, and their headers.
const fuzz_input_len_max = 96;
/// Bytes of a compressed payload in the test of a long one: `long_runs` runs of `unmask_len`,
/// and part of one more.
const long_runs = 3;
const long_rest_len = 100;
const long_payload_len = long_runs * constants.policy.unmask_len + long_rest_len;

/// What a feed through `receive_into` requires of each call, beside the events it logs.
const Feed = struct {
    connection: *Connection,
    /// The bytes of the peer that arrived, and how many of them the connection read.
    bytes: []const u8,
    read_len: usize = 0,
    /// The length `message_len` stated at the `message` event, and the bytes given since.
    stated_len: ?u64 = null,
    given_len: u64 = 0,

    /// Hands the connection its peer's bytes `piece_len` at a time, with `output_len` bytes of
    /// output a call, and logs each event. The bytes a call did not read are presented again
    /// with the next piece, where they are: the connection writes none of them.
    fn run(self: *Feed, piece_len: usize, output_len: usize, log: *Log) !void {
        std.debug.assert(piece_len > 0 and output_len <= space);
        var output: [space]u8 = undefined;
        var arrived_len: usize = @min(piece_len, self.bytes.len);
        for (0..steps_max) |_| {
            const received = try self.connection.receive_into(self.bytes[self.read_len..arrived_len], output[0..output_len]);
            self.read_len += received.consumed;
            if (received.event) |event| {
                try self.check(event, output[0..output_len]);
                log.add(event);
                continue;
            }
            if (received.consumed > 0) continue;
            if (arrived_len == self.bytes.len) return;
            arrived_len += @min(piece_len, self.bytes.len - arrived_len);
        }
        return error.TestUnexpectedResult;
    }

    /// Requires a message's bytes to be the output's first ones, a control frame's payload to
    /// be in the connection's memory, and a stated length to be the message's.
    fn check(self: *Feed, event: Connection.Event, output: []const u8) !void {
        switch (event) {
            .message => {
                self.stated_len = self.connection.message_len();
                self.given_len = 0;
            },
            .data => |bytes| {
                try testing.expectEqual(output.ptr, bytes.ptr);
                try testing.expect(bytes.len > 0 and bytes.len <= output.len);
                self.given_len += bytes.len;
            },
            .end => {
                if (self.stated_len) |stated| try testing.expectEqual(stated, self.given_len);
                try testing.expectEqual(@as(?u64, null), self.connection.message_len());
            },
            .ping, .pong => |bytes| try testing.expectEqual(@as([*]const u8, &self.connection.control), bytes.ptr),
            .close => |close| if (close.reason.len > 0) {
                try testing.expectEqual(@as([*]const u8, &self.connection.control) + protocol.close_code_len, close.reason.ptr);
            },
        }
    }
};

/// Reads `bytes` through `receive` and through `receive_into`, and requires the same of both:
/// the events, the failure, and the unsent frame. A compressed text message past the limit that
/// is not UTF-8 either fails with the rule its first run of bytes breaks, so the two may name
/// either rule there.
fn expect_same(bytes: []const u8, role: Role, agreed: bool, piece_len: usize, output_len: usize) !void {
    support.pool.init();
    var reference = support.connection_of(role, agreed, fuzz_message_len_max);
    var reference_log: Log = .{};
    const reference_result = support.feed(&reference, bytes, piece_len, &reference_log);
    var subject = support.connection_of(role, agreed, fuzz_message_len_max);
    var subject_log: Log = .{};
    var subject_feed: Feed = .{ .connection = &subject, .bytes = bytes };
    const subject_result = subject_feed.run(piece_len, output_len, &subject_log);
    if (reference_result) |_| {
        try subject_result;
        try testing.expectEqualStrings(reference_log.text(), subject_log.text());
        try testing.expectEqual(@as(?Connection.Failure, null), subject.failure);
        try testing.expectEqual(reference.message_len(), subject.message_len());
    } else |_| {
        try testing.expectError(error.ConnectionFailed, subject_result);
        const expected = reference.failure.?;
        const actual = subject.failure.?;
        const either = agreed and (expected == error.TextInvalid or expected == error.MessageTooBig) and
            (actual == error.TextInvalid or actual == error.MessageTooBig);
        if (!either) try testing.expectEqual(expected, actual);
        if (expected != actual) return;
    }
    try testing.expectEqual(reference.closed(), subject.closed());
    var reference_unsent: [support.frame_space]u8 = undefined;
    var subject_unsent: [support.frame_space]u8 = undefined;
    try testing.expectEqualSlices(u8, support.unsent_frame_of(&reference, &reference_unsent), support.unsent_frame_of(&subject, &subject_unsent));
    _ = reference.transport_closed();
    _ = subject.transport_closed();
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
}

/// The pieces a feed cuts a peer's bytes into, and the output a call gets: a byte, a few, and
/// more than a control frame's payload.
const pair_len = 2;
const few_len = 5;
const short_output_len = 3;
const piece_lens = [_]usize{ 1, pair_len, few_len, fuzz_input_len_max };
const output_lens = [_]usize{ 1, short_output_len, protocol.control_payload_len_max, space };

/// Reads the input's bytes in each role, with and without the extension, cut at each piece
/// length, through `receive` and through `receive_into`.
fn fuzz_same(_: void, smith: *std.testing.Smith) anyerror!void {
    var input: [fuzz_input_len_max]u8 = @splat(0);
    const bytes = input[0..smith.slice(&input)];
    for ([_]Role{ .client, .server }) |role| {
        for ([_]bool{ false, true }) |agreed| {
            for (piece_lens) |piece_len| {
                for (output_lens) |output_len| try expect_same(bytes, role, agreed, piece_len, output_len);
            }
        }
    }
}

test "fuzz: receive_into gives what receive gives over the same bytes" {
    try testing.fuzz({}, fuzz_same, .{
        .corpus = &.{
            core.fuzz.input(hello_masked),
            core.fuzz.input(hello_fragments[0..5] ++ ping_unmasked ++ hello_fragments[5..]),
            core.fuzz.input(hello_compressed ++ "\x88\x02\x03\xe8"),
            // A masked compressed message, a masked Ping, and a masked Close frame with a reason.
            core.fuzz.input("\xc1\x87\x01\x02\x03\x04\xf3\x4a\xce\xcd\xc8\x05\x03" ++ "\x89\x82\x01\x02\x03\x04\x68\x6b" ++ "\x88\x84\x01\x02\x03\x04\x02\xea\x6c\x6f"),
            // Text that is not UTF-8, a frame past the limit, and a continuation with no message.
            core.fuzz.input("\x81\x02\xc3\x28"),
            core.fuzz.input("\x82\x7e\x01\x01"),
            core.fuzz.input("\x80\x01\x61"),
        },
    });
}

test "sweep: receive_into gives what receive gives on every input of up to two bytes" {
    try core.fuzz.sweep(fuzz_same, null);
}

test "design §8 step 132: receive_into writes no byte of its input, and gives a payload in its output" {
    var connection = support.init(.server);
    const input: [hello_masked.len]u8 = hello_masked.*;
    var output: [space]u8 = @splat(0xee);
    const header_len = frame.header_len("Hello".len, true);
    const first = try connection.receive_into(&input, &output);
    try testing.expectEqual(header_len, first.consumed);
    try testing.expectEqual(Kind.text, first.event.?.message);
    const second = try connection.receive_into(input[header_len..], &output);
    try testing.expectEqual("Hello".len, second.consumed);
    try testing.expectEqualStrings("Hello", second.event.?.data);
    try testing.expectEqual(@as([*]const u8, &output), second.event.?.data.ptr);
    // The bytes of the output after the event's are as they were.
    try testing.expectEqual(@as(u8, 0xee), output["Hello".len]);
    const third = try connection.receive_into("", &output);
    try testing.expectEqual(Connection.Event.end, third.event.?);
    try testing.expectEqualSlices(u8, hello_masked, &input);
}

test "design §8 step 132: receive_into waits for space, and gives a payload as the space holds it" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    const header_len = frame.header_len("Hello".len, true);
    _ = try connection.receive_into(hello_masked, output[0..0]);
    const payload = hello_masked[header_len..];
    // No space is no event, and no byte read.
    const waits = try connection.receive_into(payload, output[0..0]);
    try testing.expectEqual(@as(usize, 0), waits.consumed);
    try testing.expectEqual(@as(?Connection.Event, null), waits.event);
    // Space for two bytes takes two, from the key's place in the payload each time.
    const head = try connection.receive_into(payload, output[0..2]);
    try testing.expectEqualStrings("He", head.event.?.data);
    const tail = try connection.receive_into(payload[head.consumed..], output[0..space]);
    try testing.expectEqualStrings("llo", tail.event.?.data);
    try testing.expectEqual(Connection.Event.end, (try connection.receive_into("", output[0..0])).event.?);
}

test "RFC 6455 §5.5: receive_into reads a control frame whatever space the output has" {
    var connection = support.init(.client);
    var output: [space]u8 = undefined;
    const read = try connection.receive_into(ping_unmasked, output[0..0]);
    try testing.expectEqual(ping_unmasked.len, read.consumed);
    try testing.expectEqualStrings("Hello", read.event.?.ping);
    try testing.expect(connection.has_unsent_frames());
    // A Pong that arrives before the unsent one left is an event of its own bytes, and the
    // unsent Pong still carries the Ping's (RFC 6455 §5.5.3).
    const pong = try connection.receive_into("\x8a\x03abc", output[0..0]);
    try testing.expectEqualStrings("abc", pong.event.?.pong);
    const written = connection.write_pending(&output, support.example_key);
    try testing.expectEqualSlices(u8, "\x8a\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", output[0..written]);
    // A masked control frame is unmasked there too, and the input stays as it came.
    var server = support.init(.server);
    const masked_ping = "\x89\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";
    const input: [masked_ping.len]u8 = masked_ping.*;
    const masked = try server.receive_into(&input, output[0..0]);
    try testing.expectEqualStrings("Hello", masked.event.?.ping);
    try testing.expectEqualSlices(u8, masked_ping, &input);
}

/// Reads one message from `frames`, which arrive `piece_len` bytes at a time, into `read`.
/// Returns the message's bytes. A call unmasks one run of a compressed payload at most.
fn read_message(connection: *Connection, frames: []const u8, piece_len: usize, read: []u8) !usize {
    const run_len_max = frame.header_len(frames.len, true) + constants.policy.unmask_len;
    var read_len: usize = 0;
    var offset: usize = 0;
    var arrived_len: usize = 0;
    for (0..steps_max) |_| {
        const received = try connection.receive_into(frames[offset..arrived_len], read[read_len..]);
        offset += received.consumed;
        try testing.expect(received.consumed <= run_len_max);
        const event = received.event orelse {
            if (received.consumed == 0) arrived_len = @min(arrived_len + piece_len, frames.len);
            continue;
        };
        switch (event) {
            .data => |bytes| read_len += bytes.len,
            .end => {
                try testing.expectEqual(frames.len, offset);
                return read_len;
            },
            else => {},
        }
    }
    return error.TestUnexpectedResult;
}

test "RFC 7692 §7.2.2: receive_into decompresses a masked message longer than one unmasked run" {
    support.pool.init();
    var encoder: deflate.Encoder = undefined;
    var client = support.connection_of(.client, true, 2 * long_payload_len);
    var server = support.connection_of(.server, true, 2 * long_payload_len);
    // Bytes that DEFLATE does not shorten, so the frame's payload is longer than the message.
    var message: [long_payload_len]u8 = undefined;
    var state: u32 = 1;
    for (&message) |*octet| {
        state = state *% 1_103_515_245 +% 12_345;
        octet.* = @truncate(state >> 16);
    }
    var frames: [2 * long_payload_len]u8 = undefined;
    const sent = try client.write_data(&frames, &message, .{ .kind = .binary, .mask_key = support.example_key, .encoder = &encoder });
    try testing.expect(sent.ended and sent.consumed == message.len);
    try testing.expect(sent.written > long_payload_len);
    for ([_]usize{ 1, 7, constants.policy.unmask_len, sent.written }) |piece_len| {
        // The decoder ends a message into space for one byte at least.
        var read: [long_payload_len + 1]u8 = undefined;
        const read_len = try read_message(&server, frames[0..sent.written], piece_len, &read);
        try testing.expectEqualSlices(u8, &message, read[0..read_len]);
        try testing.expectEqual(@as(?u64, null), server.message_len());
    }
}

test "RFC 7692 §7.2.2: receive_into reads no byte of a compressed payload into no space" {
    support.pool.init();
    var client = support.connection_of(.client, true, space);
    var output: [space]u8 = undefined;
    const opened = try client.receive_into(hello_compressed, &output);
    try testing.expect(opened.event.? == .message);
    const payload = hello_compressed[opened.consumed..];
    // The decoder writes a message's bytes into space alone, so a call with none takes no byte.
    const waited = try client.receive_into(payload, output[0..0]);
    try testing.expectEqual(@as(usize, 0), waited.consumed);
    try testing.expect(waited.event == null);
    const read_len = try read_message(&client, payload, payload.len, &output);
    try testing.expectEqualStrings("Hello", output[0..read_len]);
}

test "design §8 step 132: message_len is the length a header stated, for a message that is not compressed" {
    var output: [space]u8 = undefined;
    // A message of one frame: from its `message` event to its `end`.
    var whole = support.init(.server);
    try testing.expectEqual(@as(?u64, null), whole.message_len());
    _ = try whole.receive_into(hello_masked, &output);
    try testing.expectEqual(@as(?u64, "Hello".len), whole.message_len());
    const header_len = frame.header_len("Hello".len, true);
    _ = try whole.receive_into(hello_masked[header_len..][0..2], &output);
    try testing.expectEqual(@as(?u64, "Hello".len), whole.message_len());
    _ = try whole.receive_into(hello_masked[header_len + 2 ..], &output);
    try testing.expectEqual(@as(?u64, "Hello".len), whole.message_len());
    _ = try whole.receive_into("", &output);
    try testing.expectEqual(@as(?u64, null), whole.message_len());
    // A message in fragments: from its last frame, which states the rest.
    var fragments = support.init(.client);
    const first_len = 5;
    _ = try fragments.receive_into(hello_fragments[0..2], &output);
    try testing.expectEqual(@as(?u64, null), fragments.message_len());
    _ = try fragments.receive_into(hello_fragments[2..first_len], &output);
    try testing.expectEqual(@as(?u64, null), fragments.message_len());
    _ = try fragments.receive_into(hello_fragments[first_len..], output[0..1]);
    try testing.expectEqual(@as(?u64, "Hello".len), fragments.message_len());
    // A message of no bytes states none, and a compressed message states no length.
    var empty = support.init(.client);
    _ = try empty.receive_into("\x82\x00", &output);
    try testing.expectEqual(@as(?u64, 0), empty.message_len());
    var compressed = support.init_deflate(.client, space);
    _ = try compressed.receive_into(hello_compressed, &output);
    try testing.expectEqual(@as(?u64, null), compressed.message_len());
    _ = compressed.transport_closed();
}

test "RFC 6455 §7.1.7: message_len states no length once the connection reads no more" {
    var output: [space]u8 = undefined;
    // A frame past the limit fails the connection after its header named a message.
    var too_big = support.init(.client);
    too_big.message_len_max = "Hello".len - 1;
    try testing.expectError(error.ConnectionFailed, too_big.receive_into("\x81\x05Hello", &output));
    try testing.expectEqual(@as(?u64, null), too_big.message_len());
    // Text that is not UTF-8 fails it inside a message whose length was stated.
    var invalid = support.init(.client);
    _ = try invalid.receive_into("\x81\x02\xc3\x28", &output);
    try testing.expectEqual(@as(?u64, 2), invalid.message_len());
    try testing.expectError(error.ConnectionFailed, invalid.receive_into("\xc3\x28", &output));
    try testing.expectEqual(@as(?u64, null), invalid.message_len());
    // The transport's close inside a message of one frame ends what the connection reads.
    var closed = support.init(.client);
    _ = try closed.receive_into("\x81\x05Hello", &output);
    try testing.expectEqual(@as(?u64, "Hello".len), closed.message_len());
    _ = closed.transport_closed();
    try testing.expectEqual(@as(?u64, null), closed.message_len());
}

const edge_lens = support.edge_lens;

test "design §8 step 132: write_data_header writes the header that write_data writes" {
    const payload_len_max = edge_lens[edge_lens.len - 1];
    const Frames = struct {
        var payload: [payload_len_max]u8 = @splat('p');
        var whole: [payload_len_max + protocol.frame_header_len_max]u8 = undefined;
    };
    for ([_]Role{ .server, .client }) |role| {
        const key: ?frame.MaskKey = if (role == .client) support.example_key else null;
        for (edge_lens) |len| {
            for ([_]Kind{ .text, .binary }) |kind| {
                var reference = support.init(role);
                const sent = try reference.write_data(&Frames.whole, Frames.payload[0..len], .{ .kind = kind, .mask_key = key });
                const header_len = frame.header_len(len, key != null);
                try testing.expectEqual(header_len + len, sent.written);
                var subject = support.init(role);
                var header: [protocol.frame_header_len_max]u8 = undefined;
                // Space for one byte less than the header is no space, and writes no state.
                if (header_len > 0) try testing.expectError(error.NoSpaceLeft, subject.write_data_header(header[0 .. header_len - 1], len, .{ .kind = kind, .mask_key = key }));
                const written = try subject.write_data_header(header[0..header_len], len, .{ .kind = kind, .mask_key = key });
                try testing.expectEqualSlices(u8, Frames.whole[0..header_len], header[0..written]);
            }
        }
    }
}

test "RFC 6455 §5.4: write_data_header holds a frame to the order of a message's frames" {
    var connection = support.init(.server);
    var output: [space]u8 = undefined;
    // The first frame of a message in fragments, a continuation, and the frame that ends it.
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x03 }, output[0..try connection.write_data_header(&output, 3, .{ .kind = .text, .last = false })]);
    try testing.expectError(error.MessageInProgress, connection.write_data_header(&output, 1, .{ .kind = .binary }));
    try testing.expectError(error.MessageInProgress, connection.write_data(&output, "b", .{ .kind = .binary }));
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x02 }, output[0..try connection.write_data_header(&output, 2, .{ .kind = .text, .last = false })]);
    // `write_data` continues the message that the header's call began, and the other way.
    const middle = try connection.write_data(&output, "c", .{ .kind = .text, .last = false });
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x01, 'c' }, output[0..middle.written]);
    try testing.expectEqualSlices(u8, &.{ 0x80, 0x00 }, output[0..try connection.write_data_header(&output, 0, .{ .kind = .text })]);
    // The message ended, so the next frame starts one, of either kind.
    try testing.expectEqualSlices(u8, &.{ 0x82, 0x05 }, output[0..try connection.write_data_header(&output, 5, .{ .kind = .binary })]);
    try testing.expectEqualSlices(u8, &.{ 0x81, 0x00 }, output[0..try connection.write_data_header(&output, 0, .{ .kind = .text })]);
}

test "RFC 7692 §6: write_data_header refuses a frame inside a compressed message" {
    var encoder: deflate.Encoder = undefined;
    var connection = support.init_deflate(.server, space);
    var output: [space]u8 = undefined;
    const sent = try connection.write_data(&output, "Hello, Hello, Hello", .{ .kind = .text, .last = false, .encoder = &encoder });
    try testing.expect(!sent.ended);
    try testing.expectError(error.MessageInProgress, connection.write_data_header(&output, 1, .{ .kind = .text }));
}

test "RFC 6455 §5.5.1: write_data_header writes no frame after a Close frame" {
    var output: [space]u8 = undefined;
    var sent = support.init(.server);
    _ = try sent.write_close(&output, .{ .code = .normal }, null);
    try testing.expectError(error.Closing, sent.write_data_header(&output, 1, .{ .kind = .text }));
    var received = support.init(.server);
    var log: Log = .{};
    try support.feed(&received, "\x88\x80\x01\x02\x03\x04", 1, &log);
    try testing.expectError(error.Closing, received.write_data_header(&output, 1, .{ .kind = .text }));
    var failed = support.init(.server);
    try testing.expectError(error.ConnectionFailed, support.feed(&failed, "\x81\x00", 1, &log));
    try testing.expectError(error.Closing, failed.write_data_header(&output, 1, .{ .kind = .text }));
}
