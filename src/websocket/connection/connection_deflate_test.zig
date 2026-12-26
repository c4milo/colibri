//! Compressed messages (RFC 7692 §6 and §7.2), over §7.2.3's examples.
const std = @import("std");
const testing = std.testing;
const deflate = @import("../deflate.zig");
const frame = @import("../frame/frame.zig");
const constants = @import("../constants.zig");
const connection_module = @import("connection.zig");
const connection_receive = @import("connection_receive.zig");
const support = @import("connection_test_support.zig");

const Connection = connection_module.Connection;
const Log = support.Log;

/// RFC 7692 §7.2.3.1: a compressed text message that holds "Hello", in one unmasked frame.
const hello_compressed = "\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00";
/// RFC 7692 §7.2.3.1: the same message in two frames.
const hello_fragments = "\x41\x03\xf2\x48\xcd\x80\x04\xc9\xc9\x07\x00";
/// RFC 7692 §7.2.3.3: "Hello" in a block with no compression.
const hello_stored = "\xc1\x0b\x00\x05\x00\xfa\xff\x48\x65\x6c\x6c\x6f\x00";
/// RFC 7692 §7.2.3.4: "Hello" in a block with BFINAL set to 1.
const hello_final = "\xc1\x08\xf3\x48\xcd\xc9\xc9\x07\x00\x00";
/// RFC 7692 §7.2.3.5: "Hello" in two DEFLATE blocks.
const hello_two_blocks = "\xc1\x0d\xf2\x48\x05\x00\x00\x00\xff\xff\xca\xc9\xc9\x07\x00";

/// The limit the tests' connections hold a message to.
const message_len_max = 65536;
/// Space for the frames a test writes.
const space = 1024;
/// Bytes of a frame that a feed hands a connection at a time, so that a call cuts a header.
const feed_piece_len = 7;
/// Copies of the sentence in `long_text`: enough for DEFLATE to use back-references.
const long_text_repeats = 40;
/// Calls of `write_data` for each byte of a text, at most: one that takes it and one that
/// writes it.
const calls_per_byte = 2;

fn expect_hello(bytes: []const u8) !void {
    for ([_]usize{ bytes.len, 1, feed_piece_len }) |piece_len| {
        var connection = support.init_deflate(.client, message_len_max);
        var log: Log = .{};
        try support.feed(&connection, bytes, piece_len, &log);
        try testing.expectEqualStrings("text:Hello;", log.text());
        // The message's decoder went back to the pool.
        try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    }
}

test "RFC 7692 §7.2.3: a client reads each of the RFC's compressed messages" {
    try expect_hello(hello_compressed);
    try expect_hello(hello_fragments);
    try expect_hello(hello_stored);
    try expect_hello(hello_final);
    try expect_hello(hello_two_blocks);
}

test "RFC 7692 §7.2.3.6: a compressed message of no bytes" {
    var connection = support.init_deflate(.client, message_len_max);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0xc1, 0x01, 0x00, 0xc2, 0x00 }, 1, &log);
    try testing.expectEqualStrings("text:;binary:;", log.text());
}

test "RFC 7692 §6: a message with no RSV1 is read as it is on a connection that agreed" {
    var connection = support.init_deflate(.client, message_len_max);
    var log: Log = .{};
    try support.feed(&connection, &.{ 0x81, 0x05, 'H', 'e', 'l', 'l', 'o' }, 1, &log);
    try support.feed(&connection, hello_compressed, 1, &log);
    try testing.expectEqualStrings("text:Hello;text:Hello;", log.text());
}

test "RFC 7692 §6.1: RSV1 on a continuation frame or a control frame fails the connection" {
    var continuation = support.init_deflate(.client, message_len_max);
    try support.expect_failure(&continuation, &.{ 0x41, 0x03, 0xf2, 0x48, 0xcd, 0xc0, 0x04 }, error.CompressedBitMisplaced, 1002);
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    var control = support.init_deflate(.client, message_len_max);
    try support.expect_failure(&control, &.{ 0xc9, 0x00 }, error.CompressedBitMisplaced, 1002);
}

test "RFC 7692 §7.2.2: bytes that are no DEFLATE fail the connection with 1007" {
    // A block of the reserved type 3 (RFC 1951 §3.2.3).
    var connection = support.init_deflate(.client, message_len_max);
    try support.expect_failure(&connection, &.{ 0xc2, 0x02, 0x07, 0x00 }, error.DeflateCorrupt, 1007);
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    // Compressed text that is not UTF-8: the stored block holds 0xc3 0x28.
    var text = support.init_deflate(.client, message_len_max);
    try support.expect_failure(&text, &.{ 0xc1, 0x08, 0x00, 0x02, 0x00, 0xfd, 0xff, 0xc3, 0x28, 0x00 }, error.TextInvalid, 1007);
}

/// The payload of RFC 7692 §7.2.3.1's "Hello" message.
const hello_payload = "\xf2\x48\xcd\xc9\xc9\x07\x00";
/// A DEFLATE block with no compression and no bytes, which is not the last (RFC 1951 §3.2.4):
/// five payload bytes that decompress to none.
const empty_stored = "\x00\x00\x00\xff\xff";
/// Empty blocks ahead of "Hello" in `padded_hello`.
const padded_blocks = 3;
/// "Hello" after three empty blocks: 22 payload bytes that decompress to 5.
const padded_payload = empty_stored ** padded_blocks ++ hello_payload;
/// That payload in one compressed text frame, unmasked (RFC 6455 §5.2: FIN, RSV1, text).
const padded_hello = "\xc1" ++ [_]u8{padded_payload.len} ++ padded_payload;
/// The same payload in two frames: the empty blocks, then "Hello".
const padded_fragments = "\x41" ++ [_]u8{empty_stored.len * padded_blocks} ++ empty_stored ** padded_blocks ++
    "\x80" ++ [_]u8{hello_payload.len} ++ hello_payload;
/// The bytes of the first frame of `padded_fragments`.
const padded_first_frame_len = hello_header_len + empty_stored.len * padded_blocks;
/// The limit whose payload bound, with zlib's margin, is `padded_payload`'s length.
const padded_limit = 14;
/// The header of each frame of these examples: two bytes, with no mask.
const hello_header_len = 2;
/// A Ping of one byte from a server (RFC 6455 §5.5.2).
const ping_one_byte = "\x89\x01x";

test "decision 191: a compressed message's payload bound is the limit and zlib's margin" {
    const bound = connection_receive.compressed_len_max;
    // zlib's deflateBound: the length, (length + 7) >> 3, (length + 63) >> 6, and 5.
    try testing.expectEqual(@as(u64, 5), bound(0));
    try testing.expectEqual(@as(u64, 1 + 1 + 1 + 5), bound(1));
    try testing.expectEqual(@as(u64, 4096 + 512 + 64 + 5), bound(4096));
    try testing.expectEqual(@as(u64, 65_536 + 8192 + 1024 + 5), bound(65_536));
    try testing.expectEqual(@as(u64, 4_784_133), bound(constants.limits.message_len_default));
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), bound(std.math.maxInt(u64)));
    try testing.expectEqual(@as(u64, padded_payload.len), bound(padded_limit));
    try testing.expectEqual(@as(u64, padded_payload.len - 1), bound(padded_limit - 1));
}

test "RFC 6455 §10.4: a compressed message's payload holds the limit and zlib's margin at most" {
    // A payload of the bound is read, since its five bytes after decompression are under the
    // limit. A second message counts its payload from none.
    var at = support.init_deflate(.client, padded_limit);
    var log: Log = .{};
    try support.feed(&at, padded_hello ++ padded_hello, 1, &log);
    try testing.expectEqualStrings("text:Hello;text:Hello;", log.text());
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    // A payload of one byte more fails the connection at the header, before a payload byte,
    // and its decoder goes back to the pool.
    var past = support.init_deflate(.client, padded_limit - 1);
    try support.expect_failure(&past, padded_hello[0..hello_header_len], error.MessageTooBig, 1009);
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    // `receive_into` holds the header to the same bound.
    var into = support.init_deflate(.client, padded_limit - 1);
    var output: [space]u8 = undefined;
    try testing.expectError(error.ConnectionFailed, into.receive_into(padded_hello[0..hello_header_len], &output));
    try testing.expectEqual(@as(?Connection.Failure, error.MessageTooBig), into.failure);
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
}

test "RFC 6455 §10.4: each frame of a compressed message counts toward its payload, and a control frame does not" {
    // The first frame holds the empty blocks and the second "Hello": the bound in all.
    var at = support.init_deflate(.client, padded_limit);
    var log: Log = .{};
    try support.feed(&at, padded_fragments, 1, &log);
    try testing.expectEqualStrings("text:Hello;", log.text());
    // The second frame's header takes the payload one byte past the bound.
    var past = support.init_deflate(.client, padded_limit - 1);
    try support.expect_failure(&past, padded_fragments[0 .. padded_first_frame_len + hello_header_len], error.MessageTooBig, 1009);
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
    // RFC 6455 §5.4: a control frame between two fragments is no part of the message, so its
    // payload byte does not count.
    var between = support.init_deflate(.client, padded_limit);
    var events: Log = .{};
    const bytes = padded_fragments[0..padded_first_frame_len] ++ ping_one_byte ++ padded_fragments[padded_first_frame_len..];
    try support.feed(&between, bytes, 1, &events);
    try testing.expectEqualStrings("text:ping(x);Hello;", events.text());
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
}

test "a compressed message with no free decoder fails the connection with 1011" {
    var first = support.init_deflate(.client, message_len_max);
    const storage = support.pool.storage();
    var second: Connection = undefined;
    second.init(.{ .role = .client, .deflate = .{}, .decoders = storage, .cpu_features = support.cpu });
    var third: Connection = undefined;
    third.init(.{ .role = .client, .deflate = .{}, .decoders = storage, .cpu_features = support.cpu });
    var log: Log = .{};
    // Each of two connections holds a decoder for a message whose end did not arrive.
    try support.feed(&first, hello_fragments[0..5], 1, &log);
    try support.feed(&second, hello_fragments[0..5], 1, &log);
    try testing.expectEqual(@as(usize, 0), storage.free_count());
    try support.expect_failure(&third, hello_compressed, error.DecodersExhausted, 1011);
    // A connection whose transport closes gives its decoder back.
    _ = first.transport_closed();
    try testing.expectEqual(@as(usize, 1), storage.free_count());
    try support.feed(&second, hello_fragments[5..], 1, &log);
    try testing.expectEqual(@as(usize, support.pool_count), storage.free_count());
    try testing.expectEqualStrings("text:Hetext:Hello;", log.text());
}

/// Text that DEFLATE shortens.
const long_text = "colibri compresses each message from an empty window. " ** long_text_repeats;

/// Sends `text` compressed from `sender` in frames of `space_len` bytes at most, `piece_len`
/// bytes of text a call, and feeds each frame to `receiver`. Returns the frames written.
fn send_compressed(sender: *Connection, receiver: *Connection, encoder: *deflate.Encoder, text: []const u8, piece_len: usize, space_len: usize, log: *Log) !usize {
    const key: ?frame.MaskKey = if (sender.role == .client) support.example_key else null;
    var output: [space]u8 = undefined;
    var offset: usize = 0;
    var frames: usize = 0;
    for (0..text.len * calls_per_byte + space) |_| {
        const piece = text[offset..][0..@min(piece_len, text.len - offset)];
        const last = offset + piece.len == text.len;
        const sent = try sender.write_data(output[0..space_len], piece, .{ .kind = .text, .last = last, .mask_key = key, .encoder = encoder });
        offset += sent.consumed;
        if (sent.written > 0) {
            frames += 1;
            // RFC 7692 §6.1: RSV1 is set on the first frame of the message alone.
            const header = (try frame.read_header(output[0..sent.written])).?.header;
            try testing.expectEqual(frames == 1, header.rsv1);
            try testing.expectEqual(sent.ended, header.fin);
        }
        try support.feed(receiver, output[0..sent.written], feed_piece_len, log);
        if (sent.ended) return frames;
    }
    return error.TestUnexpectedResult;
}

test "RFC 6455 §10.4: the limit counts a compressed message's bytes after decompression" {
    var encoder: deflate.Encoder = undefined;
    var sender = support.init_deflate(.server, message_len_max);
    var output: [space]u8 = undefined;
    const sent = try sender.write_data(&output, long_text, .{ .kind = .text, .encoder = &encoder });
    try testing.expect(sent.ended and sent.consumed == long_text.len);
    const bytes = output[0..sent.written];
    // DEFLATE shortens the text, so the payload is under each limit below, and the bytes after
    // decompression alone pass the second.
    try testing.expect(bytes.len < long_text.len - 1);
    var at = support.connection_of(.client, true, long_text.len);
    var log: Log = .{};
    try support.feed(&at, bytes, feed_piece_len, &log);
    try testing.expectEqualStrings("text:" ++ long_text ++ ";", log.text());
    var past = support.connection_of(.client, true, long_text.len - 1);
    try support.expect_failure(&past, bytes, error.MessageTooBig, 1009);
    try testing.expectEqual(@as(usize, support.pool_count), support.pool.storage().free_count());
}

test "RFC 7692 §7.2.1: each role's compressed message is the text at its peer" {
    var encoder: deflate.Encoder = undefined;
    for ([_]connection_module.Role{ .client, .server }) |role| {
        for ([_]usize{ long_text.len, 100, 1 }) |piece_len| {
            var sender = support.init_deflate(role, message_len_max);
            var receiver: Connection = undefined;
            receiver.init(.{
                .role = if (role == .client) .server else .client,
                .deflate = .{},
                .decoders = support.pool.storage(),
                .cpu_features = support.cpu,
            });
            var log: Log = .{};
            const frames = try send_compressed(&sender, &receiver, &encoder, long_text, piece_len, space, &log);
            try testing.expectEqualStrings("text:" ++ long_text ++ ";", log.text());
            try testing.expect(frames >= 1);
            // A second message starts from an empty window (`no_context_takeover`), so its
            // frames are the first one's.
            _ = try send_compressed(&sender, &receiver, &encoder, "Hello", piece_len, space, &log);
            try testing.expectEqualStrings("text:" ++ long_text ++ ";text:Hello;", log.text());
        }
    }
}

test "RFC 7692 §7.2.1: a compressed message leaves in fragments when the space is small" {
    var encoder: deflate.Encoder = undefined;
    var sender = support.init_deflate(.server, message_len_max);
    var receiver: Connection = undefined;
    receiver.init(.{ .role = .client, .deflate = .{}, .decoders = support.pool.storage(), .cpu_features = support.cpu });
    var log: Log = .{};
    const small_space = 24;
    const frames = try send_compressed(&sender, &receiver, &encoder, long_text, long_text.len, small_space, &log);
    try testing.expect(frames > 1);
    try testing.expectEqualStrings("text:" ++ long_text ++ ";", log.text());
}

/// A space that holds a frame of a few payload bytes: less than `long_text` compressed takes.
const short_space = 16;

test "RFC 7692 §7.2.1: a message whose payload already left ends with a frame of no payload" {
    var encoder: deflate.Encoder = undefined;
    for ([_]connection_module.Role{ .client, .server }) |role| {
        const key: ?frame.MaskKey = if (role == .client) support.example_key else null;
        var sender = support.init_deflate(role, message_len_max);
        var receiver: Connection = undefined;
        receiver.init(.{
            .role = if (role == .client) .server else .client,
            .deflate = .{},
            .decoders = support.pool.storage(),
            .cpu_features = support.cpu,
        });
        var log: Log = .{};
        var output: [space]u8 = undefined;
        // The call names the text's end, and its space holds a part of the payload alone.
        const first = try sender.write_data(output[0..short_space], long_text, .{ .kind = .text, .mask_key = key, .encoder = &encoder });
        try testing.expect(first.consumed == long_text.len and first.written > 0 and !first.ended);
        try support.feed(&receiver, output[0..first.written], feed_piece_len, &log);
        // Calls that name no end write the rest of the payload: the encoder ends the block that
        // the first call asked for. The four bytes that RFC 7692 §7.2.1 removes stay held back.
        for (0..space) |_| {
            const more = try sender.write_data(&output, "", .{ .kind = .text, .last = false, .mask_key = key, .encoder = &encoder });
            try testing.expect(!more.ended);
            try support.feed(&receiver, output[0..more.written], feed_piece_len, &log);
            if (more.written == 0) break;
        }
        try testing.expectEqualStrings("text:" ++ long_text, log.text());
        // The call that ends the message has no payload byte left to send. It writes the final
        // fragment with none (RFC 6455 §5.2), which the peer reads as the message's end.
        const last = try sender.write_data(&output, "", .{ .kind = .text, .mask_key = key, .encoder = &encoder });
        try testing.expect(last.ended and last.consumed == 0);
        const read = (try frame.read_header(output[0..last.written])).?;
        try testing.expectEqual(last.written, read.len);
        try testing.expect(read.header.fin and !read.header.rsv1);
        try testing.expectEqual(frame.Opcode.continuation, read.header.opcode);
        try testing.expectEqual(@as(u64, 0), read.header.payload_len);
        try support.feed(&receiver, output[0..last.written], feed_piece_len, &log);
        try testing.expectEqualStrings("text:" ++ long_text ++ ";", log.text());
        // The next message starts as any other does.
        _ = try send_compressed(&sender, &receiver, &encoder, "Hello", "Hello".len, space, &log);
        try testing.expectEqualStrings("text:" ++ long_text ++ ";text:Hello;", log.text());
    }
}

test "RFC 7692 §7.2.3.1: the server writes \"Hello\" as a compressed frame the RFC's reader takes" {
    var encoder: deflate.Encoder = undefined;
    var sender = support.init_deflate(.server, message_len_max);
    var output: [space]u8 = undefined;
    const sent = try sender.write_data(&output, "Hello", .{ .kind = .text, .encoder = &encoder });
    try testing.expect(sent.ended and sent.consumed == "Hello".len);
    const read = (try frame.read_header(output[0..sent.written])).?;
    try testing.expect(read.header.rsv1 and read.header.fin);
    // RFC 7692 §7.2.1: the payload does not end with the four bytes of the empty stored block.
    try testing.expect(!std.mem.endsWith(u8, output[0..sent.written], &constants.protocol.deflate_tail));
    // A compressed message of no bytes holds one byte (RFC 7692 §7.2.3.6).
    const empty = try sender.write_data(&output, "", .{ .kind = .text, .encoder = &encoder });
    try testing.expectEqualSlices(u8, &.{ 0xc1, 0x01, 0x00 }, output[0..empty.written]);
}

test "RFC 7692 §5: a compressed write needs an agreed extension, and one coding a message" {
    var encoder: deflate.Encoder = undefined;
    var output: [space]u8 = undefined;
    var plain = support.init(.server);
    try testing.expectError(error.ExtensionNotAgreed, plain.write_data(&output, "x", .{ .kind = .text, .encoder = &encoder }));
    var connection = support.init_deflate(.server, message_len_max);
    _ = try connection.write_data(&output, "a", .{ .kind = .text, .last = false, .encoder = &encoder });
    try testing.expectError(error.MessageInProgress, connection.write_data(&output, "b", .{ .kind = .text }));
    // Space for a header and the four bytes held back, and no more, holds no frame.
    try testing.expectError(error.NoSpaceLeft, connection.write_data(output[0..6], "b", .{ .kind = .text, .encoder = &encoder }));
}

/// A compressed binary message whose block stays open, so the four bytes a receiver appends
/// decode as matches: `deflate.zig`'s tests say how the payload is built.
const open_block = "\xc2\x14" ++ "\x00\x01\x00\xfe\xff\x61\xec\xc1\x81\x00\x00\x00\x00\x80\x20\x7f\xeb\x07\xa9\xe0";
/// The bytes of that message, each one "a".
const open_block_len = 2599;

test "RFC 7692 §7.2.2: the four appended bytes may decode to more bytes than a call's space" {
    var whole = support.init_deflate(.client, open_block_len);
    var cut = support.init_deflate(.client, open_block_len);
    try support.expect_events(&whole, &cut, open_block, "binary:" ++ "a" ** open_block_len ++ ";");
    try testing.expectEqual(support.pool_count, support.pool.storage().free_count());
    // RFC 6455 §10.4: the limit counts the bytes that the four bytes decode to.
    var small = support.init_deflate(.client, open_block_len - 1);
    try support.expect_failure(&small, open_block, error.MessageTooBig, 1009);
    try testing.expectEqual(support.pool_count, support.pool.storage().free_count());
}

test "RFC 6455 §5.5.1: the peer's Close frame gives a compressed message's decoder back" {
    var connection = support.init_deflate(.client, message_len_max);
    var log: Log = .{};
    // The first fragment of RFC 7692 §7.2.3.2's message, and then a Close frame.
    const first_fragment_len = 5;
    try support.feed(&connection, hello_fragments[0..first_fragment_len], 1, &log);
    try testing.expectEqual(support.pool_count - 1, support.pool.storage().free_count());
    try support.feed(&connection, &.{ 0x88, 0x00 }, 1, &log);
    try testing.expectEqualStrings("text:Heclose();", log.text());
    try testing.expectEqual(support.pool_count, support.pool.storage().free_count());
}

test "RFC 7692 §7.2.2: a client refuses a distance past the window that the server named" {
    // A stored block of 300 bytes, then a match of three bytes at distance 257: `deflate.zig`'s
    // tests say how the payload is built.
    const far = "\xc2\x7e\x01\x35" ++ "\x00\x2c\x01\xd3\xfe" ++ "a" ** 300 ++ "\x02\x06\x00\x00";
    support.pool.init();
    var connection: Connection = undefined;
    connection.init(.{
        .role = .client,
        .deflate = .{ .peer_window_bits = constants.protocol.window_bits_min },
        .decoders = support.pool.storage(),
        .cpu_features = support.cpu,
    });
    try support.expect_failure(&connection, far, error.DeflateCorrupt, 1007);
    // A connection whose server named no window reads the message.
    var full = support.init_deflate(.client, message_len_max);
    var log: Log = .{};
    try support.feed(&full, far, far.len, &log);
    try testing.expectEqualStrings("binary:" ++ "a" ** 303 ++ ";", log.text());
}
