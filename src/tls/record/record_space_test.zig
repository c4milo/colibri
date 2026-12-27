//! The tests of the space a seal keeps for a KeyUpdate (`record_provider.zig`). chapulin's `seal`
//! writes one beside its records when the peer asked for an answer (RFC 9846 §4.7.3) or when an
//! AES-GCM write key reaches its limit (RFC 9846 §5.5), and the provider puts it in front of them.
//! chapulin's `seal_len_max` keeps the space only then, so an output that holds one record takes it
//! whole (chapulin's decision 253). A
//! client and a server of the library's TCP object run against each other in memory
//! (`record_test_support.zig`). `record_keylog_test.zig` holds the tests of a peer's request.
const std = @import("std");
const tls_provider = @import("tls_provider");
const stdx = @import("stdx");
const chapulin = stdx.crypto.tls;
const support = @import("record_test_support.zig");

const testing = std.testing;
const client = &support.client;
const to_server = &support.to_server;

/// Space for one short record, which a KeyUpdate's space takes part of.
const space_len: usize = 100;
/// The bytes a record adds to its plaintext: its header, its content type and its tag.
const overhead_len: usize = chapulin.c.REC_OVERHEAD;
/// The records one AES-GCM write key seals at most (chapulin's `public_sizes.h`).
const aes_gcm_records_max: u64 = chapulin.c.REC_AES_GCM_RECORDS_MAX;

test "an output that holds one record takes it whole while no KeyUpdate may be due" {
    try support.configure(support.web_pki, .{});
    try support.handshake_both(null);
    const sender = client.provider();
    try testing.expectEqual(space_len - overhead_len, sender.writable_len(space_len));
    const plaintext: [space_len - overhead_len]u8 = @splat('x');
    const sealed = try support.seal(sender, &plaintext, to_server.free()[0..space_len]);
    try testing.expectEqual(plaintext.len, sealed.consumed);
    try testing.expectEqual(space_len, sealed.written);
}

test "RFC 9846 §5.5: the seal that changes an AES-GCM write key at its limit takes the space for the KeyUpdate, and the next seal keeps none" {
    // ChaCha20-Poly1305's key has no such limit here (chapulin's `public_sizes.h`).
    if (!support.holds_aes_gcm(support.crypto)) return error.SkipZigTest;
    // Each AES-GCM key seals the same records at most, so one suite runs: 2^24 seals take seconds.
    const order = [_]u16{tls_provider.constants.protocol.cipher_suite_aes_128_gcm_sha256};
    try support.configure(support.web_pki, .{ .suites = support.order_of(&order) });
    try support.handshake_both(null);
    try testing.expectEqual(order[0], client.provider().negotiated_parameters().?.cipher_suite);
    try expect_key_change(client.provider());
}

/// Seals one byte a record through every sequence number of the client's AES-GCM write key but
/// the last, which goes to the KeyUpdate of its change (chapulin's `public_sizes.h`). The next
/// seal's space then counts that KeyUpdate's record, and the seal after it keeps no space.
fn expect_key_change(sender: tls_provider.Provider) !void {
    var output: [space_len]u8 = @splat('x');
    for (0..aes_gcm_records_max - 1) |_| _ = try sender.encrypt_record(&output, 1);
    const space = overhead_len + 1 + chapulin.key_update_record_len;
    try testing.expectEqual(1, sender.writable_len(space));
    try testing.expectEqual(0, sender.writable_len(space - 1));
    // The KeyUpdate's record and then the record of data, in the space that `writable_len` kept.
    try testing.expectEqual(space, try sender.encrypt_record(output[0..space], 1));
    try testing.expectEqual(space_len - overhead_len, sender.writable_len(space_len));
}

test "decision 182: a seal of more plaintext than writable_len counts changes nothing, and the most it counts goes out whole" {
    try support.configure(support.web_pki, .{});
    try support.handshake_both(null);
    const sender = client.provider();
    var output: [space_len]u8 = @splat('x');
    const most = sender.writable_len(output.len);
    try testing.expectError(error.NoSpaceLeft, sender.encrypt_record(&output, most + 1));
    const kept: [space_len]u8 = @splat('x');
    try testing.expectEqualSlices(u8, &kept, &output);
    // The records are sealed where the plaintext lies, from the output's first byte.
    try testing.expectEqual(output.len, try sender.encrypt_record(&output, most));
    to_server.* = .{};
    @memcpy(to_server.free()[0..output.len], &output);
    to_server.len = output.len;
    const opened = try support.open_all(support.server.provider(), to_server, &support.scratch);
    try testing.expectEqualSlices(u8, kept[0..most], support.scratch[0..opened]);
}
