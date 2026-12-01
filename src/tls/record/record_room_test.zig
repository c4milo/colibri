//! The tests of the room a seal keeps for a KeyUpdate (`record_provider.zig`). chapulin's `seal`
//! writes one beside its records when the peer asked for an answer (RFC 9846 §4.7.3) or when an
//! AES-GCM write key nears its limit (RFC 9846 §5.5), and the provider puts it in front of them.
//! The provider keeps the room only then, so an output that holds one record takes it whole. A
//! client and a server of the library's TCP object run against each other in memory
//! (`record_test_support.zig`). `record_keylog_test.zig` holds the tests of a peer's request.
const std = @import("std");
const stdx = @import("stdx");
const chapulin = stdx.crypto.tls;
const support = @import("record_test_support.zig");

const testing = std.testing;
const client = &support.client;
const to_server = &support.to_server;

/// Room for one short record, which a KeyUpdate's room takes part of.
const room_len: usize = 100;
/// The bytes a record adds to its plaintext: its header, its content type and its tag.
const overhead_len: usize = chapulin.c.REC_OVERHEAD;
/// The records one AES-GCM write key seals at most (chapulin's `public_sizes.h`).
const aes_gcm_records_max: u64 = chapulin.c.REC_AES_GCM_RECORDS_MAX;
/// Plaintext that goes out in three records of chapulin's largest plaintext, the last one short.
const three_records_len: usize = 40_000;
const records_of_three: u64 = 3;

test "an output that holds one record takes it whole while no KeyUpdate may be owed" {
    try support.configure(support.web_pki, .{});
    try support.handshake_both(null);
    const sender = client.provider();
    try testing.expectEqual(room_len - overhead_len, sender.writable_len(room_len));
    const plaintext: [room_len - overhead_len]u8 = @splat('x');
    const sealed = try support.seal(sender, &plaintext, to_server.free()[0..room_len]);
    try testing.expectEqual(plaintext.len, sealed.consumed);
    try testing.expectEqual(room_len, sealed.written);
}

test "RFC 9846 §5.5: the records sealed under a key are counted, and past half of an AES-GCM key's limit a seal keeps room for its change" {
    for (support.suites_held()) |suite| {
        const order = [_]u16{suite};
        try support.configure(support.web_pki, .{ .suites = support.order_of(&order) });
        try support.handshake_both(null);
        const sender = client.provider();
        _ = try support.seal(sender, "hello", to_server.free());
        try testing.expectEqual(1, client.state.records_sealed);
        const long: [three_records_len]u8 = @splat('x');
        const whole = try support.seal(sender, &long, to_server.free());
        try testing.expectEqual(long.len, whole.consumed);
        try testing.expectEqual(1 + records_of_three, client.state.records_sealed);
        // One record short of half the limit, no seal changes the key yet.
        const half = aes_gcm_records_max >> 1;
        client.state.records_sealed = half - 1;
        try testing.expectEqual(room_len - overhead_len, sender.writable_len(room_len));
        // ChaCha20-Poly1305's key has no such limit, so its seal keeps no room at half.
        client.state.records_sealed = half;
        const kept: usize = if (suite == support.chacha) 0 else chapulin.key_update_record_len;
        try testing.expectEqual(room_len - overhead_len - kept, sender.writable_len(room_len));
    }
}

test "decision 182: a seal of more plaintext than writable_len counts changes nothing, and the most it counts goes out whole" {
    try support.configure(support.web_pki, .{});
    try support.handshake_both(null);
    const sender = client.provider();
    var output: [room_len]u8 = @splat('x');
    const most = sender.writable_len(output.len);
    try testing.expectError(error.NoSpaceLeft, sender.encrypt_record(&output, most + 1));
    const kept: [room_len]u8 = @splat('x');
    try testing.expectEqualSlices(u8, &kept, &output);
    // The records are sealed where the plaintext lies, from the output's first byte.
    try testing.expectEqual(output.len, try sender.encrypt_record(&output, most));
    to_server.* = .{};
    @memcpy(to_server.free()[0..output.len], &output);
    to_server.len = output.len;
    const opened = try support.open_all(support.server.provider(), to_server, &support.scratch);
    try testing.expectEqualSlices(u8, kept[0..most], support.scratch[0..opened]);
}
