//! chapulin's decision 316 through colibri's suite: a space refuses a packet number that is not
//! above the last one it sealed (RFC 9000 §12.3). Split out of `quic_test.zig` for length.
const std = @import("std");
const crypto = @import("crypto");
const support = @import("quic_test_support.zig");

const testing = std.testing;
const client = &support.client;
const server = &support.server;

/// A payload long enough for RFC 9001 §5.4.2's header protection sample.
const payload = "a payload colibri frames, 32 oct";

/// Seals one 1-RTT packet numbered `number` with `suite`.
fn seal(suite: crypto.Suite, number: u32) !usize {
    var header_storage: [support.packet.len]u8 = undefined;
    const header = try support.short_header(number, false, &header_storage);
    return suite.vtable.seal(suite.context, .{ .level = .application, .version = .v1, .packet_number = number, .header = header, .packet_number_len = support.packet_number_len, .payload = payload }, &support.packet);
}

test "design §8 step 116: a space refuses a packet number that is not above the last one it sealed" {
    try support.configure(support.web_pki, .{});
    try support.handshake_both(null);
    const suite = client.suite();
    _ = try seal(suite, 4);
    // RFC 9000 §12.3: the number sealed last, and a lower one. chapulin answers each as it answers
    // RFC 9001 §6.6's limit, so the suite gives that error.
    try testing.expectError(error.ConfidentialityLimitReached, seal(suite, 4));
    try testing.expectError(error.ConfidentialityLimitReached, seal(suite, 3));
    // A refused seal spends no number, and each endpoint's space counts alone.
    _ = try seal(suite, 5);
    _ = try seal(server.suite(), 4);
    client.close();
    server.close();
}
