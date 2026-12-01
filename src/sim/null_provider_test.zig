//! The test of the null provider's seal of several records in one call (decision 182), beside
//! `null_provider.zig`, which holds its other tests and stays under 500 lines.
const std = @import("std");
const tls_provider = @import("tls_provider");
const null_provider = @import("null_provider.zig");
const constants = @import("constants.zig");

const testing = std.testing;
const NullProvider = null_provider.NullProvider;
const header_len = tls_provider.constants.protocol.record_header_len;
const record_plaintext_len_max = tls_provider.constants.protocol.record_plaintext_len_max;

/// The plaintext of the third record, after two records of the most plaintext.
const third_record_len: usize = 100;
/// The records the run takes.
const records: usize = 3;
const plaintext_len: usize = (records - 1) * record_plaintext_len_max + third_record_len;
/// Byte `i` of the plaintext is `i % pattern_modulus`. The modulus is prime, so a body moved
/// over another, or a header or a tag written over a body, shows.
const pattern_modulus: usize = 251;

var output: [records * (record_plaintext_len_max + constants.record_overhead_len)]u8 = undefined;
var plaintext: [plaintext_len]u8 = undefined;

test "decision 182: a run of several records is sealed where it lies, and each record opens to its part" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    const view = endpoint.provider();
    for (output[header_len..][0..plaintext_len], 0..) |*octet, index| octet.* = @intCast(index % pattern_modulus);
    const written = try view.encrypt_record(&output, plaintext_len);
    try testing.expectEqual(plaintext_len + records * constants.record_overhead_len, written);
    var consumed: usize = 0;
    var opened_len: usize = 0;
    for (0..records) |_| {
        const opened = try view.decrypt_record(output[consumed..written], plaintext[opened_len..]);
        try testing.expectEqual(tls_provider.Content.application_data, opened.content);
        consumed += opened.consumed;
        opened_len += opened.plaintext_len;
    }
    try testing.expectEqual(written, consumed);
    try testing.expectEqual(plaintext_len, opened_len);
    for (plaintext, 0..) |octet, index| try testing.expectEqual(index % pattern_modulus, octet);
}
