//! The tests of a pool's quiet record (`pool_calls.zig`, design §8 step 103). A `receive` with no
//! input that reports nothing keeps the record, and a later `receive` before the record's end reads
//! no connection. Three tests make one call, or pass one instant, that changes what the pool
//! reports, and require the next `receive` to report it. In them the pool offers QUIC first, and
//! the program does not start the QUIC connection that its `open` event asks for. The last test
//! requires a pool with a running QUIC connection to keep no record.
const std = @import("std");
const support = @import("../connection/connection_test_support.zig");
const quic_support = @import("../quic/quic_test_support.zig");
const fixture = @import("pool_quic_test_support.zig");
const pool_module = @import("pool.zig");

const testing = std.testing;
const Exchange = support.Exchange;
const Transport = pool_module.Transport;
const pool = &fixture.pool;

/// The exchange each test requests, outside any stack frame, because the pool keeps its
/// pointers. Test-only.
var exchange: Exchange align(@alignOf(Exchange)) = undefined;

/// Requests one GET, and takes the QUIC `open` event without a call of `start_quic`. The next
/// `receive` reports nothing, so the pool keeps the quiet record.
fn open_quic_unstarted() !void {
    exchange = fixture.get(&fixture.bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    const opened = pool.receive(.none, quic_support.now_ns).event orelse return error.TestUnexpectedResult;
    try testing.expectEqual(Transport.quic, opened.open.transport);
    try testing.expectEqual(null, pool.receive(.none, quic_support.now_ns).event);
}

/// The transport of the `open` event that the next `receive` at `now_ns` reports.
fn next_open(now_ns: u64) !Transport {
    const reported = pool.receive(.none, now_ns).event orelse return error.TestUnexpectedResult;
    return reported.open.transport;
}

test "RFC 7838 §2.2: an alternative that goes stale while an exchange waits lets TCP open" {
    const fresh_until_ns = quic_support.now_ns + 1;
    const alternative: pool_module.Alternative = .{ .port = fixture.alternative_port, .fresh_until_ns = fresh_until_ns };
    try fixture.start(&quic_support.alpn_h3, .{ .addresses = &fixture.addresses, .port = fixture.https_port, .alternative = alternative }, false);
    try open_quic_unstarted();
    // RFC 9114 §3.1: a client that may not use QUIC uses TCP. No call comes between.
    try testing.expectEqual(Transport.tcp, try next_open(fresh_until_ns));
}

test "RFC 9460 §7.1.2: once set_destination drops the HTTPS record that named h3, TCP opens" {
    const record: pool_module.HttpsRecord = .{ .h3 = true };
    try fixture.start(&quic_support.alpn_h3, .{ .addresses = &fixture.addresses, .port = fixture.https_port, .https_record = record }, false);
    try open_quic_unstarted();
    pool.set_destination(&fixture.values_at(fixture.https_port));
    try testing.expectEqual(Transport.tcp, try next_open(quic_support.now_ns));
}

test "RFC 9114 §3.1: with a fallback delay of 0, TCP opens beside QUIC once start_quic returns" {
    var given = fixture.configured(true);
    given.fallback_delay_ns = 0;
    try fixture.start_configured(&quic_support.alpn_h3, fixture.values_at(fixture.https_port), given, fixture.receive_storage());
    try open_quic_unstarted();
    try pool.start_quic(support.now_seconds, quic_support.now_ns, null);
    try testing.expectEqual(Transport.tcp, try next_open(quic_support.now_ns));
}

test "a pool with a running QUIC connection keeps no quiet record, so each receive reads it" {
    try fixture.start(&quic_support.alpn_h3, fixture.values_at(fixture.https_port), true);
    exchange = fixture.get(&fixture.bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    // The fixture starts QUIC on its `open` event, and its handshake waits for the server.
    try fixture.collect();
    try testing.expectEqual(.running, pool.quic_link.state);
    try testing.expectEqual(null, pool.receive(.none, quic_support.now_ns).event);
    try testing.expectEqual(null, pool.quiet);
}
