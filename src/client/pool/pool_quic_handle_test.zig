//! Tests of two calls of the pool with the handle of its QUIC connection (decision 125):
//! `send_stream`, and `transport_closed` while that connection's `close` is unreported.
//! Split from `pool_quic_flow_test.zig` for length.
const std = @import("std");
const quic_support = @import("../quic/quic_test_support.zig");
const fixture = @import("pool_quic_test_support.zig");
const pool_support = @import("pool_test_support.zig");
const pool_module = @import("pool.zig");
const pool_links = @import("pool_links.zig");

const testing = std.testing;
const pool = &fixture.pool;
const bodies = &fixture.bodies;

/// The bytes a test offers `send_stream`, and the byte it fills them with first. Test-only.
const output_len = 64;
const guard_byte = 0xa5;

test "decision 125: send_stream with the handle of the QUIC connection writes no byte and returns 0" {
    try fixture.start(&quic_support.alpn_h3, fixture.values_at(fixture.https_port), true);
    var exchange = fixture.get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try fixture.pump(quic_support.rounds_default);
    try testing.expectEqual(pool_module.Phase.open, pool.phase(pool_support.slot_of(pool, .quic)));
    var output: [output_len]u8 = @splat(guard_byte);
    try testing.expectEqual(0, pool.send_stream(pool_support.connection_of(pool, .quic), &output, quic_support.now_ns));
    try testing.expectEqual(null, std.mem.indexOfNone(u8, &output, &.{guard_byte}));
}

test "decision 125: transport_closed for a connection whose close is unreported leaves no close to report" {
    try fixture.start(&quic_support.alpn_h3, fixture.values_at(fixture.https_port), true);
    var exchange = fixture.get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try fixture.pump(quic_support.rounds_default);
    try testing.expectEqual(.response, exchange.response.result);
    const handle = pool_support.connection_of(pool, .quic);
    // The pool ends the link of a connection that is over, and has its `close` to report. `receive`
    // reports one event a call, so a program may make a call before it reads that `close`.
    pool_links.finish_link(pool, handle.slot);
    try testing.expect(pool.quic_link.close_unreported);
    pool.transport_closed(handle);
    try testing.expect(!pool.quic_link.close_unreported);
    try fixture.collect();
    try testing.expectEqual(null, fixture.nth(.close, 0));
}

test "decision 125: transport_closed with the handle of an earlier connection keeps the unreported close" {
    try fixture.start(&quic_support.alpn_h3, fixture.values_at(fixture.https_port), true);
    var exchange = fixture.get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try fixture.pump(quic_support.rounds_default);
    var earlier = pool_support.connection_of(pool, .quic);
    pool_links.finish_link(pool, earlier.slot);
    earlier.generation -%= 1;
    pool.transport_closed(earlier);
    try testing.expect(pool.quic_link.close_unreported);
}
