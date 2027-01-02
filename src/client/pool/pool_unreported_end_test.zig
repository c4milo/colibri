//! The tests of `ConnectionPool.has_unreported_end` for a connection that ends with nothing to send.
//! `fake_host_wait_test.zig` in `src/colibri/` has those for a request that its connection refuses.
const std = @import("std");
const tls_provider = @import("tls_provider");
const support = @import("../connection/connection_test_support.zig");
const tls_support = @import("../connection/connection_tls_test_support.zig");
const plain_support = @import("../connection/plain_provider_test_support.zig");
const connection_tls = @import("../connection/connection_tls.zig");
const quic_support = @import("../quic/quic_test_support.zig");
const pool_module = @import("pool.zig");
const quic_fixture = @import("pool_quic_test_support.zig");

const testing = std.testing;

/// The pool under test and its configuration, outside any stack frame. Test-only.
const Pool = pool_module.ConnectionPool(.{ .quic = false });
var pool: Pool align(@alignOf(Pool)) = undefined;
var pool_memory: [Pool.memory_bytes(.{})]u8 align(Pool.memory_alignment) = undefined;
var config: pool_module.Config align(@alignOf(pool_module.Config)) = undefined;
/// The provider that stands in for a finished handshake. Test-only.
var plain: plain_support.PlainProvider align(@alignOf(plain_support.PlainProvider)) = undefined;
var output: [support.buffer_len]u8 = undefined;
var input: [input_len]u8 = undefined;
const input_len = 128;

const https_port: u16 = 443;
/// An IPv4 host, its four bytes alike. No test opens a socket to it. Test-only.
const ipv4_len: usize = 4;
const host_octet: u8 = 0x7f;
const host: [ipv4_len]u8 = @splat(host_octet);
const addresses = [_]pool_module.Address{pool_module.Address.init(&host, 0)};

/// A server's fatal handshake_failure (RFC 9846 §6).
const alert_level_fatal: u8 = 2;
const handshake_failure = [_]u8{ alert_level_fatal, @intFromEnum(tls_provider.Alert.handshake_failure) };

/// Starts the connection that `exchange` opens. Test-only.
fn start(exchange: *support.Exchange) !pool_module.ConnectionHandle {
    config = .{ .cpu_features = .none(), .tls = tls_support.client_values("localhost"), .protocols = .{ .h3 = false, .h2 = false }, .authority = support.authority };
    try pool.init(&pool_memory, &config, &.{ .addresses = &addresses, .port = https_port }, null);
    _ = try pool.request(&exchange.request, &exchange.response);
    const connection = next().?.open.connection;
    try pool.start_tcp(connection, support.now_seconds, null);
    return connection;
}

fn next() ?pool_module.Event {
    return pool.receive(.none, support.now_ns).event;
}

/// Writes all that the connection has to send, and reads each event. Test-only.
fn settle(connection: pool_module.ConnectionHandle) void {
    for (0..support.events_max) |_| {
        const sent = pool.send_stream(connection, &output, support.now_ns);
        if (next() == null and sent == 0) return;
    }
    unreachable;
}

/// The connection reads a fatal alert, and reports no event. Test-only.
fn receive_alert(connection: pool_module.ConnectionHandle) !void {
    const record = try plain_support.seal(plain_support.content_alert, &handshake_failure, &input);
    try testing.expectEqual(null, pool.receive(.{ .stream = .{ .connection = connection, .bytes = record } }, support.now_ns).event);
    try testing.expectEqual(0, pool.send_stream(connection, &output, support.now_ns));
}

/// Expects an end to report, reads every event, and expects no end after that. Returns whether the
/// pool asked for another connection. Test-only.
fn expect_reported(connection: pool_module.ConnectionHandle) !bool {
    try testing.expect(pool.has_unreported_end());
    try testing.expectEqual(connection, next().?.close);
    var opens = false;
    while (next()) |reported| opens = opens or reported == .open;
    try testing.expect(!pool.has_unreported_end());
    return opens;
}

test "design §8 step 177: an alert in the handshake leaves the end of the connection to report" {
    var exchange: support.Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{} };
    const connection = try start(&exchange);
    settle(connection);
    try testing.expect(!pool.has_unreported_end());
    try receive_alert(connection);
    try testing.expect(!try expect_reported(connection));
    try testing.expectEqual(.refused, exchange.response.result);
}

/// Starts a connection whose handshake is complete, and sends the request of `exchange`. Test-only.
fn start_open(exchange: *support.Exchange) !pool_module.ConnectionHandle {
    const connection = try start(exchange);
    settle(connection);
    plain = .{ .alpn = tls_provider.constants.protocol.alpn_http_1_1 };
    try testing.expect(connection_tls.attach_provider(&pool.tcp[connection.slot], plain.provider()));
    // The pool did not see this change, so it must read its connections again.
    pool.quiet = null;
    settle(connection);
    try testing.expect(!pool.has_unreported_end());
    return connection;
}

test "design §8 step 177: an alert after a GET went out leaves the end of the connection to report" {
    var exchange: support.Exchange = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{} };
    const connection = try start_open(&exchange);
    // RFC 9110 §9.2.2: a GET can go out again, so the pool keeps it and reports no end of it.
    try receive_alert(connection);
    try testing.expect(try expect_reported(connection));
    try testing.expectEqual(.pending, exchange.response.result);
}

test "design §8 step 177: a connection that ended has nothing to report while the program holds a piece" {
    var body: [16]u8 = undefined;
    var exchange: support.Exchange = .{ .request = .{ .method = "GET", .path = "/", .streamed = .{ .response = true } }, .response = .{ .body = &body } };
    const connection = try start_open(&exchange);
    const record = try plain_support.seal(plain_support.content_application_data, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello", &input);
    try testing.expect(pool.receive(.{ .stream = .{ .connection = connection, .bytes = record } }, support.now_ns).event.? == .headers);
    const piece = next().?.body;
    pool.transport_closed(connection);
    try testing.expect(!pool.has_unreported_end());
    pool.release_body(piece.id);
    try testing.expect(pool.has_unreported_end());
}

/// RFC 9000 §17.2.1: the first byte of a long header, whose other bits can have any value.
const long_header: u8 = 0x80;
/// RFC 9000 §15: a version of the form 0x?a?a?a?a exists in no implementation.
const unknown_version: u32 = 0x1a1a1a1a;

/// Writes a Version Negotiation packet that answers `initial` and names no version that the client
/// has (RFC 9000 §17.2.1). It returns the packet's length. Test-only.
fn version_negotiation(initial: []const u8, packet: []u8) usize {
    const ids_at = 5;
    const destination = initial[ids_at + 1 ..][0..initial[ids_at]];
    const source_at = ids_at + 1 + destination.len;
    const source = initial[source_at + 1 ..][0..initial[source_at]];
    var writer: std.Io.Writer = .fixed(packet);
    // The long header with version 0. The two connection IDs change places.
    writer.writeAll(&.{ long_header, 0, 0, 0, 0, @intCast(source.len) }) catch unreachable;
    writer.writeAll(source) catch unreachable;
    writer.writeByte(@intCast(destination.len)) catch unreachable;
    writer.writeAll(destination) catch unreachable;
    writer.writeInt(u32, unknown_version, .big) catch unreachable;
    return writer.end;
}

test "design §8 step 177: a Version Negotiation packet leaves the end of the QUIC connection to report" {
    try quic_fixture.start(&quic_support.alpn_h3, quic_fixture.values_at(https_port), true);
    var exchange = quic_fixture.get(&quic_fixture.bodies[0]);
    _ = try quic_fixture.pool.request(&exchange.request, &exchange.response);
    try quic_fixture.collect();
    const initial = quic_fixture.pool.send_datagram(&quic_fixture.datagram, quic_support.now_ns).?;
    const len = version_negotiation(initial.bytes, &input);
    try testing.expect(!quic_fixture.pool.has_unreported_end());
    const from = quic_fixture.pool.quic_link.to;
    const received = quic_fixture.pool.receive(.{ .datagram = .{ .bytes = input[0..len], .from = from } }, quic_support.now_ns);
    try testing.expectEqual(null, received.event);
    try testing.expect(quic_fixture.pool.has_unreported_end());
    while (quic_fixture.pool.receive(.none, quic_support.now_ns).event) |_| {}
    try testing.expect(!quic_fixture.pool.has_unreported_end());
}

test "RFC 9000 §10.2: a QUIC connection has nothing to report in its closing period" {
    try quic_fixture.start(&quic_support.alpn_h3, quic_fixture.values_at(https_port), true);
    var exchange = quic_fixture.get(&quic_fixture.bodies[0]);
    _ = try quic_fixture.pool.request(&exchange.request, &exchange.response);
    try quic_fixture.collect();
    try quic_fixture.pump(quic_support.rounds_default);
    try testing.expectEqual(.response, exchange.response.result);
    quic_fixture.pool.shutdown();
    while (quic_fixture.pool.receive(.none, quic_support.now_ns).event) |_| {}
    // The datagram with the CONNECTION_CLOSE starts the period.
    while (quic_fixture.pool.send_datagram(&quic_fixture.datagram, quic_support.now_ns)) |_| {}
    try testing.expectEqual(.closing, quic_fixture.pool.quic.transport.termination.state);
    // The period ends at a deadline, so a host waits for it.
    try testing.expectEqual(.running, quic_fixture.pool.quic_link.state);
    try testing.expect(quic_fixture.pool.deadline_ns() != null);
    try testing.expect(!quic_fixture.pool.has_unreported_end());
}
