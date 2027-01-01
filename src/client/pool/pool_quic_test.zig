//! The tests of the pool to one origin (`pool.zig`, `pool_events.zig`) with QUIC offered. Under
//! `.quic`, QUIC goes first, and TCP opens after it fails or the fallback delay passes. Under
//! `.tcp`, the default, TCP goes first and QUIC opens once it fails. The first handshake to
//! complete takes the exchanges, and an exchange refused by a draining connection moves. The h3
//! server of `quic_test_support.zig` answers in the same process, through
//! `pool_quic_test_support.zig`.
const std = @import("std");
const quic = @import("quic");
const h3 = @import("h3");
const connection_support = @import("../connection/connection_test_support.zig");
const quic_support = @import("../quic/quic_test_support.zig");
const quic_connection = @import("../quic/quic_connection.zig");
const fixture = @import("pool_quic_test_support.zig");
const pool_module = @import("pool.zig");
const pool_support = @import("pool_test_support.zig");
const pool_events = @import("pool_events.zig");
const pool_links = @import("pool_links.zig");
const event = @import("../event.zig");
const constants = @import("../constants.zig");

const testing = std.testing;
const Transport = pool_module.Transport;
const pool = &fixture.pool;
const bodies = &fixture.bodies;
const start = fixture.start;
const values_at = fixture.values_at;
const get = fixture.get;
const collect = fixture.collect;
const pump = fixture.pump;
const deliver = fixture.deliver;
const nth = fixture.nth;
const opened = fixture.opened;
const addresses = fixture.addresses;
const https_port = fixture.https_port;
const other_port = fixture.other_port;
const alternative_port = fixture.alternative_port;
const fallback_delay_ns = fixture.fallback_delay_ns;
const rounds_before_fallback = fixture.rounds_before_fallback;
const rounds_past_probe = fixture.rounds_past_probe;
const datagrams_per_round_max = fixture.datagrams_per_round_max;

test "RFC 9114 §3.1: with h3 offered, QUIC opens first and carries the exchange, and TCP never opens" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    var exchange = get(&bodies[0]);
    const id = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.quic, opened(0).?.transport);
    try testing.expectEqual(https_port, opened(0).?.to.port);
    // RFC 9000 §9: the connection's datagrams go to the address and port the pool opened.
    const first = pool.send_datagram(&fixture.datagram, quic_support.now_ns).?;
    try testing.expect(first.to.eql(&opened(0).?.to));
    try quic_support.server_receive(@constCast(first.bytes));
    try pump(quic_support.rounds_default);
    try testing.expectEqual(event.Protocol.h3, nth(.connected, 0).?.connected.protocol);
    try testing.expectEqual(id, nth(.finished, 0).?.finished.id);
    try testing.expectEqualStrings("hello", exchange.response.body_received());
    try testing.expectEqual(null, opened(1));
}

/// A pool as `start` makes it, with `tcp_connections` TCP slots and the default preference: TCP
/// first (decision 117 as amended).
fn start_tcp_first(tcp_connections: u16) !void {
    var given = fixture.configured(true);
    given.protocols = .{};
    given.tcp_connections = tcp_connections;
    try fixture.start_configured(&quic_support.alpn_h3, values_at(https_port), given, fixture.receive_storage());
}

test "decision 117 as amended: by default TCP opens first, and no QUIC opens while its handshake runs" {
    try start_tcp_first(1);
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(0).?.transport);
    try testing.expectEqual(https_port, opened(0).?.to.port);
    // No delay opens QUIC beside TCP, so the pool names no fallback instant.
    try testing.expectEqual(null, pool.deadline_ns());
    try pump(rounds_before_fallback + 1);
    try testing.expectEqual(null, opened(1));
    try testing.expectEqual(.pending, exchange.response.result);
}

test "decision 117 as amended: by default QUIC opens once TCP fails, and carries the exchange" {
    try start_tcp_first(1);
    var exchange = get(&bodies[0]);
    const id = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(0).?.transport);
    // The connect fails, as a refused one does.
    pool.transport_closed(pool_support.connection_of(pool, .tcp));
    try collect();
    try testing.expectEqual(Transport.quic, opened(1).?.transport);
    // TCP failed, so no fallback delay opens it again beside QUIC.
    try testing.expectEqual(null, pool.fallback_at_ns);
    try pump(quic_support.rounds_default);
    try testing.expectEqual(event.Protocol.h3, nth(.connected, 0).?.connected.protocol);
    try testing.expectEqual(id, nth(.finished, 0).?.finished.id);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(null, opened(2));
}

test "decision 117 as amended: by default QUIC opens once TCP fails, though another TCP slot is free" {
    try start_tcp_first(fixture.tcp_connections_two);
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(0).?.transport);
    pool.transport_closed(opened(0).?.connection);
    try collect();
    // The second slot waits: TCP failed once in this attempt, so QUIC goes next.
    try testing.expectEqual(Transport.quic, opened(1).?.transport);
    try pump(quic_support.rounds_default);
    try testing.expectEqual(.response, exchange.response.result);
    try testing.expectEqual(null, opened(2));
}

test "RFC 9114 §3.1: a QUIC handshake whose server speaks no h3 fails, and TCP opens" {
    try start(&quic_support.alpn_other, values_at(https_port), true);
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try pump(quic_support.rounds_default);
    try testing.expectEqual(Transport.tcp, opened(1).?.transport);
    try testing.expectEqual(pool_module.Phase.handshake, pool.phase(pool_support.slot_of(pool, .tcp)));
    try testing.expectEqual(.pending, exchange.response.result);
    // The fallback delay counts only while QUIC's handshake runs, and QUIC's failed.
    try pump(rounds_before_fallback);
    try testing.expect(!pool.fallback);
}

test "RFC 9114 §3.1: TCP opens beside a QUIC handshake once the fallback delay passes, and not before" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    fixture.blocked = true;
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    const fallback_at = quic_support.now_ns + fallback_delay_ns;
    try testing.expect(pool.deadline_ns().? <= fallback_at);
    try pump(rounds_before_fallback);
    try testing.expectEqual(fallback_at, pool.deadline_ns().?);
    quic_support.now_ns = fallback_at - 1;
    try collect();
    try testing.expectEqual(null, opened(1));
    quic_support.now_ns = fallback_at;
    pool.on_instant(fallback_at);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(1).?.transport);
}

test "the first handshake to complete takes the exchange, and the transport still opening closes" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    fixture.blocked = true;
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try pump(rounds_before_fallback + 1);
    try testing.expectEqual(Transport.tcp, opened(1).?.transport);
    // QUIC's datagrams get through before the test starts TCP, so QUIC's handshake completes first.
    fixture.blocked = false;
    try pump(rounds_past_probe);
    try testing.expectEqual(event.Protocol.h3, nth(.connected, 0).?.connected.protocol);
    try testing.expectEqual(pool_support.slot_of(pool, .tcp), nth(.close, 0).?.close.slot);
    try testing.expectEqual(pool_module.Phase.closed, pool.phase(pool_support.slot_of(pool, .tcp)));
    try testing.expectEqual(.response, exchange.response.result);
}

test "RFC 9114 §5.2: an exchange a GOAWAY left unprocessed moves, and TCP opens for it" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    quic_support.server_answers = false;
    quic_support.server_streams_bidi = 1;
    var first = get(&bodies[0]);
    var second = get(&bodies[1]);
    _ = try pool.request(&first.request, &first.response);
    const second_id = try pool.request(&second.request, &second.response);
    try pump(quic_support.rounds_default);
    // The server took stream 0 alone, and the second exchange waits for its stream limit.
    try quic_support.server_h3.shutdown(&quic_support.server, quic_support.now_ns);
    try pump(quic_support.rounds_default);
    try testing.expectEqual(pool_module.Phase.draining, pool.phase(pool_support.slot_of(pool, .quic)));
    try testing.expectEqual(Transport.tcp, opened(1).?.transport);
    // RFC 9114 §4.1.1: the refused exchange is made again as though never sent, so no event
    // reports it, and its outcome is pending once more.
    for (fixture.events[0..fixture.events_len]) |reported| {
        if (reported == .finished) try testing.expect(reported.finished.id != second_id);
    }
    try testing.expectEqual(.pending, second.response.result);
    quic_support.server_answers = true;
    try pump(quic_support.rounds_default);
    try testing.expectEqual(.response, first.response.result);
}

test "RFC 9114 §4.1.1: a request an open connection rejects reaches the caller refused" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    quic_support.server_answers = false;
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try pump(quic_support.rounds_default);
    quic_support.server_h3.cancel(&quic_support.server, 0, h3.constants.protocol.error_request_rejected);
    try pump(quic_support.rounds_default);
    try testing.expectEqual(.refused, exchange.response.result);
    try testing.expectEqual(false, exchange.response.tcp_connected);
    try testing.expectEqual(&exchange.response, nth(.finished, 0).?.finished.response);
    try testing.expectEqual(&exchange.request, nth(.finished, 0).?.finished.request);
    try testing.expectEqual(null, opened(1));
}

test "RFC 9460 §7.1.2, §7.2: an HTTPS record's ALPN set chooses the transport, and its port applies" {
    const without_h3: pool_module.Destination = .{ .addresses = &addresses, .port = https_port, .https_record = .{ .h3 = false, .port = other_port } };
    try start(&quic_support.alpn_h3, without_h3, true);
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(0).?.transport);
    try testing.expectEqual(other_port, opened(0).?.to.port);
    const with_h3: pool_module.Destination = .{ .addresses = &addresses, .port = https_port, .https_record = .{ .h3 = true, .port = other_port } };
    try start(&quic_support.alpn_h3, with_h3, false);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.quic, opened(0).?.transport);
    try testing.expectEqual(other_port, opened(0).?.to.port);
}

test "RFC 7838 §2.2: a fresh Alt-Svc alternative sends QUIC to its port first, and a stale one does not" {
    const fresh: pool_module.Destination = .{ .addresses = &addresses, .port = https_port, .alternative = .{ .port = alternative_port, .fresh_until_ns = quic_support.start_ns + 1 } };
    try start(&quic_support.alpn_h3, fresh, false);
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.quic, opened(0).?.transport);
    try testing.expectEqual(alternative_port, opened(0).?.to.port);
    const stale: pool_module.Destination = .{ .addresses = &addresses, .port = https_port, .alternative = .{ .port = alternative_port, .fresh_until_ns = quic_support.start_ns } };
    try start(&quic_support.alpn_h3, stale, false);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(0).?.transport);
}

test "RFC 7838 §3.1: what Alt-Svc says replaces what the pool knew, fresh for its max-age" {
    try start(&quic_support.alpn_h3, values_at(https_port), false);
    const now_ns = quic_support.now_ns;
    const max_age_s: u64 = 60;
    pool_links.learn(pool, .{ .h3 = .{ .port = alternative_port, .max_age_s = max_age_s } }, now_ns);
    try testing.expectEqual(alternative_port, pool.alternative().?.port);
    try testing.expectEqual(now_ns + max_age_s * 1_000_000_000, pool.alternative().?.fresh_until_ns);
    try testing.expect(pool_links.quic_allowed(pool, now_ns));
    pool_links.learn(pool, .none, now_ns);
    try testing.expectEqual(null, pool.alternative());
    pool_links.learn(pool, .{ .h3 = .{ .port = alternative_port, .max_age_s = max_age_s } }, now_ns);
    pool_links.learn(pool, .clear, now_ns);
    try testing.expectEqual(null, pool.alternative());
}

test "decision 100: once every transport failed, each waiting exchange ends refused" {
    try start(&quic_support.alpn_other, values_at(https_port), true);
    var exchange = get(&bodies[0]);
    const id = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try pump(quic_support.rounds_default);
    try testing.expectEqual(Transport.tcp, opened(1).?.transport);
    // The caller's TCP connection failed before its handshake began.
    pool.transport_closed(pool_support.connection_of(pool, .tcp));
    // RFC 9000 §10.2: the QUIC connection's closing or draining period runs before its transport
    // closes, and the pool gives up once both transports closed.
    try pump(rounds_past_probe * 4);
    try testing.expectEqual(id, nth(.finished, 0).?.finished.id);
    try testing.expectEqual(.refused, exchange.response.result);
    try testing.expectEqual(false, exchange.response.tcp_connected);
}

/// Two hosts that `set_destination` gives the pool. Test-only.
const ipv4_len: usize = 4;
const second_octet: u8 = 0x0a;
const third_octet: u8 = 0x0b;
const second_host: [ipv4_len]u8 = @splat(second_octet);
const third_host: [ipv4_len]u8 = @splat(third_octet);
/// Rounds in which a QUIC connection that failed is over: its closing or draining period runs
/// first (RFC 9000 §10.2). They are four times `rounds_past_probe`, as the tests that give up
/// pump. The `open` of the second attempt's QUIC is the third.
const rounds_to_close: usize = 192;
const second_attempt_open: usize = 2;
const new_addresses = [_]pool_module.Address{ pool_module.Address.init(&second_host, 0), pool_module.Address.init(&third_host, 0) };

/// Fails the first QUIC connection at the first address, calls `set_destination` with
/// `new_addresses`, ends the attempt, and returns where the next exchange's QUIC goes. With
/// `over_first`, the QUIC connection is over before the call.
fn quic_after_set_values(over_first: bool) !pool_module.Address {
    try start(&quic_support.alpn_other, values_at(https_port), true);
    var exchanges = [_]connection_support.Exchange{ get(&bodies[0]), get(&bodies[1]) };
    _ = try pool.request(&exchanges[0].request, &exchanges[0].response);
    try collect();
    try pump(quic_support.rounds_default);
    try testing.expectEqual(Transport.tcp, opened(1).?.transport);
    if (over_first) try pump(rounds_to_close);
    pool.set_destination(&.{ .addresses = &new_addresses, .port = https_port });
    pool.transport_closed(pool_support.connection_of(pool, .tcp));
    try pump(rounds_to_close);
    try testing.expectEqual(.refused, exchanges[0].response.result);
    // The next exchange starts another attempt.
    _ = try pool.request(&exchanges[1].request, &exchanges[1].response);
    try collect();
    const next = opened(second_attempt_open).?;
    try testing.expectEqual(Transport.quic, next.transport);
    return next.to;
}

test "decision 125 ruling 8: after set_destination, QUIC opens to the first new address" {
    const to = try quic_after_set_values(true);
    try testing.expectEqualSlices(u8, &second_host, to.octets[0..to.len]);
}

test "decision 125 ruling 8: a QUIC connection to an old address that fails after set_destination skips no new one" {
    const to = try quic_after_set_values(false);
    try testing.expectEqualSlices(u8, &second_host, to.octets[0..to.len]);
}

test "decision 125 ruling 8: a QUIC open still unreported when set_destination comes goes to a new address" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    // The pool asks for QUIC, and the program has not read the `open` yet.
    pool_events.plan(pool, quic_support.now_ns);
    try testing.expect(pool.quic_link.open_unreported);
    pool.set_destination(&.{ .addresses = &new_addresses, .port = https_port });
    try collect();
    const open = opened(0).?;
    try testing.expectEqual(Transport.quic, open.transport);
    try testing.expectEqualSlices(u8, &second_host, open.to.octets[0..open.to.len]);
    try testing.expectEqual(https_port, open.to.port);
}

/// The bytes `start_quic` draws before the session's first draw: the grease value, then the two
/// connection IDs.
const grease_len: usize = @sizeOf(u64);
const id_len: usize = constants.policy.quic_id_len;
const start_draw_len: usize = grease_len + id_len + id_len;

/// Requires `held` to be the next bytes of `twin`, in the order decision 120 rules: the grease
/// value, its least significant byte first, then the source ID, then the original destination ID.
fn expect_drawn(twin: *connection_support.Stream, held: quic_connection.Start) !void {
    var drawn: [start_draw_len]u8 = undefined;
    twin.random().bytes(&drawn);
    try testing.expectEqual(std.mem.readInt(u64, drawn[0..grease_len], .little), held.grease);
    try testing.expectEqualSlices(u8, drawn[grease_len..][0..id_len], &held.source_id);
    try testing.expectEqualSlices(u8, drawn[grease_len + id_len ..], &held.original_destination_id);
}

test "decision 120: start_quic draws the grease value and the two IDs, anew for each connection" {
    try start(&quic_support.alpn_h3, values_at(https_port), true);
    var first = get(&bodies[0]);
    _ = try pool.request(&first.request, &first.response);
    // A twin of the source the pool draws from, at the state its first draw starts from.
    var twin: connection_support.Stream = .{ .state = connection_support.stream.state };
    try collect();
    const first_start = pool.quic.start_values;
    try expect_drawn(&twin, first_start);
    try pump(quic_support.rounds_default);
    try testing.expectEqual(.response, first.response.result);
    // The caller's flow closed, so the next exchange opens a second QUIC connection.
    pool.transport_closed(pool_support.connection_of(pool, .quic));
    try collect();
    var second = get(&bodies[1]);
    _ = try pool.request(&second.request, &second.response);
    twin.state = connection_support.stream.state;
    try collect();
    try testing.expectEqual(Transport.quic, opened(1).?.transport);
    const second_start = pool.quic.start_values;
    try expect_drawn(&twin, second_start);
    // RFC 9000 §5.1: a connection ID is not issued twice, so each connection draws its own.
    try testing.expect(!std.mem.eql(u8, &first_start.source_id, &second_start.source_id));
    try testing.expect(!std.mem.eql(u8, &first_start.original_destination_id, &second_start.original_destination_id));
    try pump(quic_support.rounds_default);
    try testing.expectEqual(.response, second.response.result);
}

test "decision 158 ruling 2: the pool serves as the Config of init said, after the program changes it" {
    try start_tcp_first(1);
    // The program changes its own `Config` once `init` returned: QUIC first. The pool reads its
    // copy, so TCP still opens first.
    fixture.config.protocols.prefer = .quic;
    var exchange = get(&bodies[0]);
    _ = try pool.request(&exchange.request, &exchange.response);
    try collect();
    try testing.expectEqual(Transport.tcp, opened(0).?.transport);
    try testing.expectEqual(null, opened(1));
}

/// A pool whose connections each hold more requests than the default (decision 186), with more
/// requests than one of them holds, its memory, the exchanges and their bodies. Test-only.
const wide_held: u16 = constants.limits.requests_max + wide_more;
const wide_more: u16 = 20;
const wide_waiting: u16 = 4;
const wide_count: u16 = wide_held + wide_waiting;
const wide_tcp: u16 = 3;
const wide_body_len: usize = 16;
const WidePool = pool_module.ConnectionPool(.{});
const wide_counts: WidePool.Counts = .{ .tcp_connections = wide_tcp, .requests = wide_count, .connection_requests = wide_held };
var wide_memory: [WidePool.memory_bytes(wide_counts)]u8 align(WidePool.memory_alignment) = undefined;
var wide: [wide_count]connection_support.Exchange align(@alignOf(connection_support.Exchange)) = undefined;
var wide_bodies: [wide_count][wide_body_len]u8 = undefined;

/// Starts the wide pool, QUIC first, and asks it for each of `wide`.
fn start_wide() !void {
    var given = fixture.configured(true);
    given.tcp_connections = wide_tcp;
    given.requests = wide_count;
    given.connection_requests = wide_held;
    try fixture.start_in(&wide_memory, &quic_support.alpn_h3, values_at(https_port), given, fixture.receive_storage());
    // RFC 9000 §4.6: the server lets the client open a stream for each request.
    quic_support.server_streams_bidi = wide_count;
    for (&wide, &wide_bodies) |*exchange, *body| {
        exchange.* = .{ .request = .{ .method = "GET", .path = "/" }, .response = .{ .body = body } };
        _ = try pool.request(&exchange.request, &exchange.response);
    }
}

test "decision 186: each connection of a pool has its own slots, as many as the configuration names" {
    try start_wide();
    try testing.expectEqual(@as(usize, wide_tcp + 1) * wide_held, pool.slots.len);
    for (pool.tcp, 0..) |*connection, index| {
        try testing.expectEqual(pool.slots.ptr + index * wide_held, connection.slots.slots.ptr);
        try testing.expectEqual(wide_held, connection.slots.slots.len);
    }
    // The QUIC connection's slots come after those of the TCP connections, and it alone has
    // request streams.
    try testing.expectEqual(pool.slots.ptr + @as(usize, wide_tcp) * wide_held, pool.quic.slots.slots.ptr);
    try testing.expectEqual(wide_held, pool.quic.slots.slots.len);
    try testing.expectEqual(pool.streams.ptr, pool.quic.streams.ptr);
    try testing.expectEqual(wide_held, pool.quic.streams.len);
    const end = @intFromPtr(&wide_memory) + wide_memory.len;
    try testing.expect(@intFromPtr(pool.slots.ptr + pool.slots.len) <= @intFromPtr(pool.streams.ptr));
    try testing.expectEqual(end, @intFromPtr(pool.streams.ptr + pool.streams.len));
}

test "decision 186: an h3 connection carries the requests its pool's configuration names at once, and the rest after" {
    try start_wide();
    quic_support.server_answers = false;
    try collect();
    try pump(quic_support.rounds_default);
    // The server read a request for each slot of the connection, and the others wait.
    try testing.expectEqual(event.Protocol.h3, nth(.connected, 0).?.connected.protocol);
    try testing.expectEqual(wide_held, quic_support.answers_len);
    var waiting: usize = 0;
    for (pool.entries) |entry| waiting += @intFromBool(entry.stage == .waiting);
    try testing.expectEqual(wide_waiting, waiting);
    quic_support.server_answers = true;
    try pump(quic_support.rounds_default);
    try testing.expectEqual(wide_count, quic_support.answers_len);
    for (&wide) |*exchange| {
        try testing.expectEqual(.response, exchange.response.result);
        try testing.expectEqualStrings("hello", exchange.response.body_received());
    }
    // RFC 9114 §3.1: QUIC carried each one, and no TCP connection opened.
    try testing.expectEqual(null, opened(1));
}
