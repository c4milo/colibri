//! The tests of a pool's memory (`pool.zig`, decisions 125 and 184, decision 35 as amended):
//! what `memory_bytes` counts, where `init` places the TCP connections, the exchanges and each
//! connection's slots, and the bound `receive_events_without_input_max` gives for each count.
const std = @import("std");
const support = @import("../connection/connection_test_support.zig");
const connection_module = @import("../connection/connection.zig");
const constants = @import("../constants.zig");
const pool_module = @import("pool.zig");

const testing = std.testing;
const ConnectionPool = pool_module.ConnectionPool(.{});
const TcpAlone = pool_module.ConnectionPool(.{ .quic = false });
const Entry = pool_module.Entry;
const Link = pool_module.Link;
const Connection = connection_module.Connection;
const Slot = @import("../slots.zig").Slot;
const RequestStream = @import("../quic/quic_connection_streamed.zig").RequestStream;

/// A pool of fewer requests than one connection holds, so a request past them is refused.
const few_requests: u16 = 8;
const few: pool_module.ConnectionPool(.{}).Counts = .{ .requests = few_requests };
/// A pool of several TCP connections, and of fewer requests.
const counted_tcp: u16 = 3;
const counted: pool_module.ConnectionPool(.{}).Counts = .{ .tcp_connections = counted_tcp, .requests = few_requests };

/// The pool the tests drive, its memory and its configuration, outside any stack frame.
/// Test-only.
var pool: TcpAlone align(@alignOf(TcpAlone)) = undefined;
var pool_memory: [TcpAlone.memory_bytes(few)]u8 align(TcpAlone.memory_alignment) = undefined;
var config: pool_module.Config align(@alignOf(pool_module.Config)) = undefined;
var exchanges: [few.requests + 1]support.Exchange align(@alignOf(support.Exchange)) = undefined;

const http_port: u16 = 80;
/// An IPv4 host, its four bytes alike. Test-only.
const ipv4_len: usize = 4;
const host_octet: u8 = 0x7f;
const loopback: [ipv4_len]u8 = @splat(host_octet);
const addresses = [_]pool_module.Address{pool_module.Address.init(&loopback, 0)};

test "decision 125: memory_bytes counts each TCP connection and each exchange, at comptime too" {
    // The function is pure, so a program sizes a static array with it.
    const default_len = comptime TcpAlone.memory_bytes(.{});
    // One TCP connection, its link, `requests_max` entries after them, and the connection's
    // `requests_max` slots (decision 186).
    const held = constants.limits.requests_max;
    try testing.expectEqual(@sizeOf(Connection) + @sizeOf(Link) + held * @sizeOf(Entry) + held * @sizeOf(Slot), default_len);
    // Each TCP connection and each exchange more adds its size.
    const counted_len = @as(usize, counted_tcp) * (@sizeOf(Connection) + @sizeOf(Link) + held * @sizeOf(Slot)) + @as(usize, few_requests) * @sizeOf(Entry);
    try testing.expectEqual(counted_len, TcpAlone.memory_bytes(.{ .tcp_connections = counted_tcp, .requests = few_requests }));
    try testing.expectEqual(default_len + @sizeOf(Entry), TcpAlone.memory_bytes(.{ .requests = constants.limits.requests_max + 1 }));
    // The alignment serves each part.
    try testing.expect(ConnectionPool.memory_alignment >= @alignOf(Connection) and ConnectionPool.memory_alignment >= @alignOf(Entry));
    try testing.expect(ConnectionPool.memory_alignment >= @alignOf(Slot) and ConnectionPool.memory_alignment >= @alignOf(RequestStream));
}

test "decision 186: memory_bytes counts the slots of each connection, and the QUIC connection's request streams" {
    const held = constants.limits.requests_max;
    // A pool that holds QUIC has one connection more, with a slot and a request stream for each
    // of its requests.
    const quic_len = comptime ConnectionPool.memory_bytes(.{});
    try testing.expectEqual(TcpAlone.memory_bytes(.{}) + held * (@sizeOf(Slot) + @sizeOf(RequestStream)), quic_len);
    // One request more on a connection adds a slot for each connection, and one request stream.
    const more: u16 = held + 1;
    try testing.expectEqual(TcpAlone.memory_bytes(.{}) + @sizeOf(Slot), TcpAlone.memory_bytes(.{ .connection_requests = more }));
    try testing.expectEqual(quic_len + 2 * @sizeOf(Slot) + @sizeOf(RequestStream), ConnectionPool.memory_bytes(.{ .connection_requests = more }));
    try testing.expectEqual(
        TcpAlone.memory_bytes(.{ .tcp_connections = counted_tcp }) + @as(usize, counted_tcp) * @sizeOf(Slot),
        TcpAlone.memory_bytes(.{ .tcp_connections = counted_tcp, .connection_requests = more }),
    );
    // The count is from 1 to `connection_requests_max`.
    const Counts = TcpAlone.Counts;
    try testing.expect((Counts{ .connection_requests = 1 }).valid());
    try testing.expect((Counts{ .connection_requests = constants.limits.connection_requests_max }).valid());
    try testing.expect(!(Counts{ .connection_requests = 0 }).valid());
    try testing.expect(!(Counts{ .connection_requests = constants.limits.connection_requests_max + 1 }).valid());
}

test "decision 125: init keeps the TCP connection and the exchanges in the caller's memory" {
    config = .{ .cpu_features = .none(), .authority = support.authority, .protocols = .{ .h3 = false }, .requests = few.requests };
    try pool.init(&pool_memory, &config, &.{ .addresses = &addresses, .port = http_port }, null);
    const first = @intFromPtr(&pool_memory);
    const end = first + pool_memory.len;
    try testing.expectEqual(1, pool.tcp.len);
    try testing.expectEqual(few.requests, pool.entries.len);
    try testing.expect(@intFromPtr(pool.tcp.ptr) >= first and @intFromPtr(pool.tcp.ptr + pool.tcp.len) <= end);
    try testing.expect(@intFromPtr(pool.entries.ptr) >= first and @intFromPtr(pool.entries.ptr + pool.entries.len) <= end);
    // Decision 186: the connection's slots are there too, after the exchanges, and the
    // connection holds them before it starts.
    try testing.expectEqual(constants.limits.requests_max, pool.slots.len);
    try testing.expect(@intFromPtr(pool.slots.ptr) >= @intFromPtr(pool.entries.ptr + pool.entries.len) and @intFromPtr(pool.slots.ptr + pool.slots.len) <= end);
    try testing.expectEqual(pool.slots.ptr, pool.tcp[0].slots.slots.ptr);
    try testing.expectEqual(pool.slots.len, pool.tcp[0].slots.slots.len);
    // The pool holds `exchanges` at once and refuses one more, until one is reported.
    for (exchanges[0..few.requests]) |*exchange| {
        exchange.* = .{ .request = .{ .method = "GET", .path = "/" } };
        _ = try pool.request(&exchange.request, &exchange.response);
    }
    const past = &exchanges[few.requests];
    past.* = .{ .request = .{ .method = "GET", .path = "/" } };
    try testing.expectError(error.Full, pool.request(&past.request, &past.response));
}

test "decision 125: receive_events_without_input_max counts each exchange and each transport" {
    // Decision 153 ruling 7: four events for each exchange, the events of each transport, and one
    // `closed`: the TCP connections and the QUIC connection.
    const per_exchange = constants.limits.exchange_events_max;
    const per_transport = constants.limits.transport_events_max;
    const closed = 1;
    const default_transports = 2;
    try testing.expectEqual(constants.limits.requests_max * per_exchange + default_transports * per_transport + closed, ConnectionPool.receive_events_without_input_max(.{}));
    // A pool with no QUIC has no QUIC transport.
    try testing.expectEqual(constants.limits.requests_max * per_exchange + per_transport + closed, TcpAlone.receive_events_without_input_max(.{}));
    try testing.expectEqual(@as(usize, few_requests) * per_exchange + (@as(usize, counted_tcp) + 1) * per_transport + closed, ConnectionPool.receive_events_without_input_max(counted));
}

test "https://github.com/c4milo/colibri/issues/175: each walk reads the exchanges up to the last held" {
    config = .{ .cpu_features = .none(), .authority = support.authority, .protocols = .{ .h3 = false }, .requests = few.requests };
    try pool.init(&pool_memory, &config, &.{ .addresses = &addresses, .port = http_port }, null);
    try testing.expectEqual(0, pool.entries_used_end);
    var ids: [3]pool_module.RequestId = undefined;
    for (&ids, exchanges[0..3]) |*id, *exchange| {
        exchange.* = .{ .request = .{ .method = "GET", .path = "/" } };
        id.* = try pool.request(&exchange.request, &exchange.response);
    }
    try testing.expectEqual(3, pool.entries_used_end);
    // The last exchange cancelled moves the end down. One cancelled below it leaves a free entry,
    // which the next exchange takes.
    pool.cancel(ids[2], support.now_ns);
    try testing.expectEqual(2, pool.entries_used_end);
    pool.cancel(ids[0], support.now_ns);
    try testing.expectEqual(2, pool.entries_used_end);
    exchanges[3] = .{ .request = .{ .method = "GET", .path = "/" } };
    const fourth = try pool.request(&exchanges[3].request, &exchanges[3].response);
    try testing.expectEqual(2, pool.entries_used_end);
    pool.cancel(ids[1], support.now_ns);
    try testing.expectEqual(1, pool.entries_used_end);
    pool.cancel(fourth, support.now_ns);
    try testing.expectEqual(0, pool.entries_used_end);
}

