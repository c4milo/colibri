//! The tests of `client.zig`: what `init` takes from the options, and the calls that change the pool.
//! The tests of a client on sockets are in the files that the test block below names.
const std = @import("std");
const client = @import("client");
const testdata = @import("testdata");
const tls = @import("tls");
const client_loop = @import("client_loop.zig");
const client_module = @import("client.zig");
const support = @import("test_support.zig");
const fixture = @import("client_test_support.zig");

const Client = client_module.Client;
const counts_valid = client_module.counts_valid;
const testing = std.testing;

/// A client of the default capacity, and one with no QUIC, which the tests place outside any stack
/// frame (`client_test_support.zig`). Test-only.
const test_client = &fixture.default_client;
const tcp_client = &fixture.tcp_client;
/// The instant the tests pass as `unix_seconds`, inside the test identity's dates. Test-only.
const now_seconds = testdata.now_seconds;

/// A pool configuration over TLS that trusts the test identity's root for `localhost`. Test-only.
const anchors = [_]tls.Anchor{.{ .subject = testdata.root_name, .spki = testdata.root_spki }};
fn tls_pool(protocols: client.Protocols) client.Config {
    return .{
        .cpu_features = .none(),
        .authority = "localhost",
        .protocols = protocols,
        .tls = .{ .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = "localhost" } }, .crypto = support.crypto() },
    };
}

test "design §8 step 42: a cleartext client opens no UDP socket" {
    try test_client.init(&.{ .destination = fixture.loopback(8080), .pool = .{ .cpu_features = .none(), .authority = "localhost" }, .unix_seconds = now_seconds }, null);
    defer test_client.deinit();
    // RFC 9001 §4: QUIC needs TLS, so a cleartext pool offers TCP alone.
    try testing.expect(!test_client.udp.served);
    try testing.expectEqual(4, test_client.pool.values.addresses[0].len);
    try testing.expectEqual(127, test_client.pool.values.addresses[0].octets[0]);
    try testing.expectEqual(8080, test_client.pool.values.port);
}

test "design §8 step 42: init takes the counts of the client's options" {
    var config: client.Config = .{ .cpu_features = .none(), .authority = "localhost", .tcp_connections = 3, .requests = 2 };
    config.protocols.h3 = false;
    try test_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = config, .unix_seconds = now_seconds }, null);
    defer test_client.deinit();
    try testing.expectEqual(1, test_client.pool.counts.tcp_connections);
    try testing.expectEqual(client.constants.limits.requests_max, test_client.pool.counts.requests);
    // Decision 68: the client's loop reads and sets each codepoint, whatever the program set.
    try testing.expect(!config.ecn and test_client.pool_config.ecn);
}

test "decision 186: init takes the requests of a connection from the client's options" {
    var config: client.Config = .{ .cpu_features = .none(), .authority = "localhost", .connection_requests = 2 };
    config.protocols.h3 = false;
    const wide_client = &fixture.wide_client;
    try wide_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = config, .unix_seconds = now_seconds }, null);
    defer wide_client.deinit();
    try testing.expectEqual(fixture.wide_requests, wide_client.pool.counts.connection_requests);
    for (wide_client.pool.tcp) |*connection| try testing.expectEqual(fixture.wide_requests, connection.slots.slots.len);
    // The count is from 1 to the most one connection holds.
    const most = client.constants.limits.connection_requests_max;
    try testing.expect(counts_valid(.{ .connection_requests = 1 }) and counts_valid(.{ .connection_requests = most }));
    try testing.expect(!counts_valid(.{ .connection_requests = 0 }) and !counts_valid(.{ .connection_requests = most + 1 }));
}

test "decision 175: a client's sessions draw from the context in its pool's TLS values" {
    var counter: support.Counter = .{};
    var pool = tls_pool(.{ .h3 = false });
    pool.tls.?.crypto = counter.crypto();
    try tcp_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = pool, .unix_seconds = now_seconds }, null);
    defer tcp_client.deinit();
    // The pool keeps the program's context, which its TCP configuration keeps for its sessions.
    try testing.expectEqual(@as(*anyopaque, &counter), tcp_client.pool_config.tls.?.crypto.random.ptr);
    try testing.expectEqual(@as(*anyopaque, &counter), tcp_client.pool.tcp_tls.crypto.random.ptr);
}

test "decision 124: a client with no QUIC holds no UDP socket and no batch" {
    // Its pool offers no QUIC, so the batches of a UDP socket are space that it never writes.
    try testing.expectEqual(0, @sizeOf(@FieldType(Client(.{ .quic = false, .reactor = .hosted }), "udp")));
    try testing.expect(@sizeOf(Client(.{ .quic = false, .reactor = .hosted })) < @sizeOf(client_loop.Datagrams));
}

test "decision 124: a client with no QUIC refuses h3" {
    // RFC 9114 §3.1: h3 runs over QUIC alone.
    try testing.expectError(error.VersionUnavailable, tcp_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = tls_pool(.{}), .unix_seconds = now_seconds }, null));
    try tcp_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = tls_pool(.{ .h3 = false }), .unix_seconds = now_seconds }, null);
    defer tcp_client.deinit();
    try testing.expect(!tcp_client.udp.served);
}

test {
    _ = @import("client_tickets.zig");
    _ = @import("rotor_host_client_test.zig");
    _ = @import("client_tcp_test.zig");
    _ = @import("client_fetch_test.zig");
    _ = @import("client_udp_test.zig");
    _ = @import("fake_host_client_test.zig");
    _ = @import("fake_host_client_streams_test.zig");
    _ = @import("signed_request_client_test.zig");
}

test "design §8 step 42: a request leaves the pool's events for the next turn to read at once" {
    try test_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = .{ .cpu_features = .none(), .authority = "localhost" }, .unix_seconds = now_seconds }, null);
    defer test_client.deinit();
    try testing.expect(!test_client.undrained);
    const request: client.Request = .{ .method = "GET", .path = "/" };
    var response: client.Response = .{};
    _ = try test_client.request(&request, &response);
    // A request from a handler would otherwise wait for the tick's longest wait.
    try testing.expect(test_client.undrained);
}

test "design §8 step 42: a turn passes a shutdown to the pool once, and steps each running socket" {
    try test_client.init(&.{ .destination = fixture.loopback(fixture.https_port), .pool = .{ .cpu_features = .none(), .authority = "localhost" }, .unix_seconds = now_seconds }, null);
    defer test_client.deinit();
    test_client.connections = @splat(.empty);
    test_client.connections[0].started = true;
    test_client.pending = .initEmpty();
    test_client.shut_down = false;
    client_loop.pass_shutdown(test_client);
    // No shutdown was asked.
    try testing.expectEqual(0, test_client.pending.count());
    test_client.shutdown();
    client_loop.pass_shutdown(test_client);
    try testing.expect(test_client.pool.shut and test_client.pending.isSet(0));
    // A step of each running socket on each turn would leave the loop no wait until the run ends.
    test_client.pending = .initEmpty();
    client_loop.pass_shutdown(test_client);
    try testing.expectEqual(0, test_client.pending.count());
}
