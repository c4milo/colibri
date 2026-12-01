//! The tests of a `.hosted` `colibri.Client` against a `.hosted` `colibri.Server` on one fake host
//! (decision 159, design §8 step 44h), `fake_host_pair_test_support.zig`. So a GET and a POST run
//! over h11, h2 and h3 through `request` and the handler, with no socket and no thread.
//!
//! The tests of one hosted object against bytes that the test writes are in `fake_host_test.zig`.
const std = @import("std");
const client = @import("client");
const client_loop = @import("client_loop.zig");
const fixture = @import("client_test_support.zig");
const pair_support = @import("fake_host_pair_test_support.zig");

const testing = std.testing;
const ok = pair_support.ok;
const note = pair_support.note;
const started = pair_support.started;
const second_ns = pair_support.second_ns;
const start = pair_support.start;
const stop = pair_support.stop;
const each_exchange_ended = pair_support.each_exchange_ended;
const one_exchange_ended = pair_support.one_exchange_ended;
const connection_taken = pair_support.connection_taken;
const pair = &pair_support.pair;
const handler = &pair_support.handler;
const pair_client = &pair_support.pair_client;
const pair_server = &pair_support.pair_server;

/// Runs a GET and a POST through `request` and the handler over a client of `protocols`, and
/// checks that `expected` carried them and that each response arrived whole.
fn get_and_post(protocols: client.Protocols, expected: client.Protocol) !void {
    try start(protocols);
    _ = try handler.request("GET", "/greeting", "");
    _ = try handler.request("POST", "/echo", note);
    try pair.run_until(each_exchange_ended);
    try testing.expectEqual(expected, handler.connected.?);
    const got = &handler.exchanges[0].response;
    try testing.expectEqual(ok, got.status);
    try testing.expectEqualStrings(fixture.greeting, got.body_received());
    const posted = &handler.exchanges[1].response;
    try testing.expectEqualStrings(note, posted.body_received());
    try testing.expectEqual(note.len, posted.body_sent);
    try stop();
}

test "decision 159 as amended: a hosted server and client start at the Timestamp of init" {
    try start(.{ .h3 = false });
    // Before any turn, each counts the Unix seconds from `started` (non-negotiable 3).
    const later_ns = started.monotonic_ns + 3 * second_ns;
    try testing.expectEqual(started.monotonic_ns, pair_server.now_ns);
    try testing.expectEqual(started.unix_seconds + 3, pair_server.engine.state.connections.seconds_at(later_ns));
    try testing.expectEqual(started.unix_seconds + 3, client_loop.unix_seconds(pair_client, later_ns));
    try stop();
}

test "decision 159: a hosted client and server run a GET and a POST over h11" {
    try get_and_post(.{ .h2 = false, .h3 = false }, .h11);
}

test "decision 159: a hosted client and server run a GET and a POST over h2" {
    try get_and_post(.{ .h3 = false }, .h2);
}

test "decision 159: a hosted client and server run a GET and a POST over h3" {
    try get_and_post(.{ .prefer = .quic }, .h3);
}

/// Whether the client's QUIC connection ended and the client kept the server's QUIC ticket.
fn quic_over_with_ticket() bool {
    return pair_client.pool.quic.stopped and pair_client.tickets.holds(.quic);
}

test "decision 161: a later QUIC connection resumes with the ticket of the one before" {
    // h3 alone, so the pool opens QUIC again once the first connection ended.
    try start(.{ .h11 = false, .h2 = false });
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(one_exchange_ended);
    try testing.expectEqual(client.Protocol.h3, handler.connected.?);
    try testing.expect(!pair_client.pool.quic.session.resumed());
    // RFC 9000 §10.1: the connection ends at its idle timeout, which the test's clock reaches.
    try pair.run_until(quic_over_with_ticket);
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(each_exchange_ended);
    try testing.expect(pair_client.pool.quic.session.resumed());
    try stop();
}

test "decision 117 as amended: under .quic a request waits out QUIC's close, and takes h3" {
    // Each version is offered, and QUIC goes first.
    try start(.{ .prefer = .quic });
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(one_exchange_ended);
    try testing.expectEqual(client.Protocol.h3, handler.connected.?);
    // RFC 9114 §5.1: the client closes the idle connection, which then waits out its closing
    // period (RFC 9000 §10.2). The next request comes in that period.
    try pair.run_until(quic_over_with_ticket);
    const tcp_slot: u32 = 0;
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(each_exchange_ended);
    // The connection only closed, so the request waited for its slot: no TCP connection opened,
    // and the new QUIC connection resumed the first one's session.
    try testing.expectEqual(client.Protocol.h3, handler.connected.?);
    try testing.expectEqual(.none, pair_client.pool.phase(tcp_slot));
    try testing.expect(pair_client.pool.quic.session.resumed());
    try stop();
}

test "decision 156 ruling 12: an exchange cancelled before its request left gives no finished" {
    try start(.{ .h3 = false });
    _ = try handler.request("GET", "/greeting", "");
    const dropped = try handler.request("GET", "/greeting", "");
    pair_client.cancel(dropped, pair.now_ns);
    try pair.run_until(one_exchange_ended);
    try stop();
    // The handler got the first exchange alone, and the second one's response was never written.
    try testing.expectEqual(1, handler.finished);
    try testing.expectEqualStrings(fixture.greeting, handler.exchanges[0].response.body_received());
    try testing.expectEqual(client.Result.pending, handler.exchanges[1].response.result);
}

test "decision 156 ruling 12: an exchange cancelled on an open connection gives no finished" {
    try start(.{ .h3 = false });
    _ = try handler.request("GET", "/greeting", "");
    const dropped = try handler.request("GET", "/greeting", "");
    // The connection took both exchanges, so the cancel ends a stream (RFC 9113 §8.1).
    try pair.run_until(connection_taken);
    pair_client.cancel(dropped, pair.now_ns);
    try pair.run_until(one_exchange_ended);
    try stop();
    try testing.expectEqual(1, handler.finished);
    try testing.expectEqual(client.Result.pending, handler.exchanges[1].response.result);
}

test "decision 156 ruling 12: a handler cancels an exchange from on_finished" {
    try start(.{ .h3 = false });
    _ = try handler.request("GET", "/greeting", "");
    handler.dropped = try handler.request("GET", "/greeting", "");
    try pair.run_until(one_exchange_ended);
    try stop();
    // The cancel came inside a turn, and the handler got no `finished` for the second exchange.
    try testing.expectEqual(null, handler.dropped);
    try testing.expectEqual(1, handler.finished);
}
