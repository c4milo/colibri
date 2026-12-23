//! The tests of a client's address through a `.hosted` server (decision 200, design §8 step 145),
//! over the fake host of `fake_host_pair_test_support.zig`. The host names the address when it
//! completes an accept, and with each datagram, and a route reads it.
const std = @import("std");
const client = @import("client");
const pair_support = @import("fake_host_pair_test_support.zig");

const testing = std.testing;
const pair = &pair_support.pair;
const handler = &pair_support.handler;

fn one_exchange_ended() bool {
    return handler.finished == 1;
}

/// Runs a GET of `/greeting`, over QUIC or TCP, from a host that names the client or not.
fn greet(h3: bool, names_client: bool) !void {
    try pair_support.start(.{ .h3 = h3 });
    pair.names_client = names_client;
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(one_exchange_ended);
    try testing.expectEqual(client.Result.response, handler.exchanges[0].response.result);
}

test "decision 200: a route of a hosted server reads the address that the host named" {
    for ([_]bool{ false, true }) |h3| {
        try greet(h3, true);
        try testing.expectEqual(pair_support.address_of(.client), pair_support.greeted.?);
        try pair_support.stop();
    }
}

test "decision 200: a host that completes an accept with no address serves the client, with null" {
    try greet(false, false);
    try testing.expectEqual(null, pair_support.greeted);
    try pair_support.stop();
}
