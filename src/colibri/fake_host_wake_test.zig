//! The tests of a `.hosted` server's `wake` (decision 199, design §8 step 144), over the fake host
//! of `fake_host_pair_test_support.zig`. The route `/query` holds its response. The test sets the
//! row that it waits for between two turns, and wakes it, as a host does for a database's row.
const std = @import("std");
const server = @import("server");
const pair_support = @import("fake_host_pair_test_support.zig");

const testing = std.testing;
const start = pair_support.start;
const stop = pair_support.stop;
const pair = &pair_support.pair;
const handler = &pair_support.handler;
const pair_server = &pair_support.pair_server;

const text = "one row";

fn query_waits() bool {
    return pair_support.waiting != server.RequestHandle.none;
}

fn one_exchange_ended() bool {
    return handler.finished == 1;
}

/// Starts the pair with a request of `/query` that waits, over TCP or QUIC.
fn start_query(h3: bool) !void {
    try start(.{ .h3 = h3 });
    _ = try handler.request("GET", "/query", "");
    try pair.run_until(query_waits);
}

fn answers_with_the_row(h3: bool) !void {
    try start_query(h3);
    try testing.expectEqual(0, handler.finished);
    pair_support.row = text;
    const woken_ns = pair.now_ns;
    try testing.expect(pair_server.wake(pair_support.waiting));
    try pair.run_until(one_exchange_ended);
    // The answer left at the wake, and not at the timer that holds the response.
    try testing.expect(pair.now_ns < woken_ns + pair_support.second_ns);
    const response = &handler.exchanges[0].response;
    try testing.expectEqualStrings(text, response.body[0..response.body_len]);
    // The request ended, so its handle wakes nothing.
    try testing.expect(!pair_server.wake(pair_support.waiting));
    try stop();
}

test "decision 199: a hosted server's wake answers a request that waits, over TCP and QUIC" {
    try answers_with_the_row(false);
    try answers_with_the_row(true);
}

test "decision 199: two wakes between two turns run next once, in the turn that follows" {
    try start_query(false);
    try pair.settle();
    const calls = pair_support.next_calls;
    try testing.expect(pair_server.wake(pair_support.waiting));
    try testing.expect(pair_server.wake(pair_support.waiting));
    try testing.expectEqual(calls, pair_support.next_calls);
    try pair.round();
    try testing.expectEqual(calls + 1, pair_support.next_calls);
    pair_support.row = text;
    try testing.expect(pair_server.wake(pair_support.waiting));
    try pair.run_until(one_exchange_ended);
    try stop();
}

test "decision 199: the handle none wakes no request of a hosted server" {
    try start_query(false);
    try testing.expect(!pair_server.wake(.none));
    pair_support.row = text;
    try testing.expect(pair_server.wake(pair_support.waiting));
    try pair.run_until(one_exchange_ended);
    try stop();
}
