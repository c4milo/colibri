//! The tests of what a `.hosted` turn asks of its host (decision 183), over the fake host of
//! `fake_host_pair_test_support.zig`. A client's turn that called the program's handler, and a
//! server's turn in which a route asked for `shutdown`, return `.now`: the program then reads what
//! changed before it waits.
const std = @import("std");
const client = @import("client");
const host = @import("host.zig");
const pair_support = @import("fake_host_pair_test_support.zig");

const testing = std.testing;
const Side = pair_support.Side;
const start = pair_support.start;
const stop = pair_support.stop;
const pair = &pair_support.pair;
const handler = &pair_support.handler;
const pair_server = &pair_support.pair_server;

/// The rounds the quiet check runs at most, once the exchange ended.
const quiet_rounds_max = 64;

fn one_exchange_ended() bool {
    return handler.finished == 1;
}

fn connection_taken() bool {
    return handler.connected != null;
}

fn server_stopping() bool {
    return pair_server.stopping.load(.acquire);
}

fn wait_of(side: Side) host.Wait {
    return pair.waits[@intFromEnum(side)];
}

/// Runs rounds until one ends with no completion, and returns the client's wait of that round.
fn quiet_client_wait() !host.Wait {
    for (0..quiet_rounds_max) |_| {
        try pair.round();
        if (!pair.completed) return wait_of(.client);
    }
    return error.RoundsExhausted;
}

test "decision 183: a client's turn that called on_finished returns .now, and a quiet one does not" {
    try start(.{ .h3 = false });
    _ = try handler.request("GET", "/greeting", "");
    // `run_until` stops after the round whose turn called `on_finished`.
    try pair.run_until(one_exchange_ended);
    try testing.expectEqual(host.Wait.now, wait_of(.client));
    // A turn that calls no handler asks for its deadline, so the host does not spin.
    try testing.expect(try quiet_client_wait() != .now);
    try stop();
}

/// Runs rounds until the refused request ends. This host calls a turn in each round, and a program's
/// host calls one when the wait asks for it, so each round before the end must ask for the next.
fn refused_round() !void {
    for (0..quiet_rounds_max) |_| {
        try pair.round();
        if (pair_support.each_exchange_ended()) return;
        try testing.expectEqual(host.Wait.now, wait_of(.client));
    }
    return error.RoundsExhausted;
}

/// Requests a path that HTTP does not allow on an open connection of `protocols`. The connection
/// refuses the request when it writes it, with no byte sent, so no completion brings the next turn.
fn expect_refused_ends(protocols: client.Protocols, expected: client.Protocol) !void {
    try start(protocols);
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(one_exchange_ended);
    try testing.expectEqual(expected, handler.connected.?);
    try pair.settle();
    _ = try handler.request("GET", "/line\r\nbreak", "");
    try refused_round();
    try testing.expectEqual(.invalid, handler.exchanges[1].response.result);
    try stop();
}

test "a request that its connection refuses ends in the next turn, over h11, h2 and h3" {
    try expect_refused_ends(.{ .h2 = false, .h3 = false }, .h11);
    try expect_refused_ends(.{ .h11 = false, .h3 = false }, .h2);
    try expect_refused_ends(.{ .h11 = false, .h2 = false }, .h3);
}

test "decision 183: a client's turn that called on_connected returns .now" {
    try start(.{ .h3 = false });
    _ = try handler.request("GET", "/greeting", "");
    try pair.run_until(connection_taken);
    try testing.expectEqual(host.Wait.now, wait_of(.client));
    try stop();
}

test "decision 183: a server's turn in which a route asked for shutdown returns .now" {
    try start(.{ .h3 = false });
    _ = try handler.request("GET", "/stop", "");
    // The route runs inside the server's turn, after the turn's start passed no shutdown on.
    try pair.run_until(server_stopping);
    try testing.expectEqual(host.Wait.now, wait_of(.server));
    try stop();
}
