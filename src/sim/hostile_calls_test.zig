//! The lists of the hostile checks whose types an HTTP module holds (`hostile_calls.zig`,
//! decision 187, design §8 step 114): for each type, the driver's source files and the public
//! functions that the driver does not call. `quic_hostile_check.zig` holds the list of
//! `quic.Connection`, in the module that has no HTTP module.
const std = @import("std");
const h2 = @import("h2");
const h3 = @import("h3");
const h11 = @import("h11");
const websocket = @import("websocket");
const hostile_calls = @import("hostile_calls.zig");
const engine_hostile_world = @import("engine_hostile_world.zig");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");

const LeftOut = hostile_calls.LeftOut;

const h2_sources = [_][]const u8{
    @embedFile("h2_hostile_check.zig"),
    @embedFile("h2_hostile_peer.zig"),
    @embedFile("h2_hostile_program.zig"),
    @embedFile("h2_hostile_world.zig"),
};

const h3_sources = [_][]const u8{
    @embedFile("h3_hostile_check.zig"),
    @embedFile("h3_hostile_peer.zig"),
    @embedFile("h3_hostile_peer_message.zig"),
    @embedFile("h3_hostile_peer_qpack.zig"),
    @embedFile("h3_hostile_program.zig"),
    @embedFile("h3_hostile_streams.zig"),
    @embedFile("h3_hostile_wire.zig"),
    @embedFile("h3_hostile_world.zig"),
    @embedFile("h3_hostile_world_counts.zig"),
};

const h11_sources = [_][]const u8{
    @embedFile("h11_hostile_check.zig"),
    @embedFile("h11_hostile_peer.zig"),
    @embedFile("h11_hostile_peer_body.zig"),
    @embedFile("h11_hostile_program.zig"),
    @embedFile("h11_hostile_world.zig"),
};

const websocket_sources = [_][]const u8{
    @embedFile("websocket_hostile_check.zig"),
    @embedFile("websocket_hostile_into.zig"),
    @embedFile("websocket_hostile_mirror.zig"),
    @embedFile("websocket_hostile_peer.zig"),
    @embedFile("websocket_hostile_peer_false.zig"),
    @embedFile("websocket_hostile_program.zig"),
    @embedFile("websocket_hostile_world.zig"),
};

const engine_sources = [_][]const u8{
    @embedFile("engine_hostile_check.zig"),
    @embedFile("engine_hostile_events.zig"),
    @embedFile("engine_hostile_peer.zig"),
    @embedFile("engine_hostile_peer_h11.zig"),
    @embedFile("engine_hostile_peer_h2.zig"),
    @embedFile("engine_hostile_program.zig"),
    @embedFile("engine_hostile_program_stale.zig"),
    @embedFile("engine_hostile_world.zig"),
    @embedFile("engine_secure_hostile_check.zig"),
    @embedFile("engine_secure_hostile_datagram.zig"),
    @embedFile("engine_secure_hostile_packet.zig"),
    @embedFile("engine_secure_hostile_program.zig"),
    @embedFile("engine_secure_hostile_session.zig"),
    @embedFile("engine_secure_hostile_stream.zig"),
    @embedFile("engine_secure_hostile_world.zig"),
};

const pool_sources = [_][]const u8{
    @embedFile("pool_hostile_check.zig"),
    @embedFile("pool_hostile_events.zig"),
    @embedFile("pool_hostile_ledger.zig"),
    @embedFile("pool_hostile_peer.zig"),
    @embedFile("pool_hostile_peer_h11.zig"),
    @embedFile("pool_hostile_peer_h2.zig"),
    @embedFile("pool_hostile_program.zig"),
    @embedFile("pool_hostile_program_request.zig"),
    @embedFile("pool_hostile_world.zig"),
    @embedFile("pool_secure_hostile_check.zig"),
    @embedFile("pool_secure_hostile_events.zig"),
    @embedFile("pool_secure_hostile_ledger.zig"),
    @embedFile("pool_secure_hostile_program.zig"),
    @embedFile("pool_secure_hostile_quic.zig"),
    @embedFile("pool_secure_hostile_quic_reply.zig"),
    @embedFile("pool_secure_hostile_tcp.zig"),
    @embedFile("pool_secure_hostile_world.zig"),
};

/// The h2 and h11 hostile checks run with no TLS provider. The engine and the pool make these
/// calls over TLS, and their secure hostile checks drive them through those (design §8 steps
/// 111 and 113). No check makes them in an order of its own.
const through_engine_and_pool = "the engine and the pool secure hostile checks make it over TLS";
const through_pool = "the pool secure hostile check makes it over TLS";

const h2_left_out = [_]LeftOut{
    .{ .name = "close_notify", .why = through_engine_and_pool },
    .{ .name = "decrypt", .why = through_engine_and_pool },
    .{ .name = "encrypt", .why = through_engine_and_pool },
    .{ .name = "encrypt_parts", .why = through_pool },
    .{ .name = "writable_len", .why = through_engine_and_pool },
    .{ .name = "attach_tls", .why = through_engine_and_pool },
};
const h3_left_out = [_]LeftOut{};
const h11_left_out = [_]LeftOut{
    .{ .name = "decrypt", .why = through_engine_and_pool },
    .{ .name = "encrypt", .why = through_engine_and_pool },
    .{ .name = "close_notify", .why = through_engine_and_pool },
    .{ .name = "attach_tls", .why = through_engine_and_pool },
};
const websocket_left_out = [_]LeftOut{};
const engine_left_out = [_]LeftOut{};
const pool_left_out = [_]LeftOut{};

test "decision 187: the h2 hostile check calls each public function of h2.Connection" {
    try hostile_calls.expect(h2.Connection, &h2_sources, &h2_left_out);
}

test "decision 187: the h3 hostile check calls each public function of h3.Connection" {
    try hostile_calls.expect(h3.Connection, &h3_sources, &h3_left_out);
}

test "decision 187: the h11 hostile check calls each public function of h11.Connection" {
    try hostile_calls.expect(h11.Connection, &h11_sources, &h11_left_out);
}

test "decision 187: the websocket hostile check calls each public function of websocket.Connection" {
    try hostile_calls.expect(websocket.Connection, &websocket_sources, &websocket_left_out);
}

test "decision 187: the engine hostile checks call each public function of server.Engine" {
    try hostile_calls.expect(engine_hostile_world.Engine, &engine_sources, &engine_left_out);
}

test "decision 187: the pool hostile checks call each public function of client.ConnectionPool" {
    try hostile_calls.expect(pool_secure_hostile_world.Pool, &pool_sources, &pool_left_out);
    _ = pool_hostile_world;
}
