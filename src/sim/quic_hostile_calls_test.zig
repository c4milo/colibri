//! The list of the QUIC hostile check (`hostile_calls.zig`, decision 187, design §8 step 114):
//! the driver's source files, and the public functions of `quic.Connection` that the driver does
//! not call. It is apart from `hostile_calls_test.zig`, whose module holds the HTTP modules
//! (decision 5).
const quic = @import("quic");
const hostile_calls = @import("hostile_calls.zig");

const sources = [_][]const u8{
    @embedFile("quic_hostile_check.zig"),
    @embedFile("quic_hostile_forge.zig"),
    @embedFile("quic_hostile_peer.zig"),
    @embedFile("quic_hostile_peer_streams.zig"),
    @embedFile("quic_hostile_program.zig"),
    @embedFile("quic_hostile_program_streams.zig"),
    @embedFile("quic_hostile_world.zig"),
    // The endpoint that the world holds, which starts the connection.
    @embedFile("quic_endpoint.zig"),
};

/// `send` writes each packet's frames with these two, and no file outside `quic` calls either.
const inside_send = "the connection's `send` makes it, and no program does";

const left_out = [_]hostile_calls.LeftOut{
    .{ .name = "write_stream_frame", .why = inside_send },
    .{ .name = "write_stream_endings", .why = inside_send },
    .{ .name = "attach_log", .why = "the check runs with no qlog, which the qlog checks of `zig build test-sim-run` write" },
};

test "decision 187: the QUIC hostile check calls each public function of quic.Connection" {
    try hostile_calls.expect(quic.Connection, &sources, &left_out);
}
