//! The reads of the websocket hostile check that write no byte of their input (design §8 step
//! 132): `receive_into`, and `peek_message` with `take_message`. The program draws one of them,
//! or `receive`, at each read (`websocket_hostile_program.zig`), so one connection reads its
//! peer's bytes through each in any order.
//!
//! Each is held to what `World.receive_once` holds `receive` to, and to its own contract: the
//! input's bytes stay as they were, a message's bytes are the first of the output, and a
//! control frame's payload is in memory of the connection. `observe` holds `message_len` to
//! the bytes that each message gave, whichever call read them.
const std = @import("std");
const sim = @import("sim");
const websocket = @import("websocket");
const websocket_hostile_world = @import("websocket_hostile_world.zig");

const limits = sim.constants.websocket_hostile;
const Connection = websocket.Connection;
const World = websocket_hostile_world.World;
const Violation = websocket_hostile_world.Violation;

/// The message the subject reads, as its events and `message_len` gave it.
pub const Reading = struct {
    /// A `message` event came, and its `end` has not.
    open: bool = false,
    /// The length `message_len` stated since the `message` event, and the bytes given since.
    stated_len: ?u64 = null,
    given_len: u64 = 0,
};

/// Holds `message_len` to one event of the subject: null between two messages, and from the
/// call that states a length, the bytes the message gives by its end (RFC 6455 §5.2).
pub fn observe(world: *World, event: Connection.Event) Violation!void {
    const reading = &world.reading;
    switch (event) {
        .message => reading.* = .{ .open = true },
        .data => |bytes| reading.given_len += bytes.len,
        .end => {
            if (reading.stated_len) |stated| if (stated != reading.given_len) return error.StateDiffers;
            reading.* = .{};
        },
        .ping, .pong, .close => {},
    }
    const stated = world.connection.message_len() orelse return;
    // A length is stated inside a message alone, it holds the bytes given, and it stays.
    if (!reading.open or stated < reading.given_len) return error.StateDiffers;
    if (reading.stated_len) |before| if (before != stated) return error.StateDiffers;
    reading.stated_len = stated;
}

/// Calls `receive_into` once with the bytes the program holds, and returns whether it consumed
/// bytes or returned an event.
pub fn receive_once(world: *World) Violation!bool {
    const input: []const u8 = world.wire[0..world.delivered_len];
    const output = world.decoded_space();
    const input_crc32 = std.hash.Crc32.hash(input);
    world.counts.receives += 1;
    world.counts.receives_into += 1;
    const received = world.connection.receive_into(input, output) catch {
        if (std.hash.Crc32.hash(input) != input_crc32) return error.InputWritten;
        return world.on_refusal();
    };
    if (received.consumed > input.len) return error.ConsumedPastInput;
    try websocket_hostile_world.check_guard(&world.decoded, output.len);
    if (std.hash.Crc32.hash(input) != input_crc32) return error.InputWritten;
    if (received.event) |event| {
        // A message's bytes are the first of the output, and a control frame's payload is in
        // the connection's memory, which `on_event` takes as the call's input.
        if (event == .data and event.data.ptr != output.ptr) return error.DataOutsideBuffers;
        try world.on_event(event, &world.connection.control, output);
    }
    world.fold(websocket_hostile_world.tag_received, received.consumed);
    world.consume(received.consumed);
    return received.consumed > 0 or received.event != null;
}

/// Takes the message at the start of the bytes the program holds in one call, when
/// `peek_message` finds one that the program's space holds. Returns whether it found one. The
/// call stands for the message's three events, which the peer's records hold.
pub fn take_once(world: *World) Violation!bool {
    const input: []const u8 = world.wire[0..world.delivered_len];
    const input_crc32 = std.hash.Crc32.hash(input);
    const message = world.connection.peek_message(input) orelse return false;
    // A message that `peek_message` finds is whole in the input, and within the limit.
    if (message.frame_len > input.len or message.len > message.frame_len) return error.ConsumedPastInput;
    if (message.len > world.message_len_max) return error.EventDiffers;
    if (message.len > limits.decoded_len) return false;
    const output = world.decoded[0..message.len];
    @memset(world.decoded[message.len..][0..limits.guard_len], websocket_hostile_world.guard_byte);
    world.counts.receives += 1;
    world.counts.taken += 1;
    const taken = world.connection.take_message(input, message, output);
    try websocket_hostile_world.check_guard(&world.decoded, output.len);
    if (std.hash.Crc32.hash(input) != input_crc32) return error.InputWritten;
    taken catch return world.on_refusal();
    try world.on_event(.{ .message = message.kind }, input, output);
    if (output.len > 0) try world.on_event(.{ .data = output }, input, output);
    try world.on_event(.end, input, output);
    world.fold(websocket_hostile_world.tag_received, message.frame_len);
    world.consume(message.frame_len);
    return true;
}
