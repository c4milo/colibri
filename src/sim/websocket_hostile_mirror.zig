//! The subject's peer as colibri reads it (`websocket_hostile_world.zig`): each frame the
//! subject writes goes to `World.mirror`, a connection of the other role. The mirror must read
//! each frame whole, and its events must be the records of what the program's calls wrote.
//!
//! So a frame that a seed's order of calls and rooms makes is held to RFC 6455 §5 by the
//! reader that the unit tests hold to the RFC's examples: its mask, its opcode, the order of
//! the fragments, the compressed bit, and each byte of each message.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const websocket = @import("websocket");
const websocket_hostile_world = @import("websocket_hostile_world.zig");

const limits = sim.constants.websocket_hostile;
const protocol = websocket.constants.protocol;
const frame = websocket.frame;
const World = websocket_hostile_world.World;
const Violation = websocket_hostile_world.Violation;

/// The subject wrote `len` bytes at the start of `World.output`: one frame, which the mirror
/// reads. The mirror unmasks a client's frame in place.
pub fn read_frame(world: *World, len: usize) Violation!void {
    assert(len > 0 and len <= limits.output_len);
    // RFC 6455 §5.5.1: an endpoint sends no frame after its Close frame.
    if (world.out_closed) return error.WrittenAfterClose;
    if (try opcode_of(world, len) == .close) world.out_closed = true;
    world.counts.frames_written += 1;
    var offset: usize = 0;
    for (0..limits.mirror_calls_max) |_| {
        const received = world.mirror.receive(world.output[offset..len], &world.mirror_decoded) catch return error.WrittenUnreadable;
        offset += received.consumed;
        if (received.event) |event| try read_event(world, event);
        if (received.consumed == 0 and received.event == null) break;
    }
    // A frame is whole, so its reader takes each byte of it.
    if (offset != len) return error.WrittenUnreadable;
}

/// The opcode of the frame of `len` bytes that the subject wrote.
fn opcode_of(world: *const World, len: usize) Violation!frame.Opcode {
    const read = frame.read_header(world.output[0..len]) catch return error.WrittenUnreadable;
    return (read orelse return error.WrittenUnreadable).header.opcode;
}

/// Holds an event of the mirror to the record of what the program's calls wrote.
fn read_event(world: *World, event: websocket.Connection.Event) Violation!void {
    world.counts.mirror_events += 1;
    const records = switch (event) {
        .message, .data, .end => &world.expected_out_data,
        .ping, .pong, .close => &world.expected_out,
    };
    if (!records.takes(event)) return error.WrittenDiffers;
}

/// The subject wrote its Close frame, with `body`. RFC 6455 §5.5.1: no frame follows it, so a
/// message that the program did not end stays cut, and its records go.
pub fn close_written(world: *World, body: []const u8) void {
    world.expected_out.reset();
    world.expected_out_data.reset();
    world.expected_out.close(body);
    world.out_message = null;
    world.out_offset = 0;
}

/// The subject wrote a frame that was due, of `len` bytes: the Pong of the last Ping, or its
/// Close frame. Adds the record of what the frame must hold, and gives it to the mirror.
pub fn read_pending(world: *World, len: usize) Violation!void {
    const read = (frame.read_header(world.output[0..len]) catch return error.WrittenUnreadable) orelse return error.WrittenUnreadable;
    var code: [protocol.close_code_len]u8 = undefined;
    switch (read.header.opcode) {
        // RFC 6455 §5.5.3: a Pong carries the payload of the Ping it answers.
        .pong => world.expected_out.pong(world.last_ping[0..world.last_ping_len]),
        .close => close_written(world, try close_body(world, read, len, &code)),
        else => return error.WrittenUnreadable,
    }
    try read_frame(world, len);
}

/// The body that the Close frame due on the subject must hold, in `code` when it has one. RFC
/// 6455 §5.5.1: the answer to the peer's Close frame echoes its status code. A failed
/// connection reports a code of its own with no reason, which is the one the frame holds.
fn close_body(world: *World, read: frame.Read, len: usize, code: *[protocol.close_code_len]u8) Violation![]const u8 {
    if (world.connection.failure == null) {
        const echoed = world.close_in.code orelse return "";
        std.mem.writeInt(u16, code, @intFromEnum(echoed), .big);
        return code;
    }
    if (len != read.len + protocol.close_code_len) return error.WrittenUnreadable;
    @memcpy(code, world.output[read.len..len]);
    if (read.header.mask_key) |key| frame.mask(code, key, 0);
    return code;
}
