//! What the router's response asks the engine's state, with no call of `Engine` (design §8 steps
//! 46 and 133): the bytes of a request that the engine still reads in place, the wait for their
//! release, and space in a TCP connection's output for content that the program writes there
//! (decision 195). `State` names each as its own. Split out of `engine_state.zig` for length;
//! `server.zig` does not export this file.
const std = @import("std");
const assert = std.debug.assert;
const event = @import("../event.zig");
const connection_errors = @import("../connection/connection_errors.zig");
const quic_connection_h3_space = @import("../quic/quic_connection_h3_space.zig");
const engine_state = @import("engine_state.zig");

const State = engine_state.State;
const RequestId = event.RequestId;

/// Bytes of the program's content that the engine still reads in place for request `id`
/// (design §8 step 46): none over TCP, whose connections copy them inside `write_body`, and
/// those of an uncoded h3 response that the peer has not acknowledged (RFC 9000 §3.1). The
/// router's response reads it, and `Engine` has no call for it.
pub fn held_len(state: *State, id: RequestId) usize {
    const slot = state.open_slot(id) orelse return 0;
    if (state.is_tcp(slot)) return 0;
    return quic_connection_h3_space.held_len(state.connections.at(slot), id.number);
}

/// Request `id` waits until the engine reads fewer of its bytes in place: its `writable`
/// comes once the peer acknowledges some (design §8 step 46). A wait above `maxInt(u32)`
/// bytes begins at that count.
pub fn wait_release(state: *State, id: RequestId) void {
    const slot = state.open_slot(id) orelse return;
    // A TCP connection holds none, and a request that ended waits for nothing.
    if (state.is_tcp(slot) or state.entry_of(slot, id.number) == null) return;
    const held = held_len(state, id);
    assert(held > 0);
    state.arm(slot, id.number, .release, held);
}

/// Space of `len_min` bytes or more for content of the response to request `id`, where its TCP
/// connection's next bytes go, or null (decision 195). A request over QUIC gets none: h3 frames
/// its content. The space holds until the next call that names the request or its connection.
pub fn place_body(state: *State, id: RequestId, len_min: usize) ?[]u8 {
    const slot = state.open_slot(id) orelse return null;
    if (!state.is_tcp(slot)) return null;
    return state.tcp[slot].place_body(id.number, len_min);
}

/// Counts the `len` bytes that the program wrote at the start of the space `place_body` gave, as
/// content of the response to request `id`. The slot then has its `send` event to report, as
/// after `write_body`.
pub fn placed_body(state: *State, id: RequestId, len: usize) connection_errors.SendError!void {
    // RFC 9110 §3.4: a response answers a request that its connection still holds.
    const slot = state.open_slot(id) orelse return error.RequestUnknown;
    // RFC 9110 §3.4: `place_body` gave space to a request over TCP alone.
    if (!state.is_tcp(slot)) return error.RequestUnknown;
    defer engine_state.touch(state, slot);
    return state.tcp[slot].placed_body(id.number, len);
}
