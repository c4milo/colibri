//! The datagrams that an `.attached` object's UDP sockets read and no turn took yet (decision 205). A
//! datagram can bring a request, and a request runs a route. So the tick only queues the event of
//! each one, and a turn takes a part of them, as it takes a part of the TCP sockets.
//!
//! The queue holds events and no bytes: a datagram stays in the receive buffer that the kernel wrote,
//! and the turn that takes it gives the buffer back. While no buffer is free, the kernel keeps what
//! arrives in the socket's own queue and drops what does not fit, as it does for a slow program.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const client_loop = @import("client_loop.zig");
const constants = @import("constants.zig");

/// The events that can wait: one for each datagram in each buffer, since Linux joins up to
/// `coalesced_segments_max` datagrams into one, and the last event of each socket's receive, which
/// carries no buffer.
const waiting_max = constants.limits.udp_receive_buffers * rotor.constants.coalesced_segments_max + receives_max;
/// A client has a UDP socket for each family (decision 156 ruling 13).
const receives_max: u32 = @typeInfo(client_loop.Family).@"enum".fields.len;

pub const Waiting = struct {
    events: [waiting_max]rotor.Event,
    first: u32,
    len: u32,

    pub fn clear(waiting: *Waiting) void {
        waiting.first = 0;
        waiting.len = 0;
    }

    /// Adds `event` behind the ones that wait.
    pub fn add(waiting: *Waiting, event: rotor.Event) void {
        assert(waiting.len < waiting_max);
        waiting.events[(waiting.first + waiting.len) % waiting_max] = event;
        waiting.len += 1;
    }

    /// Takes the event that waited longest, or null when none waits.
    pub fn take(waiting: *Waiting) ?rotor.Event {
        if (waiting.len == 0) return null;
        const event = waiting.events[waiting.first];
        waiting.first = (waiting.first + 1) % waiting_max;
        waiting.len -= 1;
        return event;
    }
};

const testing = std.testing;

test "decision 205: the datagrams that wait come out in the order they arrived, past the end of the ring" {
    var waiting: Waiting = undefined;
    waiting.clear();
    try testing.expectEqual(null, waiting.take());
    // One event stays in the ring at each step, so the places it uses go around the ring.
    waiting.add(.success(0, 0));
    for (1..2 * waiting_max) |number| {
        waiting.add(.success(number, 0));
        try testing.expectEqual(number - 1, waiting.take().?.user_data);
    }
    for (1..waiting_max) |number| waiting.add(.success(number, 0));
    try testing.expectEqual(waiting_max, waiting.len);
}
