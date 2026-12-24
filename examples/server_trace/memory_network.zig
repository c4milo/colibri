//! The network of the `server_trace` example: one TCP connection, in memory, between a hosted
//! client and a hosted server. A program of its own does these operations on its sockets and its
//! loop (docs/usage.md, "Host colibri on your own loop").
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;

/// The address and port of each client, which accept(2) gives a real host.
const client_address = server.Address.init(&.{ 127, 0, 0, 1 }, client_port);
const client_port: u16 = 50_000;

/// The most bytes on their way to one side.
const queue_bytes = 65_536;
const turns_max = 256;

/// One end of the connection: the bytes on their way to it, and its receive in flight.
const End = struct {
    queue: [queue_bytes]u8 = undefined,
    queue_len: usize = 0,
    /// The peer sends no more bytes.
    has_ended: bool = false,
    receive: ?colibri.Operation = null,
};

/// Joins one hosted client and one hosted server. Each type is that of a pointer to the object.
pub fn Connection(comptime ClientPointer: type, comptime ServerPointer: type) type {
    return struct {
        const Self = @This();

        client: ClientPointer,
        server: ServerPointer,
        client_end: End = .{},
        server_end: End = .{},
        accept: ?colibri.OperationId = null,

        /// Turns both objects at the instant `now_ns` until neither has work. Returns the earliest
        /// instant that one of them waits for, or the largest one for none.
        pub fn settle(self: *Self, now_ns: u64) !u64 {
            for (0..turns_max) |_| {
                // The server first, so that its accept waits for the client's connect.
                const server_wait = try turn(self, self.server, now_ns);
                const client_wait = try turn(self, self.client, now_ns);
                const has_moved = deliver(self, self.client, now_ns) or deliver(self, self.server, now_ns);
                if (!has_moved and client_wait > now_ns and server_wait > now_ns) return @min(client_wait, server_wait);
            }
            return error.TurnsExhausted;
        }
    };
}

// The steps of `settle`. `network` is a pointer to a `Connection`, and `object` is its client or its
// server.

/// Turns one object, and does each operation that it asks for. Returns when its next turn is.
fn turn(network: anytype, object: anytype, now_ns: u64) !u64 {
    if (object.stopped()) return std.math.maxInt(u64);
    const Object = @TypeOf(object.*);
    var operations: [Object.operations_max + Object.sockets_max]colibri.Operation = undefined;
    const turned = object.turn(now_ns, &operations);
    for (operations[0..turned.operations]) |operation| try perform(network, object, operation, now_ns);
    // A completion can give the object more work, so its next turn comes at once.
    if (turned.operations > 0) return now_ns;
    return switch (turned.wait) {
        .now => now_ns,
        .at_ns => |at_ns| at_ns,
        .none => std.math.maxInt(u64),
    };
}

fn perform(network: anytype, object: anytype, operation: colibri.Operation, now_ns: u64) !void {
    const end, const peer = ends_of(network, object);
    switch (operation.kind) {
        .accept => network.accept = operation.id,
        .connect => {
            network.client_end = .{};
            network.server_end = .{};
            // The two hold one connection, so the server's accept waits.
            network.server.complete(&.{ .id = network.accept.?, .result = .{ .accepted_from = client_address } }, now_ns);
            network.accept = null;
            object.complete(&.{ .id = operation.id, .result = .connected }, now_ns);
        },
        .receive => end.receive = operation,
        .send => |sent| {
            if (sent.bytes.len > queue_bytes - peer.queue_len) return error.QueueFull;
            @memcpy(peer.queue[peer.queue_len..][0..sent.bytes.len], sent.bytes);
            peer.queue_len += sent.bytes.len;
            object.complete(&.{ .id = operation.id, .result = .{ .sent = @intCast(sent.bytes.len) } }, now_ns);
        },
        .shutdown_send => {
            peer.has_ended = true;
            object.complete(&.{ .id = operation.id, .result = .shut_down }, now_ns);
        },
        .close => {
            peer.has_ended = true;
            if (end.receive) |receive| object.complete(&.{ .id = receive.id, .result = .canceled }, now_ns);
            end.receive = null;
            object.complete(&.{ .id = operation.id, .result = .closed }, now_ns);
        },
        // The accept of a server that stops. A cancel of what ended already needs nothing.
        .cancel => |named| if (network.accept == named.target) {
            network.accept = null;
            object.complete(&.{ .id = named.target, .result = .canceled }, now_ns);
        },
        // Neither object speaks QUIC.
        .receive_datagram, .send_datagram => unreachable,
    }
}

/// Gives the receive of `object` the bytes on their way to it, or their end. Returns
/// whether there were any.
fn deliver(network: anytype, object: anytype, now_ns: u64) bool {
    const end, _ = ends_of(network, object);
    const receive = end.receive orelse return false;
    if (end.queue_len == 0 and !end.has_ended) return false;
    const buffer = receive.kind.receive.buffer;
    const count = @min(end.queue_len, buffer.len);
    @memcpy(buffer[0..count], end.queue[0..count]);
    @memmove(end.queue[0 .. end.queue_len - count], end.queue[count..end.queue_len]);
    end.queue_len -= count;
    end.receive = null;
    object.complete(&.{ .id = receive.id, .result = .{ .received = @intCast(count) } }, now_ns);
    return true;
}

/// The end of `object`, and the end of its peer.
fn ends_of(network: anytype, object: anytype) struct { *End, *End } {
    if (@TypeOf(object) == @TypeOf(network.client)) return .{ &network.client_end, &network.server_end };
    return .{ &network.server_end, &network.client_end };
}
