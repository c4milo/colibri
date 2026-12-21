//! The tests of a worker's entry whose send begins when its socket is armed, as an entry's over
//! TLS does (`server_worker.zig`, design §8 step 80). The entry's `tls` alone chooses when its
//! send begins, and the engine knows nothing of the choice. So each test sets it on a connection
//! in cleartext, whose bytes the test reads as they are. The last test runs the worker's loop
//! over a socket on 127.0.0.1.
const std = @import("std");
const rotor = @import("rotor");
const constants = @import("../constants.zig");
const server_worker = @import("server_worker.zig");
const support = @import("server_worker_test_support.zig");

const testing = std.testing;

test "design §8 step 80: an entry over TLS begins no send in its step, and its socket's send begins after it" {
    const worker = try support.fresh_worker();
    const index = support.accept(worker, 0);
    const entry = &worker.session.entries[index];
    entry.tls = true;
    support.deliver(worker, index, support.get, constants.tick_ns);
    // The step wrote the response, and the socket holds nothing yet.
    try testing.expect(support.staged(worker, index).len == 0 and entry.has_unsent);
    // The worker begins the send once every entry of the turn was stepped.
    server_worker.begin_send_sealed(worker, index);
    try testing.expectEqualStrings(support.response, support.staged(worker, index));
    try testing.expect(!entry.has_unsent);
    // The entry has unsent bytes again. A socket that holds bytes in flight begins no second send.
    entry.has_unsent = true;
    server_worker.begin_send_sealed(worker, index);
    try testing.expect(entry.has_unsent);
}

test "design §8 step 80: a stopped socket begins no send" {
    const worker = try support.fresh_worker();
    const index = support.accept(worker, 0);
    const entry = &worker.session.entries[index];
    entry.tls = true;
    support.deliver(worker, index, support.get, constants.tick_ns);
    // The socket failed, so it sends no more, and the entry's bytes stay with the engine.
    worker.sockets[index].failed = true;
    server_worker.begin_send_sealed(worker, index);
    try testing.expect(support.staged(worker, index).len == 0 and entry.has_unsent);
}

test "design §8 step 80: the turn that answers an entry over TLS begins its send and arms its socket" {
    const worker = try support.fresh_worker();
    const port = try server_worker.bind_listeners(0, 1);
    defer rotor.sync.close_now(worker.listener);
    try worker.loop.init(&worker.loop_memory, &.{ .operations = worker.events.len });
    defer support.end_loop(worker);
    const now_ns = constants.tick_ns;
    const index = server_worker.free_socket(worker).?;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try support.turn_until(worker, index, .accepted, now_ns);
    worker.session.entries[index].tls = true;
    var write_buffer: [support.client_buffer_len]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try writer.interface.writeAll(support.get);
    try writer.interface.flush();
    // The turn that reads the request answers it. No step begins a send, so the response
    // leaves only when `arm` begins one for the socket, which then has a send in flight.
    try support.turn_until(worker, index, .read, now_ns);
    try testing.expect(worker.sockets[index].sending and worker.sockets[index].outgoing.len > 0);
    try support.turn_until(worker, index, .sent, now_ns);
    var read_buffer: [support.client_buffer_len]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    var answer: [support.response.len]u8 = undefined;
    try reader.interface.readSliceAll(&answer);
    try testing.expectEqualStrings(support.response, &answer);
}
