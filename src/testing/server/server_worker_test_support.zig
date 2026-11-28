//! What the tests of one worker of the test-only server share (`server_worker_test.zig`,
//! `server_worker_sealed_test.zig`): the events a test makes for `handle`, a worker with no
//! socket, and the turns of a test that runs the worker's loop over a socket on 127.0.0.1. Split
//! off `server_worker_test.zig` for length. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const constants = @import("../constants.zig");
const server_socket = @import("server_socket.zig");
const server_worker = @import("server_worker.zig");

const Worker = server_worker.Worker;
const Kind = server_socket.Kind;
const handle = server_worker.handle;
const workers = &server_worker.workers;

/// The descriptor of the tests' sockets, which nothing reads. Test-only.
pub const test_descriptor: u32 = 0;
pub const get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
pub const get_close = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
/// What every request gets. Test-only.
pub const response = "HTTP/1.1 200 OK\r\ncontent-type: " ++ constants.response_content_type ++
    "\r\ncontent-length: " ++ constants.response_content_length ++ "\r\n\r\n" ++ constants.response_body;
pub const response_closing = "HTTP/1.1 200 OK\r\ncontent-type: " ++ constants.response_content_type ++
    "\r\ncontent-length: " ++ constants.response_content_length ++ "\r\nConnection: close\r\n\r\n" ++ constants.response_body;

/// The final event of an operation of `kind` on the socket at `index` that succeeded with `count`.
/// Test-only.
pub fn event_of(index: usize, kind: Kind, count: u32) rotor.Event {
    return rotor.Event.success(server_socket.user_data(index, kind), count);
}

/// Starts worker 0 in the mode `server_mode` holds, with no socket, and returns it. Test-only.
pub fn fresh_worker() !*Worker {
    try server_worker.start(0);
    return &workers[0];
}

/// Hands the worker an accepted socket at `now_ns`, and returns the entry it took. Test-only.
pub fn accept(worker: *Worker, now_ns: u64) usize {
    const index = server_worker.free_socket(worker).?;
    handle(worker, &.{rotor.Event.success(server_worker.accept_user_data, test_descriptor)}, null, now_ns);
    assert(worker.sockets[index].live);
    return index;
}

/// Hands the socket at `index` `octets` as what its receive read: the one in flight, or the next
/// one when a turn without a loop submitted none. Test-only.
pub fn deliver(worker: *Worker, index: usize, octets: []const u8, now_ns: u64) void {
    const socket = &worker.sockets[index];
    const target = if (socket.receiving) socket.receive_target() else socket.receive_buffer();
    @memcpy(target[0..octets.len], octets);
    handle(worker, &.{event_of(index, .receive, @intCast(octets.len))}, null, now_ns);
}

/// What the socket at `index` holds to send: what the engine lent it in its step (decision 176).
/// Test-only.
pub fn staged(worker: *Worker, index: usize) []const u8 {
    return worker.sockets[index].outgoing;
}

/// The send of the socket at `index` takes `count` bytes of what it was lent, as the final event
/// of a send that `arm` would have submitted. Test-only.
pub fn send_took(worker: *Worker, index: usize, count: usize) void {
    worker.sockets[index].sending = true;
    handle(worker, &.{event_of(index, .send, @intCast(count))}, null, constants.tick_ns);
}

/// How long one turn of a test's own loop waits for an event, and the turns one wait of a test
/// takes at most. A turn returns as soon as an event is ready. A wait takes all its turns, 10 s,
/// only when its event never comes, and the test then fails. Test-only.
pub const turn_wait_ns: u64 = 10_000_000;
pub const turns_max: usize = 1000;
/// The buffers of the test client's reader and writer, and the room for an answer. Test-only.
pub const client_buffer_len = 256;
pub const answer_len_max = 1024;

/// One turn of the worker's loop at `now_ns`, an instant that the test names. Returns the bytes
/// that the receives of the socket at `index` read in the turn. Test-only.
pub fn turn_at(worker: *Worker, index: usize, now_ns: u64) !usize {
    server_worker.arm_accept(worker);
    const deadline_ns = worker.session.deadline_ns();
    const count = try worker.loop.tick(&worker.events, turn_wait_ns);
    var read: usize = 0;
    for (worker.events[0..count]) |event| {
        if (event.user_data == server_socket.user_data(index, .receive)) read += event.outcome() catch 0;
    }
    handle(worker, worker.events[0..count], deadline_ns, now_ns);
    server_worker.arm(worker);
    return read;
}

/// What a test waits for in a worker's socket: its accept, the end of the shutdown of its write
/// side, a receive that read bytes, the end of a send that took every byte the engine lent, the
/// end of its connection, or its own end. Test-only.
pub const Wait = enum { accepted, shut_down, read, sent, ended, freed };

/// Turns the worker's loop at `now_ns` until `wait` holds for the socket at `index`, and fails
/// after `turns_max` turns. Test-only.
pub fn turn_until(worker: *Worker, index: usize, wait: Wait, now_ns: u64) !void {
    const socket = &worker.sockets[index];
    for (0..turns_max) |_| {
        const read = try turn_at(worker, index, now_ns);
        const reached = switch (wait) {
            .accepted => socket.live,
            .shut_down => socket.live and socket.shutdown_submitted and !socket.shutting_down,
            .read => read > 0,
            .sent => !socket.sending and socket.outgoing.len == 0 and !worker.session.entries[index].send_owed,
            .ended => !worker.session.entries[index].attached,
            .freed => !socket.live,
        };
        if (reached) return;
    }
    return error.TestUnexpectedResult;
}

/// Ends the loop of a test that ran it: no operation stays in flight. Test-only.
pub fn end_loop(worker: *Worker) void {
    worker.loop.cancel_all();
    worker.loop.drain(&worker.events) catch {};
    worker.loop.deinit();
}
