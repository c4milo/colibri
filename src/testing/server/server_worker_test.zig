//! The tests of one worker of the test-only server (`server_worker.zig`), in cleartext. They call
//! `handle` with events they make and never arm a socket, so no operation is submitted and no
//! loop runs: a peer that leaves, a deadline, a slot that waits for its socket's last send, a send
//! that took part of what the engine lent, the echo of two sockets, and a read of events that
//! stops at its bound. The last test alone runs the worker's loop, over a socket on 127.0.0.1, and
//! names the instant of each turn: a socket that receives again after its half-close (decision
//! 160).
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const server = @import("server");
const constants = @import("../constants.zig");
const server_mode = @import("server_mode.zig");
const server_socket = @import("server_socket.zig");
const server_worker = @import("server_worker.zig");

const testing = std.testing;
const Worker = server_worker.Worker;
const Kind = server_socket.Kind;
const handle = server_worker.handle;
const workers = &server_worker.workers;

/// The descriptor of the tests' sockets, which nothing reads. Test-only.
const test_descriptor: u32 = 0;
const get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const get_close = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
/// What every request gets. Test-only.
const response = "HTTP/1.1 200 OK\r\ncontent-type: " ++ constants.response_content_type ++
    "\r\ncontent-length: " ++ constants.response_content_length ++ "\r\n\r\n" ++ constants.response_body;
const response_closing = "HTTP/1.1 200 OK\r\ncontent-type: " ++ constants.response_content_type ++
    "\r\ncontent-length: " ++ constants.response_content_length ++ "\r\nConnection: close\r\n\r\n" ++ constants.response_body;

/// The final event of an operation of `kind` on the socket at `index` that succeeded with `count`.
/// Test-only.
fn event_of(index: usize, kind: Kind, count: u32) rotor.Event {
    return rotor.Event.success(server_socket.user_data(index, kind), count);
}

/// Starts worker 0 in the mode `server_mode` holds, with no socket, and returns it. Test-only.
fn fresh_worker() !*Worker {
    try server_worker.start(0);
    return &workers[0];
}

/// Hands the worker an accepted socket at `now_ns`, and returns the entry it took. Test-only.
fn accept(worker: *Worker, now_ns: u64) usize {
    const index = server_worker.free_socket(worker).?;
    handle(worker, &.{rotor.Event.success(server_worker.accept_user_data, test_descriptor)}, null, now_ns);
    assert(worker.sockets[index].live);
    return index;
}

/// Hands the socket at `index` `octets` as what its receive read: the one in flight, or the next
/// one when a turn without a loop submitted none. Test-only.
fn deliver(worker: *Worker, index: usize, octets: []const u8, now_ns: u64) void {
    const socket = &worker.sockets[index];
    const target = if (socket.receiving) socket.receive_target() else socket.receive_buffer();
    @memcpy(target[0..octets.len], octets);
    handle(worker, &.{event_of(index, .receive, @intCast(octets.len))}, null, now_ns);
}

/// What the socket at `index` holds to send: what the engine lent it in its step (decision 176).
/// Test-only.
fn staged(worker: *Worker, index: usize) []const u8 {
    return worker.sockets[index].outgoing;
}

/// The send of the socket at `index` takes `count` bytes of what it was lent, as the final event
/// of a send that `arm` would have submitted. Test-only.
fn send_took(worker: *Worker, index: usize, count: usize) void {
    worker.sockets[index].sending = true;
    handle(worker, &.{event_of(index, .send, @intCast(count))}, null, constants.tick_ns);
}

test "with port 0, every worker's listener has the port the kernel chose for the first" {
    const count = 3;
    const bound = try server_worker.bind_listeners(0, count);
    defer for (workers[0..count]) |*worker| rotor.sync.close_now(worker.listener);
    try testing.expect(bound != 0);
    for (workers[0..count]) |*worker| {
        try testing.expectEqual(bound, (try rotor.sync.local_address(worker.listener)).port);
    }
}

test "a peer that closes first ends its connection, and its socket and its slot are free again" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    const connection = worker.session.entries[index].handle;
    try testing.expect(worker.session.entries[index].attached);
    try testing.expect(worker.session.engine.live[connection.slot]);
    // The turn that accepted the socket arms it, with its first receive.
    try testing.expect(worker.touched.isSet(index));
    // A receive of no bytes is the peer closing its side: the engine hears
    // `transport_closed`, reports the connection's `ended`, and frees its slot.
    handle(worker, &.{event_of(index, .receive, 0)}, null, constants.tick_ns);
    try testing.expect(worker.sockets[index].failed);
    try testing.expect(!worker.session.entries[index].attached);
    try testing.expect(!worker.session.engine.live[connection.slot]);
    try testing.expectEqual(null, worker.session.entry_of[connection.slot]);
    // The socket is the worker's until Rotor's close of it, its last operation.
    try testing.expect(worker.sockets[index].live);
    handle(worker, &.{event_of(index, .close, 0)}, null, constants.tick_ns);
    try testing.expect(!worker.sockets[index].live);
    try testing.expectEqual(index, server_worker.free_socket(worker).?);
}

test "decision 110: a silent connection is closed once its deadline is handed to the engine" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    const deadline_ns = worker.session.deadline_ns().?;
    // Before the deadline the engine is not handed the instant, and nothing changes.
    handle(worker, &.{}, deadline_ns, deadline_ns - 1);
    try testing.expectEqual(0, worker.session.now_ns);
    try testing.expect(!worker.sockets[index].closing);
    handle(worker, &.{}, deadline_ns, deadline_ns);
    try testing.expect(worker.sockets[index].closing);
    try testing.expect(!worker.session.entries[index].attached);
    try testing.expectEqual(0, worker.sockets[index].outgoing.len);
}

test "the tick waits until the engine's deadline, and not at all while work is left" {
    const worker = try fresh_worker();
    const far_ns = rotor.constants.wait_ns_max + constants.tick_ns;
    try testing.expectEqual(rotor.constants.wait_ns_max, server_worker.wait_ns(worker, null, 0));
    try testing.expectEqual(rotor.constants.wait_ns_max, server_worker.wait_ns(worker, far_ns, 0));
    try testing.expectEqual(constants.tick_ns, server_worker.wait_ns(worker, far_ns, rotor.constants.wait_ns_max));
    // A deadline that has passed is handed over at once.
    try testing.expectEqual(0, server_worker.wait_ns(worker, constants.tick_ns, far_ns));
    // An entry that waits for a step keeps the tick from waiting.
    worker.session.mark(0);
    try testing.expectEqual(0, server_worker.wait_ns(worker, null, 0));
    try testing.expectEqual(@as(?usize, 0), worker.session.next_pending());
    try testing.expectEqual(rotor.constants.wait_ns_max, server_worker.wait_ns(worker, null, 0));
}

test "decision 176 as amended: a socket learns of its close with the lend, and its slot waits for the send" {
    const worker = try fresh_worker();
    for (0..constants.connections_per_worker_max) |_| _ = accept(worker, 0);
    try testing.expectEqual(null, server_worker.free_socket(worker));
    // The first socket's connection ends with its response. The engine lent it, so its bytes
    // are out: the socket learns of the close before it sends, and the slot waits for the send.
    const first = worker.session.entries[0].handle;
    deliver(worker, 0, get_close, constants.tick_ns);
    try testing.expect(worker.sockets[0].closing and worker.sockets[0].live);
    try testing.expect(worker.session.entries[0].attached and worker.session.engine.live[first.slot]);
    try testing.expectEqualStrings(response_closing, staged(worker, 0));
    // The send takes ten bytes. The engine lends a connection it closed nothing more, so the
    // socket holds the rest to send, and the slot still waits.
    const taken_len = 10;
    send_took(worker, 0, taken_len);
    try testing.expectEqualStrings(response_closing[taken_len..], staged(worker, 0));
    try testing.expect(worker.session.entries[0].attached and worker.session.engine.live[first.slot]);
    // The next send takes the rest, and the connection ends: the slot is free.
    send_took(worker, 0, response_closing.len - taken_len);
    try testing.expectEqual(0, staged(worker, 0).len);
    try testing.expect(!worker.session.entries[0].attached);
    try testing.expect(!worker.session.engine.live[first.slot]);
    handle(worker, &.{event_of(0, .close, 0)}, null, constants.tick_ns);
    // The next socket takes the freed slot, whose new generation its events carry.
    try testing.expectEqual(0, accept(worker, constants.tick_ns));
    const second = worker.session.entries[0].handle;
    try testing.expectEqual(first.slot, second.slot);
    try testing.expect(first.generation != second.generation);
    deliver(worker, 0, get, constants.tick_ns);
    try testing.expectEqualStrings(response, staged(worker, 0));
}

test "decision 176: a send that took part of what the engine lent sends the rest next" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    deliver(worker, index, get, constants.tick_ns);
    try testing.expectEqualStrings(response, staged(worker, index));
    // The send takes ten bytes. The rest moves to the front of the engine's output, and the
    // socket's next send writes it.
    const taken_len = 10;
    send_took(worker, index, taken_len);
    try testing.expectEqualStrings(response[taken_len..], staged(worker, index));
    // The engine heard of the ten bytes, so it lends no byte of them again.
    send_took(worker, index, response.len - taken_len);
    try testing.expectEqual(0, staged(worker, index).len);
}

test "decision 176 as amended: a closed connection's socket whose send fails frees its slot" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    const slot = worker.session.entries[index].handle.slot;
    deliver(worker, index, get_close, constants.tick_ns);
    try testing.expect(worker.sockets[index].closing and worker.session.engine.live[slot]);
    // The send fails: the socket holds no rest to send, and the engine ends the connection.
    worker.sockets[index].sending = true;
    handle(worker, &.{rotor.Event.failure(server_socket.user_data(index, .send), .connection_reset)}, null, constants.tick_ns);
    try testing.expectEqual(0, staged(worker, index).len);
    try testing.expect(!worker.session.entries[index].attached and !worker.session.engine.live[slot]);
}

test "design §8 step 80: a socket that holds a lend takes no second one before its send ends" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    deliver(worker, index, get, constants.tick_ns);
    try testing.expectEqualStrings(response, staged(worker, index));
    // A second request arrives before the socket's send started. Its response waits in the
    // engine, and the socket still holds the first lend alone.
    deliver(worker, index, get, constants.tick_ns);
    try testing.expectEqualStrings(response, staged(worker, index));
    try testing.expect(worker.session.entries[index].send_owed);
    // The send ends, and the step after it lends the second response.
    send_took(worker, index, response.len);
    try testing.expectEqualStrings(response, staged(worker, index));
}

test "decision 176: a socket with a send in flight reads on, and sends the answer after it" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    const socket = &worker.sockets[index];
    deliver(worker, index, get, constants.tick_ns);
    // The first answer's send starts, as `arm` starts it.
    try testing.expectEqualStrings(response, staged(worker, index));
    socket.sending = true;
    // The next request arrives while the first answer's send is in flight: the socket reads it,
    // and its answer waits in the engine.
    deliver(worker, index, get, constants.tick_ns);
    try testing.expectEqual(0, socket.input_len);
    try testing.expectEqualStrings(response, staged(worker, index));
    // The send ends, and the socket takes the second answer.
    send_took(worker, index, response.len);
    try testing.expectEqualStrings(response, staged(worker, index));
}

test "the echo mode returns each of a worker's sockets its own request" {
    // `--echo` with `--h11`, as the HTTP Garden runs the server.
    server_mode.echo_mode = true;
    server_mode.versions = .{ .h2 = false };
    defer server_mode.echo_mode = false;
    defer server_mode.versions = .{};
    const worker = try fresh_worker();
    const first = accept(worker, 0);
    const second = accept(worker, 0);
    // The first socket's head arrives, then the second's whole request, then the first's content.
    deliver(worker, first, "POST /one HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n", constants.tick_ns);
    try testing.expectEqual(0, staged(worker, first).len);
    deliver(worker, second, "GET /two HTTP/1.1\r\nHost: b\r\n\r\n", constants.tick_ns);
    // "/two", and no content.
    try testing.expect(std.mem.indexOf(u8, staged(worker, second), "\"uri\":\"L3R3bw==\"") != null);
    try testing.expect(std.mem.endsWith(u8, staged(worker, second), "\"body\":\"\"}"));
    deliver(worker, first, "abc", constants.tick_ns);
    // "/one", and "abc".
    try testing.expect(std.mem.indexOf(u8, staged(worker, first), "\"uri\":\"L29uZQ==\"") != null);
    try testing.expect(std.mem.endsWith(u8, staged(worker, first), "\"body\":\"YWJj\"}"));
}

test "steps that stop at their bound are taken again until the response is whole" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    // One event a loop: no step ends in one pass, and the worker steps the entry again.
    worker.session.events_max = 1;
    deliver(worker, index, get_close, constants.tick_ns);
    try testing.expect(worker.session.settled());
    try testing.expectEqualStrings(response_closing, staged(worker, index));
    // The engine closes the connection once the send took the response.
    send_took(worker, index, response_closing.len);
    try testing.expect(worker.session.settled());
    try testing.expect(worker.sockets[index].closing);
    try testing.expect(!worker.session.entries[index].attached);
}

test "a read of the engine's events that stops at its bound goes on in the next turn" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    deliver(worker, index, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n", constants.tick_ns);
    // One event a read. The peer leaves, which owes two events: its request's `cancelled` and its
    // connection's `ended`. Its socket failed, so no step of its entry reads the engine's
    // events: the worker does, in this turn and the next, with no deadline due.
    worker.session.events_max = 1;
    handle(worker, &.{event_of(index, .receive, 0)}, null, constants.tick_ns);
    try testing.expect(!worker.session.settled());
    try testing.expectEqual(0, server_worker.wait_ns(worker, null, constants.tick_ns));
    handle(worker, &.{}, null, constants.tick_ns);
    try testing.expect(worker.session.settled());
    try testing.expect(!worker.session.entries[index].attached);
}

test "a socket Rotor has closed keeps its entry until its connection has ended" {
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    // What a read of the engine's events that stopped at its bound leaves: the socket's last
    // event arrived, and its connection's `ended` has not been read.
    handle(worker, &.{event_of(index, .close, 0)}, null, constants.tick_ns);
    try testing.expect(worker.sockets[index].live);
    try testing.expect(worker.session.entries[index].attached);
    // The engine reports the end, and the entry is free for the next socket.
    worker.session.peer_closed(index, constants.tick_ns);
    handle(worker, &.{}, null, constants.tick_ns);
    try testing.expect(!worker.sockets[index].live);
    try testing.expectEqual(index, accept(worker, constants.tick_ns));
}

test "design §8 step 13f: the --routes mode answers through the worker's router" {
    server_mode.routes_mode = .github;
    defer server_mode.routes_mode = .none;
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    deliver(worker, index, "GET /users/colibri/repos HTTP/1.1\r\nHost: a\r\n\r\n", constants.tick_ns);
    try testing.expect(std.mem.endsWith(u8, staged(worker, index), "\r\n\r\nok\n"));
}

test "design §8 step 13l: the --routes kubernetes mode answers through its own router" {
    server_mode.routes_mode = .kubernetes;
    defer server_mode.routes_mode = .none;
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    // A route of the Kubernetes sample, which the GitHub API's routes do not hold.
    const request = "GET /apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/x HTTP/1.1\r\nHost: a\r\n\r\n";
    deliver(worker, index, request, constants.tick_ns);
    try testing.expect(std.mem.endsWith(u8, staged(worker, index), "\r\n\r\nok\n"));
}

test "design §8 step 13f: an accepted socket sends at once, with Nagle's algorithm off" {
    const descriptor = std.c.socket(std.c.AF.INET, std.c.SOCK.STREAM, 0);
    try testing.expect(descriptor >= 0);
    defer _ = std.c.close(descriptor);
    // The worker's accept takes the socket, as it takes each socket its listener accepts.
    const worker = try fresh_worker();
    handle(worker, &.{rotor.Event.success(server_worker.accept_user_data, @intCast(descriptor))}, null, constants.tick_ns);
    var enabled: c_int = 0;
    var enabled_len: std.c.socklen_t = @sizeOf(c_int);
    try testing.expectEqual(0, std.c.getsockopt(descriptor, std.c.IPPROTO.TCP, std.c.TCP.NODELAY, &enabled, &enabled_len));
    try testing.expect(enabled != 0);
}

test "decision 160: a 405 before a body past the bound goes out whole, then the socket half-closes and reads on" {
    server_mode.routes_mode = .github;
    defer server_mode.routes_mode = .none;
    const worker = try fresh_worker();
    const index = accept(worker, 0);
    const socket = &worker.sockets[index];
    deliver(worker, index, "POST /emojis HTTP/1.1\r\nHost: a\r\nContent-Length: 1048576\r\n\r\nabc", constants.tick_ns);
    // RFC 9112 §9.6: the socket holds the whole response. The engine lent it, so it asks for the
    // half-close at once (decision 176 as amended), and `arm` submits the shutdown once the send
    // took the response.
    try testing.expect(std.mem.startsWith(u8, staged(worker, index), "HTTP/1.1 405 "));
    try testing.expect(std.mem.endsWith(u8, staged(worker, index), "\r\n\r\n"));
    try testing.expect(socket.half_closing and !socket.closing);
    send_took(worker, index, socket.outgoing.len);
    try testing.expect(socket.half_closing and !socket.closing);
    // The peer's bytes after the half-close are read and discarded, and nothing is sent.
    deliver(worker, index, "more of the body", constants.tick_ns);
    try testing.expectEqual(0, socket.unread().len);
    try testing.expectEqual(0, socket.outgoing.len);
    // The shutdown ends, then the peer closes, which ends the connection.
    handle(worker, &.{event_of(index, .shutdown, 0)}, null, constants.tick_ns);
    try testing.expect(!socket.failed and worker.session.entries[index].attached);
    handle(worker, &.{event_of(index, .receive, 0)}, null, constants.tick_ns);
    try testing.expect(!worker.session.entries[index].attached);
}

/// How long one turn of a test's own loop waits for an event, and the turns one wait of a test
/// takes at most. A turn returns as soon as an event is ready. A wait takes all its turns, 10 s,
/// only when its event never comes, and the test then fails. Test-only.
const turn_wait_ns: u64 = 10_000_000;
const turns_max: usize = 1000;
/// The buffers of the test client's reader and writer, and the room for an answer. Test-only.
const client_buffer_len = 256;
const answer_len_max = 1024;

/// One turn of the worker's loop at `now_ns`, an instant that the test names. Returns the bytes
/// that the receives of the socket at `index` read in the turn. Test-only.
fn turn_at(worker: *Worker, index: usize, now_ns: u64) !usize {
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

/// What a test waits for in a worker's socket: the end of the shutdown of its write side, a
/// receive that read bytes, the end of its connection, or its own end. Test-only.
const Wait = enum { shut_down, read, ended, freed };

/// Turns the worker's loop at `now_ns` until `wait` holds for the socket at `index`, and fails
/// after `turns_max` turns. Test-only.
fn turn_until(worker: *Worker, index: usize, wait: Wait, now_ns: u64) !void {
    const socket = &worker.sockets[index];
    for (0..turns_max) |_| {
        const read = try turn_at(worker, index, now_ns);
        const reached = switch (wait) {
            .shut_down => socket.live and socket.shutdown_submitted and !socket.shutting_down,
            .read => read > 0,
            .ended => !worker.session.entries[index].attached,
            .freed => !socket.live,
        };
        if (reached) return;
    }
    return error.TestUnexpectedResult;
}

/// Ends the loop of a test that ran it: no operation stays in flight. Test-only.
fn end_loop(worker: *Worker) void {
    worker.loop.cancel_all();
    worker.loop.drain(&worker.events) catch {};
    worker.loop.deinit();
}

test "decision 160: after the half-close the socket receives again, and the peer's close ends the connection" {
    server_mode.routes_mode = .github;
    defer server_mode.routes_mode = .none;
    const worker = try fresh_worker();
    const port = try server_worker.bind_listeners(0, 1);
    defer rotor.sync.close_now(worker.listener);
    try worker.loop.init(&worker.loop_memory, &.{ .operations = worker.events.len });
    defer end_loop(worker);
    // Each turn gets this one instant, so the bound of `half_close_ns` cannot pass in the test.
    const now_ns = constants.tick_ns;
    const index = server_worker.free_socket(worker).?;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try address.connect(io, .{ .mode = .stream });
    var client_open = true;
    defer if (client_open) stream.close(io);
    var write_buffer: [client_buffer_len]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    // RFC 9112 §9.3: 1 MiB is past `discard_len_max`, so the server closes in stages.
    try writer.interface.writeAll("POST /emojis HTTP/1.1\r\nHost: a\r\nContent-Length: 1048576\r\n\r\nabc");
    try writer.interface.flush();
    try turn_until(worker, index, .shut_down, now_ns);
    const socket = &worker.sockets[index];
    try testing.expect(socket.half_closing and !socket.closing and !socket.failed);
    // RFC 9112 §9.6: the bound runs from the `half_close`, at the one instant of this test.
    try testing.expectEqual(now_ns + server.constants.limits.half_close_ns, worker.session.deadline_ns().?);
    // The shutdown ran, so the read ends at the end of the server's data, and waits for no clock.
    var read_buffer: [client_buffer_len]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    var answer_room: [answer_len_max]u8 = undefined;
    const answer = answer_room[0..try reader.interface.readSliceShort(&answer_room)];
    try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 405 "));
    try testing.expect(std.mem.endsWith(u8, answer, "\r\n\r\n"));
    // RFC 9110 §10.1.1: the Content-Length is past the bound, so the 405 says that the server closes.
    try testing.expect(std.mem.indexOf(u8, answer, "\r\nConnection: close\r\n") != null);
    // RFC 9112 §9.6: the client writes on, and the socket reads the bytes and then receives again.
    try writer.interface.writeAll("more of the body");
    try writer.interface.flush();
    try turn_until(worker, index, .read, now_ns);
    try testing.expect(socket.receiving and socket.unread().len == 0);
    // The peer closes first. The receive reads its close, and the connection ends with no `close`
    // from the engine, at the instant of the `half_close`.
    stream.close(io);
    client_open = false;
    try turn_until(worker, index, .ended, now_ns);
    try testing.expect(socket.failed and !worker.session.entries[index].closing);
    try turn_until(worker, index, .freed, now_ns);
}
