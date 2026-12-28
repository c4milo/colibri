//! The tests of the calls `server_pump.zig` makes on its engine (decision 176, design §8 steps 79
//! and 80): a step passes the engine a socket's unread bytes and never a read of none, and it
//! begins a send before it reads the engine's events, only when its entry has unsent bytes and the
//! socket has no send in flight. The engine here is a stand-in that notes each call, so the tests
//! open no socket and run no protocol. `fake_host_send_test.zig` runs the same loop over the real
//! engine.
const std = @import("std");
const server = @import("server");
const pump = @import("server_pump.zig");

const testing = std.testing;

/// The one connection of the tests, in slot 0. Generation 0 names no connection (decision 119).
const connection: server.ConnectionHandle = .{ .slot = 0, .generation = 1 };
/// What the stand-in engine's `output_stream` returns.
const output_bytes = "HTTP/1.1 200 OK\r\n\r\n";
/// The unread bytes of a test's socket, which the stand-in engine consumes whole.
const unread_len = 4;
/// The instant of each test's step.
const now_ns: u64 = 1;

/// The calls a test's steps make at most.
const calls_max = 32;

/// Stands in for the engine: counts each call and notes their order, reports the events a test
/// queued, one a call, and returns `output_bytes` to send. Test-only.
const Engine = struct {
    stream_reads: usize = 0,
    event_reads: usize = 0,
    begun: usize = 0,
    queued: []const server.Event = &.{},
    /// Whether the engine reports a `send` after each send begins, as it does while it holds
    /// bytes that `output_stream` had no space for.
    queued_after_begin: bool = false,
    /// The bytes that one read takes at most.
    read_len_max: usize = unread_len,
    /// A letter for each call, in order: `r` a read of bytes, `e` a read of events, `b` a send
    /// begun.
    noted: [calls_max]u8 = undefined,
    noted_len: usize = 0,

    const Input = union(enum) { none, stream: server.StreamBytes };
    const Accepted = struct { tls: bool, client_address: ?server.Address, user_data: ?u64 };

    fn note(engine: *Engine, call: u8) void {
        engine.noted[engine.noted_len] = call;
        engine.noted_len += 1;
    }

    fn calls(engine: *const Engine) []const u8 {
        return engine.noted[0..engine.noted_len];
    }

    pub fn receive(engine: *Engine, input: Input, _: u64, result: *server.ReceiveResult) void {
        switch (input) {
            .none => {
                engine.note('e');
                engine.event_reads += 1;
                result.consumed = 0;
            },
            .stream => |read| {
                engine.note('r');
                engine.stream_reads += 1;
                result.consumed = @min(read.bytes.len, engine.read_len_max);
            },
        }
        result.event = null;
        if (engine.queued.len == 0) return;
        result.event = engine.queued[0];
        engine.queued = engine.queued[1..];
    }

    pub fn output_stream(engine: *Engine, _: server.ConnectionHandle, _: u64) []const u8 {
        engine.note('b');
        engine.begun += 1;
        if (engine.queued_after_begin) engine.queued = &send_event;
        return output_bytes;
    }

    pub fn accept(_: *Engine, _: Accepted, _: u64) ?server.ConnectionHandle {
        return connection;
    }
};

/// Stands in for the router: it hands back each event, as the router does with a connection's own
/// events. Test-only.
const Router = struct {
    pub fn handle(_: Router, _: *Engine, reported: *const server.Event) server.Handled {
        return .{ .event = reported };
    }
};

/// Stands in for a socket: its unread bytes, the bytes in flight it holds, which a send in flight
/// reads, and whether it failed. Test-only.
const Socket = struct {
    input: [unread_len]u8 = @splat('x'),
    unread_len: usize = 0,
    outgoing: []const u8 = "",
    failed: bool = false,

    pub fn stopped(socket: *const Socket) bool {
        return socket.failed;
    }

    pub fn unread(socket: *Socket) []u8 {
        return socket.input[0..socket.unread_len];
    }

    pub fn consume(socket: *Socket, consumed: usize) void {
        socket.unread_len -= consumed;
    }

    pub fn give(socket: *Socket, bytes: []const u8) void {
        socket.outgoing = bytes;
    }
};

/// What the loop's functions read of a server: one entry, whose connection the engine holds.
/// Test-only.
const Run = struct {
    engine: Engine = .{},
    router: Router = .{},
    entries: [1]pump.Entry = .{.{ .handle = connection, .attached = true, .closing = false, .has_unsent = false }},
    entry_of: [1]?u32 = .{0},
    sockets: [1]Socket = .{.{}},
    pending: std.bit_set.IntegerBitSet(1) = .initEmpty(),
    received: server.ReceiveResult = .{ .consumed = 0, .event = null },
    undrained: bool = false,
    events_left: usize = std.math.maxInt(usize),
    over: bool = false,
    now_ns: u64 = 0,
};

/// The bytes of an earlier call that a test's socket still sends.
const in_flight = "earlier";
/// The `send` the engine reports for the tests' connection.
const send_event = [_]server.Event{.{ .send = connection }};
/// An event of request `number` of the tests' connection, which the router takes and may answer.
fn request_event(number: u64) server.Event {
    return .{ .writable = .{ .id = .{ .connection = connection, .number = number }, .user_data = 0 } };
}
const one_request = [_]server.Event{request_event(1)};
const two_requests = [_]server.Event{ request_event(1), request_event(1 + 1) };
/// The `finished` of a response of the tests' connection, to which the router writes nothing.
const finished_event = [_]server.Event{.{ .finished = .{ .id = .{ .connection = connection, .number = 1 }, .user_data = 0, .result = .sent } }};

test "a step with no unread bytes passes the engine no read" {
    var run: Run = .{};
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqual(0, run.engine.stream_reads);
    // One read of the engine's events, which reports none.
    try testing.expectEqual(1, run.engine.event_reads);
    try testing.expect(!run.pending.isSet(0));
}

test "decision 176: a step passes its unread bytes once, and begins one send for the engine's send" {
    var run: Run = .{};
    run.sockets[0].unread_len = unread_len;
    run.engine.queued = &send_event;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    // The engine consumed the bytes with its `send`, and no read follows with none left.
    try testing.expectEqual(1, run.engine.stream_reads);
    try testing.expectEqual(0, run.sockets[0].unread_len);
    // The step gave the socket the bytes, and the entry has no unsent bytes.
    try testing.expectEqual(1, run.engine.begun);
    try testing.expectEqualStrings(output_bytes, run.sockets[0].outgoing);
    try testing.expect(!run.entries[0].has_unsent);
    // An entry with no unsent bytes asks the engine for nothing.
    pump.begin_send(&run, 0);
    try testing.expectEqual(1, run.engine.begun);
}

test "design §8 step 80: what the router wrote is in flight before the engine's events are read" {
    var run: Run = .{};
    run.sockets[0].unread_len = unread_len;
    run.engine.queued = &one_request;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    // The read reported the request, which the router may answer: the send begins next, and the
    // read of the engine's events comes last.
    try testing.expectEqualStrings("rbe", run.engine.calls()[0..3]);
    try testing.expectEqualStrings(output_bytes, run.sockets[0].outgoing);
    // The send ended. The `finished` of a response brings no bytes, so its step begins no send.
    run.sockets[0].outgoing = "";
    run.engine.queued = &finished_event;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqual(1, run.engine.begun);
    try testing.expect(!run.entries[0].has_unsent);
}

test "design §8 step 80: the router may write at the end of a request and at a writable" {
    var head: server.Request = undefined;
    head.end = false;
    try testing.expect(!pump.router_writes(&.{ .request = head }));
    head.end = true;
    try testing.expect(pump.router_writes(&.{ .request = head }));
    const id: server.RequestId = .{ .connection = connection, .number = 1 };
    try testing.expect(!pump.router_writes(&.{ .body = .{ .id = id, .bytes = "", .end = false } }));
    try testing.expect(pump.router_writes(&.{ .body = .{ .id = id, .bytes = "", .end = true } }));
    try testing.expect(pump.router_writes(&.{ .trailers = undefined }));
    try testing.expect(pump.router_writes(&one_request[0]) and !pump.router_writes(&finished_event[0]));
    try testing.expect(!pump.router_writes(&send_event[0]));
}

test "design §8 step 139: in cleartext a step begins a send after a part of a body" {
    // A tunnel's route echoes each message as it reads it, at a part of the body that ends
    // nothing. The step asks the engine for the bytes before it reads the events, so the engine
    // reports no `send` for them.
    var run: Run = .{};
    run.sockets[0].unread_len = unread_len;
    run.engine.queued = &body_part;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqualStrings("rbee", run.engine.calls());
    try testing.expectEqualStrings(output_bytes, run.sockets[0].outgoing);
    // Over TLS the send begins once the turn's steps are over, and the engine's `send` says
    // whether the route wrote.
    var sealed: Run = .{};
    sealed.entries[0].tls = true;
    sealed.sockets[0].unread_len = unread_len;
    sealed.engine.queued = &body_part;
    pump.step(&sealed, 0, &sealed.sockets[0], now_ns);
    try testing.expectEqualStrings("ree", sealed.engine.calls());
    try testing.expect(!sealed.entries[0].has_unsent);
}
/// A part of request 1's body that ends nothing. Test-only.
const body_part = [_]server.Event{.{ .body = .{ .id = .{ .connection = connection, .number = 1 }, .bytes = "", .end = false } }};

test "decision 119 as amended: over TLS a step begins no send, and the driver's send follows it" {
    // The read reports the first request, and the engine holds the second for its events.
    var run: Run = .{};
    run.entries[0].tls = true;
    run.sockets[0].unread_len = unread_len;
    run.engine.queued = &two_requests;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    // Both requests were routed, and the step began no send.
    try testing.expectEqualStrings("reee", run.engine.calls());
    try testing.expect(run.sockets[0].outgoing.len == 0 and run.entries[0].has_unsent);
    try testing.expect(!run.pending.isSet(0));
    // The driver's one call seals both responses into one record.
    pump.begin_send_sealed(&run, 0);
    try testing.expectEqualStrings("reeeb", run.engine.calls());
    try testing.expectEqualStrings(output_bytes, run.sockets[0].outgoing);
    // In cleartext a response's send begins as soon as it is routed, before the events are read.
    // The second response waits for the send's end: a socket has one send in flight at most.
    var cleartext: Run = .{};
    cleartext.sockets[0].unread_len = unread_len;
    cleartext.engine.queued = &two_requests;
    pump.step(&cleartext, 0, &cleartext.sockets[0], now_ns);
    try testing.expectEqualStrings("rbeee", cleartext.engine.calls());
    try testing.expect(cleartext.entries[0].has_unsent and !cleartext.pending.isSet(0));
    // The send ended. The driver's call takes nothing of an entry in cleartext, and the next
    // step begins a send of the second response.
    cleartext.sockets[0].outgoing = "";
    pump.begin_send_sealed(&cleartext, 0);
    try testing.expectEqual(1, cleartext.engine.begun);
    pump.step(&cleartext, 0, &cleartext.sockets[0], now_ns);
    try testing.expectEqual(two_requests.len, cleartext.engine.begun);
}

test "design §8 step 80: an engine that reports a send after each send begins is asked once a turn" {
    // The engine holds bytes that one call had no space for, such as a coded response's bytes that
    // the output did not hold, and reports their `send` after each call. A second call would bring
    // the same event.
    for ([_]bool{ false, true }) |tls| {
        var run: Run = .{};
        run.entries[0].tls = tls;
        run.sockets[0].unread_len = unread_len;
        run.engine.queued = &one_request;
        run.engine.queued_after_begin = true;
        pump.step(&run, 0, &run.sockets[0], now_ns);
        // Over TLS the step begins no send, and the driver asks when it arms the socket.
        try testing.expectEqual(@as(usize, if (tls) 0 else 1), run.engine.begun);
        pump.begin_send_sealed(&run, 0);
        try testing.expectEqual(1, run.engine.begun);
        try testing.expect(!run.pending.isSet(0));
        // The entry has unsent bytes again, and no step and no call of the driver begins a send
        // before this one ends.
        run.entries[0].has_unsent = true;
        pump.step(&run, 0, &run.sockets[0], now_ns);
        pump.begin_send_sealed(&run, 0);
        try testing.expectEqual(1, run.engine.begun);
    }
}

test "design §8 step 80: what the router wrote to an event of the engine's is in flight in the same step" {
    var run: Run = .{};
    run.engine.queued = &one_request;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    // The socket had no unread bytes: the read of the events reported the request, and the next
    // pass began a send of what the router wrote. It read the events again, for what that brought.
    try testing.expectEqual(0, run.engine.stream_reads);
    try testing.expectEqualStrings("eebe", run.engine.calls());
    try testing.expectEqualStrings(output_bytes, run.sockets[0].outgoing);
    try testing.expect(!run.pending.isSet(0));
}

test "decision 176: a socket with a send in flight begins no other, and its entry keeps has_unsent" {
    var run: Run = .{};
    run.sockets[0].outgoing = in_flight;
    run.engine.queued = &send_event;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqual(0, run.engine.begun);
    // The entry keeps `has_unsent`, and waits for the send's end with no pass more.
    try testing.expect(run.entries[0].has_unsent and !run.pending.isSet(0));
    // The send ends, and the next send takes the entry's unsent bytes.
    run.sockets[0].outgoing = "";
    pump.begin_send(&run, 0);
    try testing.expectEqual(1, run.engine.begun);
    try testing.expectEqualStrings(output_bytes, run.sockets[0].outgoing);
}

test "design §8 step 80: a stopped socket begins no send, and its entry keeps has_unsent" {
    for ([_]bool{ false, true }) |tls| {
        var run: Run = .{};
        run.entries[0].tls = tls;
        run.entries[0].has_unsent = true;
        // The socket failed, so it sends no more: neither a step nor the driver asks the engine.
        run.sockets[0].failed = true;
        pump.step(&run, 0, &run.sockets[0], now_ns);
        pump.begin_send_sealed(&run, 0);
        try testing.expectEqual(0, run.engine.begun);
        try testing.expect(run.entries[0].has_unsent and !run.pending.isSet(0));
    }
}

test "an entry that a new socket takes has no unsent bytes of its last connection" {
    var run: Run = .{};
    // The entry's last connection ended while it had unsent bytes.
    run.entries[0] = .{ .handle = pump.no_connection, .attached = false, .closing = true, .has_unsent = true };
    run.entry_of[0] = null;
    try testing.expect(pump.accept(&run, 0, true, null, 0, now_ns));
    try testing.expect(run.entries[0].attached and !run.entries[0].closing);
    try testing.expect(!run.entries[0].has_unsent and run.entries[0].tls);
    pump.begin_send(&run, 0);
    try testing.expectEqual(0, run.engine.begun);
}

test "decision 205: a step past the turn's last event leaves its entry and the engine's events to the next turn" {
    const sends: [3]server.Event = @splat(send_event[0]);
    var run: Run = .{ .events_left = sends.len - 1 };
    run.engine.queued = &sends;
    run.sockets[0].unread_len = 0;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    // The step handled two events. The third one waits in the engine.
    try testing.expectEqual(1, run.engine.queued.len);
    try testing.expect(run.undrained);
    try testing.expect(run.pending.isSet(0));
    // A step with no event left reads no byte of its socket.
    run.sockets[0].unread_len = unread_len;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqual(unread_len, run.sockets[0].unread_len);
    try testing.expect(run.pending.isSet(0));
    // Each read takes one byte and reports an event, so a step with one event left takes one byte.
    run.engine.read_len_max = 1;
    run.engine.queued = &sends;
    run.events_left = 1;
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqual(unread_len - 1, run.sockets[0].unread_len);
    run.events_left = std.math.maxInt(usize);
    pump.step(&run, 0, &run.sockets[0], now_ns);
    try testing.expectEqual(0, run.engine.queued.len);
    try testing.expectEqual(0, run.sockets[0].unread_len);
    try testing.expect(!run.undrained and !run.pending.isSet(0));
}
