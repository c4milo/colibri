//! The tests of the sends that design §9's server session begins, and of what it asks the engine
//! (decision 176). An h2 stream whose window opens slowly: each step begins a send of what it
//! wrote before it reads again, so the stream's send meter never waits on the output, and the
//! engine cuts the stream at the send rate (decision 110 as amended). Then the calls the session
//! does not make: no read for a socket with no unread bytes, and no `output_stream` for an entry
//! with no unsent bytes. The last tests pass a session whose engine is a stand-in that counts each
//! call: a step passes its unread bytes once, and answers a request that its read of the
//! engine's events reports.
const std = @import("std");
const server = @import("server");
const h2 = @import("h2");
const session_module = @import("server_session.zig");
const server_mode = @import("server_mode.zig");

const testing = std.testing;
/// A session of one entry. Test-only.
const Session = session_module.Session(1);

/// The session, its configuration and its buffers, outside any stack frame. Test-only.
var test_session: Session align(@alignOf(Session)) = undefined;
var test_config: server.Config align(@alignOf(server.Config)) = .{ .cpu_features = .none() };
var test_input: [input_len]u8 = undefined;
const input_len = 256;
/// What the socket sent: every byte in flight, as a socket whose sends complete at once. Test-only.
var test_sent: [sent_len_max]u8 = undefined;
var sent_len: usize = 0;
const sent_len_max = 65_536;

/// The client preface with a SETTINGS_INITIAL_WINDOW_SIZE (0x4) of 0, so a stream's window opens
/// by WINDOW_UPDATE alone (RFC 9113 §6.9.2), then the acknowledgment of the server's SETTINGS.
const preface_no_window = h2.constants.protocol.client_preface ++ "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++
    "\x00\x04\x00\x00\x00\x00" ++ "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
/// A HEADERS frame on stream 1 ending it, whose block is the static table's `:method: GET`,
/// `:scheme: http` and `:path: /` (RFC 7541 §6.1, Appendix A).
const get_frame = "\x00\x00\x03\x01\x05\x00\x00\x00\x01" ++ "\x82\x86\x84";
/// A WINDOW_UPDATE of one byte on stream 1 (RFC 9113 §6.9).
const window_update = "\x00\x00\x04\x08\x00\x00\x00\x00\x01" ++ "\x00\x00\x00\x01";
/// A RST_STREAM on stream 1 with CANCEL, 0x8 (RFC 9113 §6.4, §7).
const reset_cancel = "\x00\x00\x04\x03\x00\x00\x00\x00\x01" ++ "\x00\x00\x00\x08";
/// The seconds the peer opens its window for at most: past decision 110's default grace period
/// and window, 10 s each. The answer is longer than one byte for each of them.
const seconds_max: u64 = 40;
const body_len: u32 = 1024;

/// Steps the entry over `octets` at `now_ns`. Each send goes out whole, and the entry is stepped
/// again until a step begins no send. Test-only.
fn step_at(octets: []const u8, now_ns: u64) void {
    @memcpy(test_input[0..octets.len], octets);
    var input: []u8 = test_input[0..octets.len];
    // Bounded: each pass ends a send, or ends the loop.
    for (0..input_len) |_| {
        const stepped = test_session.step(0, input, true, now_ns);
        input = input[stepped.consumed..];
        const to_send = stepped.to_send;
        @memcpy(test_sent[sent_len..][0..to_send.len], to_send);
        sent_len += to_send.len;
        if (to_send.len == 0) return;
        test_session.sent(0, to_send.len, now_ns);
    }
}

test "decision 110 as amended: an h2 stream whose window opens an octet a second is cut at the send rate" {
    server_mode.set_answer_body(body_len, false);
    defer server_mode.reset_answer_body();
    test_config = .{ .cpu_features = .none(), .protocols = .{ .h11 = false } };
    try test_session.init(&test_config, .{ .unix_seconds = 0, .monotonic_ns = 0 });
    try testing.expect(test_session.accept(0, false, null, 0));
    sent_len = 0;
    step_at(preface_no_window, 0);
    step_at(get_frame, 0);
    try testing.expectEqual(1, test_session.entries[0].answers.unanswered_count);
    for (1..seconds_max) |second| {
        const now_ns = second * server.constants.nanoseconds_per_second;
        test_session.on_instant(now_ns);
        step_at("", now_ns);
        if (test_session.entries[0].answers.unanswered_count == 0) break;
        step_at(window_update, now_ns);
    }
    // The engine reset the stream, and the session forgot its answer.
    try testing.expectEqual(0, test_session.entries[0].answers.unanswered_count);
    try testing.expect(std.mem.indexOf(u8, test_sent[0..sent_len], reset_cancel) != null);
}

const get_h11 = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
/// The instants of the h11 test's calls. Test-only.
const first_ns: u64 = 1_000;
const later_ns: u64 = 2_000;

/// The instant the entry's connection last checked its deadlines at: each call the engine makes
/// on the connection at a new instant moves it. Test-only.
fn asked_ns() ?u64 {
    return test_session.engine.tcp[test_session.entries[0].handle.slot].clock.checked_ns;
}

test "a step begins a send of the response it wrote, and one with no bytes asks the engine for no read and no bytes" {
    test_config = .{ .cpu_features = .none(), .protocols = .{ .h2 = false } };
    try test_session.init(&test_config, .{ .unix_seconds = 0, .monotonic_ns = 0 });
    try testing.expect(test_session.accept(0, false, null, 0));
    @memcpy(test_input[0..get_h11.len], get_h11);
    const answered = test_session.step(0, test_input[0..get_h11.len], true, first_ns);
    try testing.expectEqual(get_h11.len, answered.consumed);
    // The step began a send of the response it wrote, so the entry has no unsent bytes.
    try testing.expect(std.mem.startsWith(u8, answered.to_send, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(!test_session.entries[0].has_unsent and !answered.done);
    test_session.sent(0, answered.to_send.len, first_ns);
    // At a later instant no deadline is due, and the engine has nothing to report.
    test_session.on_instant(later_ns);
    try testing.expectEqual(@as(?u64, first_ns), asked_ns());
    // The socket has no unread bytes and the entry has no unsent bytes, so the step passes the
    // engine no bytes and asks it for none to send.
    const idle = test_session.step(0, test_input[0..0], true, later_ns);
    try testing.expectEqual(0, idle.consumed + idle.to_send.len);
    try testing.expectEqual(@as(?u64, first_ns), asked_ns());
    try testing.expectEqual(null, test_session.next_pending());
    // The connection ends while its entry has unsent bytes, and the entry's next connection has
    // none.
    test_session.peer_closed(0, later_ns);
    test_session.entries[0].has_unsent = true;
    try testing.expect(test_session.accept(0, false, null, later_ns));
    try testing.expect(!test_session.entries[0].has_unsent);
}

const get_h11_close = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

test "decision 176 as amended: a step reads the close that its send brought when it began, and the slot waits for the send's end" {
    test_config = .{ .cpu_features = .none(), .protocols = .{ .h2 = false } };
    try test_session.init(&test_config, .{ .unix_seconds = 0, .monotonic_ns = 0 });
    try testing.expect(test_session.accept(0, false, null, 0));
    @memcpy(test_input[0..get_h11_close.len], get_h11_close);
    // The socket has a send in flight: the response waits for the next send, and the close with it.
    const held = test_session.step(0, test_input[0..get_h11_close.len], false, first_ns);
    try testing.expect(!held.done and held.to_send.len == 0);
    // The send ended: the step begins a send of the response, and reads the close that it brought.
    const closing = test_session.step(0, test_input[0..0], true, first_ns);
    try testing.expect(closing.done and std.mem.startsWith(u8, closing.to_send, "HTTP/1.1 200 OK\r\n"));
    // The engine holds the bytes in flight, and the connection, until the send's count comes back.
    try testing.expect(test_session.entries[0].attached);
    test_session.sent(0, closing.to_send.len, first_ns);
    _ = test_session.step(0, test_input[0..0], true, first_ns);
    try testing.expect(!test_session.entries[0].attached);
}

/// The one connection of the stand-in engine, in slot 0. Test-only.
const counted_connection: server.ConnectionHandle = .{ .slot = 0, .generation = 1 };
const counted_events_max = 16;

/// What the stand-in engine's `output_stream` returns. Test-only.
const counted_output = "bytes";

/// Stands in for the engine: counts its reads of bytes and the sends that begin, notes the order
/// of its calls, and reports the events a test queued, one a call. It takes the response to
/// request `n` once it has reported `n` events, as an engine takes a response only to a request
/// it has reported. Test-only.
const CountingEngine = struct {
    queued: []const server.Event = &.{},
    reported: u64 = 0,
    stream_reads: usize = 0,
    begun: usize = 0,
    /// The bytes of content the engine has space for: `write_body` takes them, and with none
    /// left it is blocked.
    body_space: usize = std.math.maxInt(usize),
    /// Whether the engine reports a `send` after each send begins, as it does while it holds
    /// bytes that `output_stream` had no space for.
    queued_after_begin: bool = false,
    /// A letter for each call, in order: `r` a read of bytes, `e` a read of events, `w` a
    /// response's head written, and `b` a send begun.
    calls: [counted_calls_max]u8 = undefined,
    calls_len: usize = 0,

    const Input = union(enum) { none, stream: server.StreamBytes };
    const Accepted = struct { tls: bool };

    fn note(engine: *CountingEngine, call: u8) void {
        engine.calls[engine.calls_len] = call;
        engine.calls_len += 1;
    }

    pub fn accept(_: *CountingEngine, _: Accepted, _: u64) ?server.ConnectionHandle {
        return counted_connection;
    }

    pub fn receive(engine: *CountingEngine, input: Input, _: u64, result: *server.ReceiveResult) void {
        result.consumed = 0;
        switch (input) {
            .none => engine.note('e'),
            .stream => |read| {
                engine.note('r');
                engine.stream_reads += 1;
                result.consumed = read.bytes.len;
            },
        }
        result.event = null;
        if (engine.queued.len == 0) return;
        result.event = engine.queued[0];
        engine.queued = engine.queued[1..];
        engine.reported += 1;
    }

    pub fn respond(engine: *CountingEngine, id: server.RequestId, _: server.ResponseHeader) server.SendError!void {
        if (id.number > engine.reported) return error.Blocked;
        engine.note('w');
    }

    pub fn write_body(engine: *CountingEngine, _: server.RequestId, content: server.ResponseBody) server.SendError!usize {
        if (engine.body_space == 0) return error.Blocked;
        const taken = @min(content.bytes.len, engine.body_space);
        engine.body_space -= taken;
        return taken;
    }

    pub fn output_stream(engine: *CountingEngine, _: server.ConnectionHandle, _: u64) []const u8 {
        engine.note('b');
        engine.begun += 1;
        if (engine.queued_after_begin) engine.queued = &counted_send;
        return counted_output;
    }
};
/// The `send` of the stand-in's connection. Test-only.
const counted_send = [_]server.Event{.{ .send = counted_connection }};
/// The calls a test's steps make at most. Test-only.
const counted_calls_max = 32;

/// What a step reads of a session, over the stand-in engine. Test-only.
const CountingSession = struct {
    engine: CountingEngine = .{},
    entries: [1]session_module.Entry = undefined,
    entry_of: [1]?u32 = .{null},
    pending: std.bit_set.IntegerBitSet(1) = .initEmpty(),
    undrained: bool = false,
    events_max: usize = counted_events_max,
    now_ns: u64 = 0,
    received: server.ReceiveResult = .{ .consumed = 0, .event = null },
    /// No router, where each response is one of the entry's answers, or the stand-in router.
    routes: union(enum) { none, taking: *TakingRouter } = .none,

    /// The calls the stand-in engine took, a letter each.
    fn calls(session: *const CountingSession) []const u8 {
        return session.engine.calls[0..session.engine.calls_len];
    }
};
/// Stands in for the router: it takes each event of a request, and writes nothing. Test-only.
const TakingRouter = struct {
    pub fn handle(_: *TakingRouter, _: *void, _: *CountingEngine, _: *const server.Event) server.Handled {
        return .taken;
    }
};
var counted: CountingSession align(@alignOf(CountingSession)) = undefined;
var taking_router: TakingRouter align(@alignOf(TakingRouter)) = .{};

/// An event that names the stand-in's connection and asks nothing of the session, which stands
/// for the engine's report of request `number`. Test-only.
fn reported_event(number: u64) server.Event {
    return .{ .writable = .{ .id = .{ .connection = counted_connection, .number = number }, .user_data = 0 } };
}
const one_event = [_]server.Event{reported_event(1)};
const two_events = [_]server.Event{ reported_event(1), reported_event(1 + 1) };
/// The `finished` of a response the stand-in's connection wrote whole. Test-only.
const finished_event = [_]server.Event{.{ .finished = .{ .id = .{ .connection = counted_connection, .number = 1 }, .user_data = 0, .result = .sent } }};

/// A session over the stand-in engine, whose entry holds a cleartext connection and has a response
/// to write to each of the requests 1 to `unanswered`. Test-only.
fn counted_session(unanswered: u32) !*CountingSession {
    return counted_session_over(unanswered, false);
}

/// The same session, whose connection runs TLS when `tls` says so. Test-only.
fn counted_session_over(unanswered: u32, tls: bool) !*CountingSession {
    counted = .{};
    counted.entries[0].attached = false;
    try testing.expect(session_module.accept_into(&counted, 0, tls, null, 0));
    const answers = &counted.entries[0].answers;
    for (0..unanswered) |index| answers.unanswered[index] = .{ .number = index + 1, .answer = .content };
    answers.unanswered_count = unanswered;
    return &counted;
}

test "a step passes its unread bytes to the engine once, and none when it has none" {
    const session = try counted_session(0);
    const stepped = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
    try testing.expectEqual(input_len, stepped.consumed);
    try testing.expectEqual(1, session.engine.stream_reads);
    _ = session_module.step_entry(session, 0, test_input[0..0], true, 0);
    try testing.expectEqual(1, session.engine.stream_reads);
    // No response was written and the engine reported no `send`: the entry began no send.
    try testing.expectEqual(0, session.engine.begun);
}

test "design §8 step 80: a step begins a send of the response it wrote before it reads the engine's events" {
    const session = try counted_session(1);
    session.engine.queued = &one_event;
    const stepped = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
    // The request was read, the response written, its send begun, and the events read last.
    try testing.expectEqualStrings("rwbe", session.calls()[0..4]);
    try testing.expectEqualStrings(counted_output, stepped.to_send);
    try testing.expectEqual(1, session.engine.begun);
    try testing.expect(!session.entries[0].has_unsent and !session.pending.isSet(0));
}

test "design §8 step 80: each part of a response that the engine took goes in flight in its step" {
    // A response to HEAD is its head alone.
    const head_only = try counted_session(1);
    head_only.entries[0].answers.unanswered[0].answer = .no_content;
    head_only.engine.queued = &one_event;
    _ = session_module.step_entry(head_only, 0, test_input[0..input_len], true, 0);
    try testing.expectEqualStrings("rwbe", head_only.calls()[0..4]);
    // The engine takes the head and one byte of the content, and the step begins their send.
    const session = try counted_session(1);
    session.engine.queued = &one_event;
    session.engine.body_space = 1;
    _ = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
    try testing.expectEqual(1, session.engine.begun);
    try testing.expectEqual(1, session.entries[0].answers.unanswered_count);
    // The next step writes content alone, and begins its send too.
    session.engine.body_space = std.math.maxInt(usize);
    _ = session_module.step_entry(session, 0, test_input[0..0], true, 0);
    try testing.expectEqual(0, session.entries[0].answers.unanswered_count);
    try testing.expectEqual(1 + 1, session.engine.begun);
}

test "design §8 step 80: an engine that reports a send after each send begins is asked once a turn" {
    // The engine holds bytes that one call had no space for, such as records past the TLS session's
    // buffer, and reports their `send` after each call. A second call would bring the same event.
    for ([_]bool{ false, true }) |tls| {
        const session = try counted_session_over(1, tls);
        session.engine.queued = &one_event;
        session.engine.queued_after_begin = true;
        const stepped = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
        // Over TLS the step begins no send, and the worker asks when it arms the socket.
        try testing.expectEqual(tls, stepped.to_send.len == 0);
        const to_send = if (tls) session_module.begin_send_sealed_entry(session, 0) else stepped.to_send;
        try testing.expectEqualStrings(counted_output, to_send);
        try testing.expectEqual(1, session.engine.begun);
        // In cleartext the step read the `send`, and its entry keeps `has_unsent` until the send
        // ends.
        try testing.expectEqual(!tls, session.entries[0].has_unsent);
        try testing.expect(!session.pending.isSet(0));
    }
}

test "decision 176: a socket with a send in flight begins no other, and its entry keeps has_unsent" {
    const session = try counted_session(1);
    session.engine.queued = &one_event;
    const held = session_module.step_entry(session, 0, test_input[0..input_len], false, 0);
    try testing.expectEqual(0, held.to_send.len + session.engine.begun);
    try testing.expect(session.entries[0].has_unsent);
    // The send ended: the next step begins a send of the entry's unsent bytes.
    const stepped = session_module.step_entry(session, 0, test_input[0..0], true, 0);
    try testing.expectEqualStrings(counted_output, stepped.to_send);
    try testing.expectEqual(1, session.engine.begun);
}

test "decision 119 as amended: over TLS a step begins no send, and the worker's send follows it" {
    // The read reports the first request, and the engine holds the second for its events.
    const session = try counted_session_over(two_events.len, true);
    session.engine.queued = &two_events;
    const stepped = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
    // The step wrote both responses and began no send.
    try testing.expectEqualStrings("rweewee", session.calls());
    try testing.expectEqual(0, stepped.to_send.len);
    // The worker's one call seals both into one record, and a second call asks the engine nothing.
    try testing.expectEqualStrings(counted_output, session_module.begin_send_sealed_entry(session, 0));
    try testing.expectEqualStrings("rweeweeb", session.calls());
    try testing.expectEqual(0, session_module.begin_send_sealed_entry(session, 0).len);
    try testing.expectEqual(1, session.engine.begun);
    // In cleartext a response's send begins as soon as it is written, before the events are read.
    // The second response waits for the send's end: a socket has one send in flight at most.
    const cleartext = try counted_session(two_events.len);
    cleartext.engine.queued = &two_events;
    _ = session_module.step_entry(cleartext, 0, test_input[0..input_len], true, 0);
    try testing.expectEqualStrings("rwbeewee", cleartext.calls());
    try testing.expect(cleartext.entries[0].has_unsent);
    // The worker's call takes nothing of an entry in cleartext, whose step begins its send.
    try testing.expectEqual(0, session_module.begin_send_sealed_entry(cleartext, 0).len);
    try testing.expect(cleartext.engine.begun == 1 and cleartext.entries[0].has_unsent);
    // The send ended: the next step begins a send of the second response.
    _ = session_module.step_entry(cleartext, 0, test_input[0..0], true, 0);
    try testing.expectEqual(two_events.len, cleartext.engine.begun);
    // A TLS entry keeps `has_unsent` after its step, whatever its socket holds.
    const held = try counted_session_over(1, true);
    held.engine.queued = &one_event;
    _ = session_module.step_entry(held, 0, test_input[0..input_len], false, 0);
    try testing.expect(held.engine.begun == 0 and held.entries[0].has_unsent);
}

test "design §8 step 80: an entry may have unsent bytes after an event that the router may write at" {
    const session = try counted_session(0);
    session.routes = .{ .taking = &taking_router };
    session.engine.queued = &one_event;
    _ = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
    // The router may have written more of a response at its `writable`, so the step asked the
    // engine for bytes to send.
    try testing.expectEqual(1, session.engine.begun);
    // The `finished` of a response brings no bytes.
    session.engine.queued = &finished_event;
    _ = session_module.step_entry(session, 0, test_input[0..0], true, 0);
    try testing.expectEqual(1, session.engine.begun);
}

test "design §8 step 80: the router may write at the end of a request and at a writable" {
    const writes = session_module.router_writes;
    var head: server.Request = undefined;
    head.end = false;
    try testing.expect(!writes(&.{ .request = head }));
    head.end = true;
    try testing.expect(writes(&.{ .request = head }));
    const id: server.RequestId = .{ .connection = counted_connection, .number = 1 };
    try testing.expect(!writes(&.{ .body = .{ .id = id, .bytes = "", .end = false } }));
    try testing.expect(writes(&.{ .body = .{ .id = id, .bytes = "", .end = true } }));
    try testing.expect(writes(&.{ .trailers = undefined }));
    try testing.expect(writes(&one_event[0]) and !writes(&finished_event[0]));
    try testing.expect(!writes(&.{ .send = counted_connection }));
}

test "design §8 step 139: in cleartext a step begins a send after a part of a body" {
    // A tunnel's route echoes each message as it reads it, at a part of the body that ends
    // nothing. The step asks the engine for the bytes before it reads the events, so the engine
    // reports no `send` for them.
    const session = try counted_session(0);
    session.routes = .{ .taking = &taking_router };
    session.engine.queued = &body_part;
    const stepped = session_module.step_entry(session, 0, test_input[0..input_len], true, 0);
    try testing.expectEqualStrings("rbee", session.calls());
    try testing.expectEqualStrings(counted_output, stepped.to_send);
    // Over TLS the send begins once the turn's steps are over, and the engine's `send` says
    // whether the route wrote.
    const sealed = try counted_session_over(0, true);
    sealed.routes = .{ .taking = &taking_router };
    sealed.engine.queued = &body_part;
    _ = session_module.step_entry(sealed, 0, test_input[0..input_len], true, 0);
    try testing.expectEqualStrings("ree", sealed.calls());
    try testing.expect(!sealed.entries[0].has_unsent);
}
/// A part of request 1's body that ends nothing. Test-only.
const body_part = [_]server.Event{.{ .body = .{ .id = .{ .connection = counted_connection, .number = 1 }, .bytes = "", .end = false } }};

test "a request that a step's read of the engine's events reports is answered in that step" {
    // Over TLS the engine may hold a request of a record after it consumed the record's bytes,
    // and reports it with its events.
    const session = try counted_session(1);
    session.engine.queued = &one_event;
    _ = session_module.step_entry(session, 0, test_input[0..0], true, 0);
    try testing.expectEqual(0, session.engine.stream_reads);
    // The response waited for the event, and the pass after the read wrote it.
    try testing.expectEqual(0, session.entries[0].answers.unanswered_count);
    try testing.expect(!session.pending.isSet(0));
}
