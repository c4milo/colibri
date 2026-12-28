//! The program of the engine hostile check (`engine_hostile_check.zig`): one call of the engine
//! a step, or a few of one kind. Each call keeps the contract its doc comment states, since a
//! program that breaks one is in error and colibri may halt on it. What the seed chooses is the
//! order: a response's head, its content, its trailer section, a `cancel`, a word, and a send,
//! each at any step, for any request, twice or never; an instant at, after and long after the
//! deadline the engine names; and `shutdown`, after which the program goes on (decision 187
//! rulings 1 and 2). The calls by an id or a handle that names nothing are in
//! `engine_hostile_program_stale.zig`.
//!
//! The contracts this driver keeps, each from the comment on its call in `server.Engine`:
//! - A handle's slot is one of the engine's: `Slots.resolve` asserts it.
//! - `sent_stream` follows an `output_stream` that returned bytes, once, with no more bytes
//!   than that call returned.
//! - No `send_stream` comes between an `output_stream` and its `sent_stream`: "a socket sends
//!   from the output in place or from a copy, never from both" (decision 176).
//! - No instant is earlier than the one before it.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const server = @import("server");
const engine_hostile_world = @import("engine_hostile_world.zig");
const engine_hostile_program_stale = @import("engine_hostile_program_stale.zig");

const limits = sim.constants.engine_hostile;
const World = engine_hostile_world.World;
const Peer = engine_hostile_world.Peer;
const Violation = engine_hostile_world.Violation;
const RequestId = engine_hostile_world.RequestId;

/// What the program does at one step.
pub const Kind = enum(u8) {
    /// One `receive` with no input.
    poll,
    /// `receive` with no input until it reports nothing.
    drain,
    head,
    interim,
    body,
    trailers,
    cancel,
    expect,
    word,
    /// `send_stream`, or `output_stream` for a connection that sends in place.
    send,
    sent,
    timer,
    /// `deadline_ns` and `server_name`.
    query,
    timeouts,
    shutdown,
    stale,
    /// `set_timer` (decision 192).
    request_timer,
    /// `wake` (decision 199).
    wake,
};

/// The kinds the program draws from, each as often as it is listed.
const kinds = [_]Kind{
    .poll, .poll, .poll, .drain,    .drain,   .drain,  .drain,    .head,     .head,  .head,  .head,          .body,
    .body, .body, .body, .trailers, .interim, .cancel, .expect,   .word,     .send,  .send,  .send,          .send,
    .send, .sent, .sent, .sent,     .timer,   .query,  .timeouts, .shutdown, .stale, .stale, .request_timer, .request_timer,
    .wake, .wake,
};

/// The statuses a final response carries, two of which take no content (RFC 9110 §15.3.5,
/// §15.4.5), and the interim ones (§15.2). A 101 opens the tunnel of a request that asked the
/// websocket upgrade, and colibri refuses each other one (decision 191).
const statuses_final = [_]server.Status{ .ok, .ok, .no_content, .not_modified, .not_found };
/// 103 (Early Hints), RFC 8297 §2, a code `Status` gives no name.
const status_early_hints: u16 = 103;
const statuses_interim = [_]server.Status{ .@"continue", .@"continue", .switching_protocols, @enumFromInt(status_early_hints) };

/// The header sections a response carries: none, one line, a length the content may not match
/// (RFC 9110 §8.6), and a name no field has (§5.1), which each protocol refuses.
const headers_plain = [_]server.Header{.{ .name = "content-type", .value = "text/plain" }};
const headers_length = [_]server.Header{.{ .name = "content-length", .value = "5" }};
const headers_invalid = [_]server.Header{.{ .name = "bad name", .value = "1" }};
const header_sections = [_][]const server.Header{ &.{}, &.{}, &headers_plain, &headers_plain, &headers_length, &headers_invalid };

const trailer_fields = [_]server.Header{.{ .name = "x-t", .value = "1" }};

/// Which instant the program passes `on_instant`: this step's, the deadline the engine names,
/// the nanosecond after it, or an hour after it.
const Instant = enum { now, at, after, long_after };

/// The limits `set_timeouts` gets: the defaults, short ones, and a limit of 0, which
/// `Timeouts.validate` refuses.
const Limits = enum { defaults, short, invalid };

/// Takes one step of the program and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = world.pick(Kind, &kinds);
    switch (kind) {
        .poll => _ = try world.receive(.none),
        .drain => try drain(world),
        .head => try head(world, world.pick(server.Status, &statuses_final)),
        .interim => try head(world, world.pick(server.Status, &statuses_interim)),
        .body => try body(world),
        .trailers => try trailers(world),
        .cancel => cancel(world),
        .expect => world.engine.expect_body(target(world), world.pick(u64, &limits.expect_lens)),
        .word => try word(world),
        .send => try send(world),
        .sent => sent(world),
        .timer => timer(world),
        .query => try query(world),
        .timeouts => try timeouts(world),
        .shutdown => try shutdown(world),
        .stale => try engine_hostile_program_stale.call(world),
        .request_timer => try request_timer(world),
        .wake => try wake(world),
    }
    return kind;
}

fn drain(world: *World) Violation!void {
    for (0..limits.drain_calls_max) |_| {
        _ = try world.receive(.none);
        if (!world.has_event()) return no_wake_waits(world);
    }
}

/// Decision 199: an engine that reports nothing more left no `wake` unreported.
fn no_wake_waits(world: *const World) Violation!void {
    for (&world.requests) |*request| {
        if (request.open and !request.cancelled and request.woken) return error.WakeWrong;
    }
}

/// The id a call names: mostly an open request's, and once in `hostile_one_in` an ended one's,
/// or a number near an open one that the engine gave no request.
fn target(world: *World) RequestId {
    const open = world.open_request();
    if (!world.one_in(limits.hostile_one_in)) {
        if (open) |request| return request.id;
    }
    if (world.coin()) {
        if (world.ended_request()) |id| return id;
    }
    var id = if (open) |request| request.id else world.ended_request() orelse engine_hostile_world.no_request;
    id.number +%= world.random.below(near_numbers);
    return id;
}

/// The numbers after a request's that a call may name.
const near_numbers: u64 = 4;

/// Whether the engine holds no open request `id`, so a call by it is refused: the engine never
/// reported it, reported its `finished`, or took the program's `cancel` of it.
fn names_nothing(world: *World, id: RequestId) bool {
    const request = world.request_of(id) orelse return true;
    return request.cancelled;
}

/// Counts a call by `id` that returned `failure`, or null for none. RFC 9110 §3.4: a response
/// answers a request, so an id that names no open request takes no write.
fn answered(world: *World, id: RequestId, failure: ?anyerror) Violation!void {
    if (names_nothing(world, id) and !is(failure, error.RequestUnknown)) return error.StaleCallTaken;
    world.called(failure != null);
}

/// Whether a call returned the error `expected`.
fn is(failure: ?anyerror, expected: anyerror) bool {
    return failure != null and failure.? == expected;
}

fn head(world: *World, drawn: server.Status) Violation!void {
    const id = target(world);
    const keeps_reading = world.coin();
    // Decision 191: one answer in two to a request that asked the websocket upgrade is the 101.
    const asked = if (world.request_of(id)) |request| request.upgrade else false;
    const status: server.Status = if (asked and world.coin()) .switching_protocols else drawn;
    const response: server.ResponseHeader = .{
        .status = status,
        .headers = world.pick([]const server.Header, &header_sections),
        .end = world.one_in(limits.end_one_in),
        .request_body = if (keeps_reading) .keep_reading else .discard,
    };
    const failure: ?anyerror = if (world.engine.respond(id, response)) |_| null else |refused| refused;
    try answered(world, id, failure);
    if (failure == null and status == .switching_protocols) try switched(world, id, response.end);
}

/// The engine took a 101. RFC 9110 §7.8: a server switches only to a protocol that the request
/// named, so the request asked the websocket upgrade, and its `body` events are the tunnel's
/// from here. A 101 that ended with its head closed the tunnel at once.
fn switched(world: *World, id: RequestId, end: bool) Violation!void {
    const request = world.request_of(id).?;
    if (!request.upgrade or request.tunnel) return error.SwitchTaken;
    request.tunnel = true;
    request.body_ended = end;
    world.counts.tunnels += 1;
}

fn body(world: *World) Violation!void {
    const id = target(world);
    const bytes = engine_hostile_world.payload[0..world.pick(u32, &limits.program_pieces)];
    const end = world.one_in(limits.body_end_one_in);
    const taken = world.engine.write_body(id, .{ .bytes = bytes, .end = end }) catch |refused| {
        return answered(world, id, refused);
    };
    if (taken > bytes.len) return error.TakenPastContent;
    world.fold(tag_taken, taken);
    try answered(world, id, null);
}

fn trailers(world: *World) Violation!void {
    const id = target(world);
    const fields: []const server.Header = if (world.coin()) &trailer_fields else &.{};
    const failure: ?anyerror = if (world.engine.write_trailers(id, fields)) |_| null else |refused| refused;
    try answered(world, id, failure);
}

/// Ends a request before its response is whole: only its `finished` follows (decision 119).
fn cancel(world: *World) void {
    const id = target(world);
    world.engine.cancel(id);
    if (world.request_of(id)) |request| request.cancelled = true;
    world.fold(tag_cancel, id.number);
}

fn word(world: *World) Violation!void {
    const id = target(world);
    const value: usize = @truncate(world.random.next());
    const failure: ?anyerror = if (world.engine.set_user_data(id, value)) |_| null else |refused| refused;
    try answered(world, id, failure);
    if (failure == null) world.request_of(id).?.word = value;
}

/// Sets a request's timer, or drops it (decision 192). The engine counts the span from its last
/// `receive`, and names the timer's instant in `deadline_ns` at once. A span that passes the end
/// of the clock sets none.
fn request_timer(world: *World) Violation!void {
    const id = target(world);
    const span = world.pick(?u64, &limits.timer_spans);
    const failure: ?anyerror = if (world.engine.set_timer(id, span)) |_| null else |refused| refused;
    try answered(world, id, failure);
    if (failure != null) return;
    const request = world.request_of(id).?;
    const sum_ns = world.received_ns +| (span orelse std.math.maxInt(u64));
    request.timer_ns = if (sum_ns == std.math.maxInt(u64)) null else sum_ns;
    const at_ns = request.timer_ns orelse return;
    const deadline = world.engine.deadline_ns() orelse return error.TimerWrong;
    if (deadline > at_ns) return error.TimerWrong;
}

/// Asks for a request's `wake` (decision 199). Several calls before it comes bring one.
fn wake(world: *World) Violation!void {
    const id = target(world);
    const failure: ?anyerror = if (world.engine.wake(id)) |_| null else |refused| refused;
    try answered(world, id, failure);
    if (failure == null) world.request_of(id).?.woken = true;
}

/// A peer that holds a connection, or null.
fn connected(world: *World) ?*Peer {
    const peer = &world.peers[world.random.below(limits.peers)];
    return if (peer.socket == .none) null else peer;
}

/// Takes what a connection has to send to its socket, when its peer reads: a copy into a space the
/// seed draws, or the bytes where the engine holds them.
fn send(world: *World) Violation!void {
    const peer = connected(world) orelse return;
    if (!peer.reads and !world.one_in(limits.hostile_one_in)) return;
    if (peer.in_place) {
        const copies = peer.in_flight_len > 0 and world.coin();
        if (!copies) return output(world, peer);
    }
    const space_len = world.pick(usize, &limits.send_spaces);
    const written = world.engine.send_stream(peer.handle, world.output[0..space_len], world.now_ns);
    if (written > space_len) return error.WrittenPastBuffer;
    for (world.output[space_len..][0..limits.guard_len]) |byte| {
        if (byte != engine_hostile_world.guard_byte) return error.WrittenPastBuffer;
    }
    // `send_stream` writes nothing for a socket that closed.
    if (peer.socket != .open and written != 0) return error.StaleCallTaken;
    took(world, peer, world.output[0..written]);
    @memset(world.output[0..written], engine_hostile_world.guard_byte);
}

fn took(world: *World, peer: *Peer, bytes: []const u8) void {
    if (world.secure) |secure| secure.took(world, peer, bytes);
    world.counts.bytes_out += bytes.len;
    world.fold(tag_sent, bytes.len);
    world.fold(tag_sent, std.hash.Crc32.hash(bytes));
}

/// Begins a send from the engine's output in place (decision 176). A second call before the
/// send's `sent_stream` returns the same bytes, and those written since.
fn output(world: *World, peer: *Peer) Violation!void {
    const bytes = world.engine.output_stream(peer.handle, world.now_ns);
    if (bytes.len > server.constants.limits.output_len) return error.OutputWrong;
    world.fold(tag_output, bytes.len);
    world.fold(tag_output, std.hash.Crc32.hash(bytes));
    // `output_stream` returns nothing for a socket that closed, whose send keeps what it holds.
    if (peer.socket != .open) return if (bytes.len == 0) {} else error.StaleCallTaken;
    if (bytes.len < peer.in_flight_len) return error.OutputWrong;
    peer.in_flight_len = bytes.len;
    if (world.secure) |secure| secure.output(world, peer, bytes);
}

/// The send of the bytes `output_stream` returned took some of them, all, or none.
fn sent(world: *World) void {
    const first = world.random.below(limits.peers);
    for (0..limits.peers) |index| {
        const peer = &world.peers[(first + index) % limits.peers];
        if (peer.socket == .none or peer.in_flight_len == 0) continue;
        var len = peer.in_flight_len;
        if (world.coin()) len = @intCast(world.random.below(peer.in_flight_len + 1));
        if (world.secure) |secure| secure.sent(world, peer, len);
        world.engine.sent_stream(peer.handle, len, world.now_ns);
        peer.in_flight_len = 0;
        world.counts.bytes_out += len;
        world.fold(tag_sent, len);
        return;
    }
}

/// Passes the engine an instant: this step's, or in a seed that is not honest the deadline it
/// names, the nanosecond after, or an hour after (decision 110).
fn timer(world: *World) void {
    const named = world.engine.deadline_ns();
    var drawn = world.pick(Instant, std.enums.values(Instant));
    if (!world.one_in(limits.deadline_one_in)) drawn = .now;
    const deadline = @max(named orelse world.now_ns, world.now_ns);
    if (!world.honest()) world.now_ns = switch (drawn) {
        .now => world.now_ns,
        .at => deadline,
        .after => deadline + 1,
        .long_after => deadline + limits.hour_ns,
    };
    world.engine.on_instant(world.now_ns);
    world.fold(tag_timer, world.now_ns);
}

fn query(world: *World) Violation!void {
    try world.check_deadline();
    const peer = connected(world) orelse return;
    if (!std.meta.eql(peer.address, world.engine.client_address(peer.handle))) return error.ClientAddressWrong;
    if (world.engine.connection_user_data(peer.handle) != peer.user_data) return error.ConnectionUserDataWrong;
    // RFC 9846 §9.2: a client names the server over TLS alone, and each peer sends one name.
    const name = world.engine.server_name(peer.handle) orelse return;
    const secure = world.secure orelse return error.ServerNameWrong;
    if (!std.mem.eql(u8, name, secure.server_name) and !secure.changed_name(world, peer)) return error.ServerNameWrong;
}

fn timeouts(world: *World) Violation!void {
    const peer = connected(world) orelse return;
    var drawn = world.pick(Limits, std.enums.values(Limits));
    // An honest seed passes no deadline, and each other seed sets short ones now and then.
    if (drawn == .short and (world.honest() or !world.one_in(limits.deadline_one_in))) drawn = .defaults;
    const short = limits.timeout_short_ns;
    const deadlines: server.Timeouts = switch (drawn) {
        .defaults => .{},
        .short => .{ .first_request_ns = short, .idle_ns = short, .head_ns = short, .body_rate_min = null, .body_ns = short, .send_rate_min = null, .linger_ns = short, .drain_ns = short },
        .invalid => .{ .idle_ns = 0 },
    };
    const failure: ?anyerror = if (world.engine.set_timeouts(peer.handle, deadlines)) |_| null else |refused| refused;
    // Decision 110: a limit of 0 is refused, and the handle names a connection that has not ended.
    if ((drawn == .invalid) != is(failure, error.TimeoutInvalid)) return error.StaleCallTaken;
    if (is(failure, error.ConnectionUnknown)) return error.StaleCallTaken;
    world.called(failure != null);
}

/// Asks every connection to end, once in `shutdown_one_in` draws, and goes on calling the
/// engine. A second `shutdown` changes nothing the comment on the call names.
fn shutdown(world: *World) Violation!void {
    if (!world.one_in(limits.shutdown_one_in)) {
        _ = try world.receive(.none);
        return;
    }
    if (world.shut_down and !world.one_in(limits.hostile_one_in)) return;
    world.engine.shutdown(world.now_ns);
    world.shut_down = true;
    world.fold(tag_shutdown, world.now_ns);
}

const tag_taken: u8 = 0xe0;
const tag_cancel: u8 = 0xe1;
const tag_sent: u8 = 0xe2;
const tag_output: u8 = 0xe3;
const tag_timer: u8 = 0xe4;
const tag_shutdown: u8 = 0xe5;
