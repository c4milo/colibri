//! What the engine hostile check requires of each event (`engine_hostile_check.zig`): the event
//! names a connection the program holds, and a request the engine has not ended. Every request
//! ends once, before its connection's `ended` (INV-30). The program's `cancel` leaves only the
//! request's `finished`, and each event carries the word the program set (decision 119). A
//! socket gets no `send` and no `close` once it closed, and `closed` comes once, after
//! `shutdown` and every `ended`. Split off `engine_hostile_world.zig` for length.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const server = @import("server");
const engine_hostile_world = @import("engine_hostile_world.zig");

const limits = sim.constants.engine_hostile;
const World = engine_hostile_world.World;
const Violation = engine_hostile_world.Violation;
const Request = engine_hostile_world.Request;
const Peer = engine_hostile_world.Peer;
const RequestId = engine_hostile_world.RequestId;
const ConnectionHandle = engine_hostile_world.ConnectionHandle;

/// Checks `reported` against the driver's ledger, and notes it there.
pub fn on_event(world: *World, reported: *const server.Event) Violation!void {
    world.counts.events += 1;
    world.fold(tag_event, @intFromEnum(std.meta.activeTag(reported.*)));
    switch (reported.*) {
        .request => |*request| try on_request(world, request),
        .body => |*body| {
            const request = try live_request(world, body.id, body.user_data);
            if (request.body_ended) return error.BodyAfterEnd;
            request.body_ended = body.end;
            world.counts.bodies += 1;
            world.counts.tunnel_bodies += @intFromBool(request.tunnel);
            world.fold(tag_body, body.bytes.len);
        },
        .trailers => |*trailers| {
            const request = try live_request(world, trailers.id, trailers.user_data);
            if (request.body_ended) return error.BodyAfterEnd;
            request.body_ended = true;
            world.counts.trailers += 1;
            world.fold(tag_trailers, lines_len(&trailers.headers));
        },
        .writable => |*writable| {
            _ = try live_request(world, writable.id, writable.user_data);
            world.counts.writables += 1;
        },
        .timer => |*timer| try on_timer(world, timer),
        .wake => |*wake| try on_wake(world, wake),
        .finished => |*finished| try on_finished(world, finished),
        .send => |handle| {
            _ = try open_peer(world, handle);
            world.counts.sends += 1;
        },
        .half_close => |handle| {
            const peer = try open_peer(world, handle);
            if (peer.half_closed) return error.HalfCloseTwice;
            peer.half_closed = true;
            world.counts.half_closes += 1;
        },
        .close => |handle| {
            const peer = try open_peer(world, handle);
            peer.socket = .closed;
            world.counts.closes += 1;
        },
        .ended => |*ended| try on_ended(world, ended),
        .closed => {
            if (!world.shut_down or world.closed or world.holding() > 0) return error.ClosedWrong;
            if (world.secure) |secure| {
                if (secure.datagram_holding(world) > 0) return error.ClosedWrong;
            }
            world.closed = true;
            world.ending_steps = 0;
            world.counts.closed += 1;
        },
    }
}

/// Decision 192: a timer passes once, at its instant or later, for a request that set one.
fn on_timer(world: *World, timer: *const server.Timer) Violation!void {
    const request = try live_request(world, timer.id, timer.user_data);
    const at_ns = request.timer_ns orelse return error.TimerWrong;
    if (world.now_ns < at_ns) return error.TimerWrong;
    request.timer_ns = null;
    world.counts.timers += 1;
}

/// Decision 199: a wake comes once, for a request that the program asked one for.
fn on_wake(world: *World, wake: *const server.Wake) Violation!void {
    const request = try live_request(world, wake.id, wake.user_data);
    if (!request.woken) return error.WakeWrong;
    request.woken = false;
    world.counts.wakes += 1;
}

/// The peer of a `send`, a `half_close` or a `close`, whose socket is open.
fn open_peer(world: *World, handle: ConnectionHandle) Violation!*Peer {
    const peer = world.peer_of(handle) orelse return error.EventOfNoConnection;
    if (peer.socket != .open) return error.TransportEventAfterClose;
    world.fold(tag_handle, @as(u64, @bitCast(handle)));
    return peer;
}

/// The open request an event names, which the program has not cancelled.
fn live_request(world: *World, id: RequestId, user_data: usize) Violation!*Request {
    const request = world.request_of(id) orelse return error.EventAfterEnding;
    if (request.cancelled) return error.EventAfterEnding;
    if (request.word != user_data) return error.UserDataWrong;
    fold_id(world, id);
    return request;
}

fn fold_id(world: *World, id: RequestId) void {
    world.fold(tag_handle, @as(u64, @bitCast(id.connection)));
    world.fold(tag_number, id.number);
}

fn on_request(world: *World, request: *const server.Request) Violation!void {
    if (world.peer_of(request.id.connection) == null and !datagram_connection(world, request.id.connection)) return error.EventOfNoConnection;
    // A connection never gives two requests one number (decision 119).
    if (world.request_of(request.id) != null or world.has_ended(request.id)) return error.RequestTwice;
    // RFC 9110 §9.3.6: a CONNECT has no content, and after a 2xx the bytes of its tunnel come as
    // `body` events (decision 109). So its `end` ends no body the check can hold it to.
    const tunnel = std.mem.eql(u8, request.method, "CONNECT");
    const entry = free_request(world) orelse return error.LedgerFull;
    // Decision 191: a request that asks the websocket upgrade has no content either, and its
    // tunnel's bytes come only after the program's 101, which opens its body again.
    entry.* = .{ .id = request.id, .open = true, .cancelled = false, .body_ended = request.end and !tunnel, .word = 0, .upgrade = request.websocket };
    world.counts.requests += 1;
    fold_id(world, request.id);
    // The program reads what the event points at, as a route does.
    world.fold(tag_head, request.method.len + request.target.len + lines_len(&request.headers));
    var byte: [1]u8 = undefined;
    const read = request.body.readSliceShort(&byte) catch 0;
    world.fold(tag_head, read);
}

/// The bytes of the names and the values of a section's lines.
fn lines_len(headers: *const server.Headers) u64 {
    var len: u64 = 0;
    var lines = headers.iterator();
    // Bounded by the section's lines.
    while (lines.next()) |line| len += line.name.len + line.value.len;
    return len;
}

fn free_request(world: *World) ?*Request {
    for (&world.requests) |*request| {
        if (!request.open) return request;
    }
    return null;
}

fn on_finished(world: *World, finished: *const server.Finished) Violation!void {
    const request = world.request_of(finished.id) orelse return error.EventAfterEnding;
    if (request.word != finished.user_data) return error.UserDataWrong;
    switch (finished.result) {
        .sent => {
            // Decision 119: after `cancel`, the request's `cancelled` follows, and nothing more.
            if (request.cancelled) return error.CancelNotReported;
            world.counts.sent += 1;
        },
        .cancelled => |reason| {
            if (request.cancelled and reason != .program) return error.CancelNotReported;
            if (world.honest() and reason != .program and !excused(world, finished.id, reason == .peer_reset)) return error.HonestFailed;
            world.counts.cancelled += 1;
            world.fold(tag_reason, @intFromEnum(std.meta.activeTag(reason)));
        },
    }
    request.open = false;
    world.note_ended_request(finished.id);
    fold_id(world, finished.id);
}

/// Whether the secure check's peer reset the request `id` for a cause the program gave it.
fn excused(world: *World, id: RequestId, peer_reset: bool) bool {
    const secure = world.secure orelse return false;
    return peer_reset and secure.excuses_reset(world, id);
}

/// Whether `handle` names a QUIC connection that has not ended, which the secure check alone has.
fn datagram_connection(world: *World, handle: ConnectionHandle) bool {
    const secure = world.secure orelse return false;
    return secure.datagram_connection(world, handle);
}

fn on_ended(world: *World, ended: *const server.Ended) Violation!void {
    const peer = world.peer_of(ended.connection);
    if (peer == null and !datagram_connection(world, ended.connection)) return error.EventOfNoConnection;
    if (peer) |held| {
        if (held.socket == .open) return error.EndedWhileOpen;
        if (held.in_flight_len > 0) return error.EndedWhileSending;
    }
    for (&world.requests) |*request| {
        if (request.open and request.id.connection == ended.connection) return error.EndedBeforeRequests;
    }
    if (world.honest() and (ended.failed or ended.reason != null)) return error.HonestFailed;
    world.counts.ended += 1;
    world.counts.failed += @intFromBool(ended.failed);
    world.counts.cut += @intFromBool(ended.reason != null);
    world.fold(tag_ended, @as(u64, @bitCast(ended.connection)));
    world.fold(tag_ended, @intFromBool(ended.failed));
    const held = peer orelse return world.secure.?.datagram_ended(world, ended.connection);
    held.socket = .none;
    world.note_ended_connection(ended.connection);
}

const tag_event: u8 = 0xd0;
const tag_body: u8 = 0xd1;
const tag_trailers: u8 = 0xd2;
const tag_handle: u8 = 0xd3;
const tag_number: u8 = 0xd4;
const tag_head: u8 = 0xd5;
const tag_reason: u8 = 0xd6;
const tag_ended: u8 = 0xd7;
