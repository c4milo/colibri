//! How the router's pool calls a stream route, a struct route (decision 163 ruling 6, design §8
//! step 50f). Its `on_request` runs at the head, `on_data` at each body event with the request's
//! `server.RequestBodyStream`, `next` while the response has space, and `on_finished` at the
//! request's end. Each callback writes the request's `server.Response`, which the chain wrote
//! first. The root exports none of it.
//!
//! The router drops the body of a route with no `on_data`, and of a route that ended its
//! response: `on_data` never runs after the end. The router ends a response the route left open
//! once the body ended and `on_data` ran with the last piece, unless the route declares `next`. A
//! route with `next` ends its response itself, and its `next` runs while the request body is open
//! too (decision 127 as amended).
//!
//! A callback may set the request's one timer with `Response.set_timer`, and the route's
//! `on_timer` runs once when it has passed (decision 192). The router holds a response that
//! waits for its timer: it neither ends nor cancels it once the request body ended. When
//! `on_timer` returns with no timer set, the router goes on as at the body's end.
//!
//! The program goes on with a request that waits: `Router.wake` runs `next` again
//! (`router_pool_resume.zig`, decision 199).
//!
//! A route's `on_request` may answer a request that asks the WebSocket upgrade with the status
//! 101 (decision 191). The 101 goes out at once, and the request's body is then the tunnel:
//! `on_data` runs with the peer's bytes, the response's body is the route's bytes, and the end of
//! the response closes the connection.
const std = @import("std");
const assert = std.debug.assert;
const event = @import("../event.zig");
const constants = @import("../constants.zig");
const Response = @import("../response/response.zig").Response;
const response_internal = @import("../response/response_internal.zig");
const router_body = @import("router_body.zig");
const router_call = @import("router_call.zig");
const router_pool = @import("router_pool.zig");
const router_pool_body = @import("router_pool_body.zig");
const router_pool_form = @import("router_pool_form.zig");
const router_wrap = @import("router_wrap.zig");

const Parts = router_pool.Parts;

/// The calls of `next` that one event makes while the engine takes all it is given, so a route
/// that writes little at a time cannot hold the program's call.
const next_calls_max = constants.limits.response_pieces_max;

/// Starts a stream route's request once its chain ran and no middleware answered: the stream of
/// its body reads through the last wrapper of a middleware's `wrap_body`, and `on_request` runs.
/// When the head ended the request, `on_data` runs once, and finds the body's end.
pub inline fn start(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, request: *const event.Request) void {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    // A middleware's `wrap_body` that returns null keeps the router's reader, whose buffer holds
    // the event's bytes and no kept bytes of its own.
    const wraps = comptime wraps_body(P, index);
    const wrapped = wraps and entry.held.reader != &entry.body.cursor.reader;
    // `next` peeks through a wrapper, which needs a buffer to peek into (std.Io.Reader).
    assert(!wrapped or entry.held.reader.buffer.len > 0);
    // The router's reader holds kept bytes in the entry's `request_body_bytes` itself. `read` points the
    // storage of a wrapper's stream at the bytes past the held ones.
    entry.body_stream = .{ .reader = entry.held.reader, .storage = &entry.body.held, .wrapped = wrapped };
    const options = comptime router_pool.route_options(Parts(P).table.routes[index]);
    const state = router_pool.state_of(P, handler, entry);
    const outcome = router_call.call_on_request(handler, options.path, options.query, context, &entry.request_context, state, request, &pool.parameters, &pool.query, &entry.response);
    if (!router_pool.after(P, pool, entry, context, engine, request, outcome)) return;
    if (entry.response.status == .switching_protocols) return open_tunnel(entry, engine);
    if (request.end) on_body(P, pool, index, entry, context, engine, "", true);
}

/// Sends the 101 that `on_request` answered with, and leaves the request's body open (decision
/// 191). The body is then the tunnel: each `body` event holds the peer's bytes, `on_data` runs
/// with them, and no end follows. The route ends its response to close the connection. The
/// engine refuses the 101 of a request that asked no WebSocket upgrade, which cancels it.
fn open_tunnel(entry: anytype, engine: anytype) void {
    const response = &entry.response;
    // RFC 9110 §15.2.2: a 101 has no content of its own, so its head goes out with no body byte,
    // and the route adds no header after it.
    if (!response.body_started) response_internal.start_body(response);
    response_internal.push_open(response) catch engine.cancel(response.id);
}

/// Whether the route ended its response: `end` or `trailers` returned, or the router ended it.
fn route_ended(response: *const Response) bool {
    return response.ended or response.end_asked != .none;
}

/// Passes a body event to `on_data`. The router drops the body of a route with no `on_data`, and
/// of a route that ended its response.
pub fn on_body(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, bytes: []const u8, end: bool) void {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    if (comptime router_pool_form.Fields(Parts(P).table.routes[index]) != void) return on_form_body(P, pool, index, entry, context, engine, bytes, end);
    if (comptime !router_call.has(handler, "on_data")) return body_ended(P, pool, index, entry, context, engine, end);
    // Decision 163 ruling 6: no `on_data` after the response ended, as a refusal at the head.
    if (route_ended(&entry.response)) {
        entry.body.delivered = true;
        return;
    }
    const available = kept_len(entry) + bytes.len;
    const outcome = read(P, index, entry, context, bytes, end) catch
        return router_pool.refuse(P, entry, context, engine, router_pool.content_too_large);
    open_once_read(P, index, entry, engine, available, end);
    if (!router_pool.after(P, pool, entry, context, engine, null, outcome)) return;
    body_ended(P, pool, index, entry, context, engine, end);
}

/// The bytes of the body that the route kept and has not read: those the router holds, and those
/// a wrapper's stream stored at the end of the same memory.
fn kept_len(entry: anytype) usize {
    return entry.body.held_len + router_body.stored_len(&entry.body_stream);
}

/// Opens the stream's window to the route's whole bound once `on_data` read a byte of the
/// `available` ones it was given: it held fewer after the call (decision 184). A route that kept
/// every byte keeps the window of `admit_body`, and a body that ended needs no more.
fn open_once_read(comptime P: type, comptime index: usize, entry: *Parts(P).Entry, engine: anytype, available: usize, end: bool) void {
    if (!entry.body.opens_on_read or end) return;
    if (kept_len(entry) >= available) return;
    entry.body.opens_on_read = false;
    // The route's own limit, or none (decision 178).
    const most = comptime router_pool.route_options(Parts(P).table.routes[index]).request_body_max;
    if (comptime !router_pool_body.widens(most)) return;
    engine.expect_body(entry.request_context.request_id, most orelse std.math.maxInt(u64));
}

/// Passes a body event of a route with `.form` to its reader, and calls `on_form` at the body's
/// end (decision 180).
fn on_form_body(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, bytes: []const u8, end: bool) void {
    if (route_ended(&entry.response)) {
        entry.body.delivered = true;
        return;
    }
    if (!router_pool_form.take_streamed(P, pool, index, entry, context, engine, bytes)) return;
    if (!end) return;
    if (!router_pool_form.end_streamed(P, pool, index, entry, context, engine)) return;
    body_ended(P, pool, index, entry, context, engine, end);
}

/// Whether a middleware of the route's chain wraps the request body's reader. Comptime-only.
fn wraps_body(comptime P: type, comptime index: usize) bool {
    const chain = router_call.table_chain(Parts(P).table) ++ router_call.entry_chain(Parts(P).table.routes[index]);
    return router_wrap.wraps_body(chain);
}

/// Calls `on_data` over the bytes that the entry held and `bytes`. Then it keeps the bytes that
/// the call left unread, which the engine's next event writes over, in the entry's `request_body_bytes`.
fn read(comptime P: type, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, bytes: []const u8, end: bool) router_body.Error!router_call.Outcome {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    const wraps = comptime wraps_body(P, index);
    const stream = &entry.body_stream;
    // Held bytes come first, so the new ones go after them.
    if (entry.body.held_len > 0) {
        if (comptime wraps) try hold_clear(entry, entry.body.held_len + bytes.len);
        try entry.body.append(bytes);
    }
    const over_bytes = entry.body.held_len == 0;
    // Design §8 step 25.6: the stream reads through the last wrapper, which reads the held bytes.
    _ = entry.body.reader_over(bytes);
    assert(stream.reader == entry.held.reader);
    if (comptime wraps) give_storage(entry);
    const outcome = router_call.call_data(handler, context, &entry.request_context, router_pool.state_of(P, handler, entry), stream, &entry.response);
    router_body.let_go(stream, wraps);
    // The router drops the rest of the body once the response ended.
    if (end or route_ended(&entry.response)) return read_last(entry, outcome);
    if (comptime wraps) try hold_clear(entry, entry.body.cursor.reader.bufferedLen());
    try entry.body.keep_unread(over_bytes);
    return outcome;
}

/// Points the storage of a wrapper's stream at the entry's `request_body_bytes` past the bytes that the
/// router holds. The kept bytes that the stream stored stay at its end.
fn give_storage(entry: anytype) void {
    const stream = &entry.body_stream;
    if (stream.wrapped) stream.storage = entry.body.held[entry.body.held_len..];
}

/// Refuses `held_len` bytes that the router would hold beside the bytes that a wrapper's stream
/// kept, or a stream whose kept bytes did not fit its storage.
fn hold_clear(entry: anytype, held_len: usize) router_body.Error!void {
    const stream = &entry.body_stream;
    // RFC 9110 §15.5.14: content larger than the server takes gets 413, kept bytes too.
    if (stream.too_large) return error.ContentTooLarge;
    // RFC 9110 §15.5.14: the kept bytes and the bytes the router holds share `request_body_bytes`.
    if (held_len + router_body.stored_len(stream) > entry.body.held.len) return error.ContentTooLarge;
}

/// Ends the read of the body, at its end or once the route ended its response. Kept bytes that
/// the last piece could not take get 413 when the response is still open.
fn read_last(entry: anytype, outcome: router_call.Outcome) router_body.Error!router_call.Outcome {
    entry.body.delivered = true;
    // RFC 9110 §15.5.14: kept bytes past the entry's `request_body_bytes` get 413, at the body's end too.
    if (entry.body_stream.too_large and !route_ended(&entry.response)) return error.ContentTooLarge;
    return outcome;
}

fn body_ended(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, end: bool) void {
    if (!end) return;
    entry.body.delivered = true;
    settle(P, pool, index, entry, context, engine);
}

/// Goes on with a request whose body ended, after a callback returned: `next` runs for a route
/// that declares it, and the router ends the response of a route that does not. A response that
/// waits for its timer stays open for `on_timer` (decision 192).
fn settle(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype) void {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    if (comptime router_call.has(handler, "next")) return run_next(P, pool, index, entry, context, engine);
    if (entry.response.timer_set) return;
    router_pool.finish(P, entry, context, engine);
}

/// Calls `next` while the response is open, the engine took all it was given, and the writer has
/// space (design §8 step 46).
pub fn run_next(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype) void {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    const response = &entry.response;
    for (0..next_calls_max) |_| {
        if (response.ended or response_internal.waiting(response)) return;
        // A response with no space waits for the engine to release bytes, which `waiting` says.
        const space = response_internal.has_space(response) catch return engine.cancel(response.id);
        if (!space) break;
        const before = response_internal.mark(response);
        const outcome = router_call.call_next(handler, context, &entry.request_context, router_pool.state_of(P, handler, entry), response);
        if (!router_pool.after(P, pool, entry, context, engine, null, outcome)) return;
        // Decision 127 as amended: while the request body is open, a call that wrote nothing waits
        // for the next body bytes or the next `writable`. Decision 192: so does one whose
        // response waits for its timer.
        if ((!entry.body.delivered or response.timer_set) and response_internal.mark(response).eql(before)) return;
    }
    cancel_held(entry, engine);
}

/// Calls `on_timer` once, at the request's `timer` (decision 192): the timer that a callback set
/// with `Response.set_timer` has passed. No call comes after the response ended. The route
/// writes its response as in `next`, and what the engine does not take leaves at a `writable`.
/// A route with no `on_timer` gets no call. Then the router goes on as at the body's end.
pub fn run_timer(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype) void {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    // The request's one timer passed, so the response waits for none until a callback sets it.
    entry.response.timer_set = false;
    if (route_ended(&entry.response)) return;
    if (comptime router_call.has(handler, "on_timer")) {
        const outcome = router_call.call_timer(handler, context, &entry.request_context, router_pool.state_of(P, handler, entry), &entry.response);
        if (!router_pool.after(P, pool, entry, context, engine, null, outcome)) return;
    }
    // While the request body is open, the route's next call is `on_data`, as before the timer.
    if (!entry.body.delivered) return;
    settle(P, pool, index, entry, context, engine);
}

/// Asks for one more event of a request whose `next` wrote at each of `next_calls_max` calls, and
/// whose response the router holds. The engine took all it was given, so no `writable` follows, and
/// the route may have more to write (decision 199). A response that waits for space gets its
/// `writable`. A test's engine may have no `wake`.
fn go_on_later(entry: anytype, engine: anytype) void {
    if (entry.response.ended or response_internal.waiting(&entry.response)) return;
    if (comptime @hasDecl(@TypeOf(engine.*), "wake")) engine.wake(entry.response.id) catch {};
}

/// Decision 127: a route that neither ends its response nor fills the engine holds the request,
/// so the router cancels it, once its request body ended. Decision 192: a response that waits
/// for its timer holds nothing, since `on_timer` comes.
fn cancel_held(entry: anytype, engine: anytype) void {
    if (!entry.body.delivered or entry.response.timer_set) return go_on_later(entry, engine);
    if (!entry.response.ended and !response_internal.waiting(&entry.response)) engine.cancel(entry.response.id);
}
