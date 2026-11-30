//! How the router's pool reads the form of a route that names `.form` (decision 180, design §8
//! step 85). The root exports none of it.
//!
//! At the head the pool starts the entry's `http.FormReader` on the request's Content-Type. The
//! values go into the entry's `request_body_bytes`, which then holds no raw byte of the body. Each
//! body event passes through the reader. A function route gets its call at the body's end, with
//! the fields. A stream route gets each piece of a file part in `on_file`, and the fields in
//! `on_form` at the body's end.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const FormFile = @import("../form_file.zig").FormFile;
const router_call = @import("router_call.zig");
const router_pool = @import("router_pool.zig");
const router_wrap = @import("router_wrap.zig");

const Parts = router_pool.Parts;

/// The header that names a form's media type (RFC 9110 §8.3).
const content_type_name = "content-type";
/// The calls of `next` that one body event takes for a function route, which takes no file: one
/// that reads the bytes to the close delimiter, and one that reads the rest.
const steps_per_event_max = 2;
/// The events `FormReader.next` reports for each byte it reads, at most, beside `more`.
const events_per_byte = 2;

/// RFC 9110 §15.5.16: content in a format the target does not take gets 415.
const unsupported_media_type: http.Status = .unsupported_media_type;
/// RFC 9110 §15.5.1: a request the server cannot process for a client's error gets 400.
const bad_request: http.Status = .bad_request;

/// What an entry holds for a route with `.form`: the reader, and the head of the file part whose
/// content arrives.
pub fn State(comptime F: type) type {
    return struct {
        reader: http.FormReader(F),
        file: http.MultipartReader.Part,
    };
}

/// The fields a route entry names as `.form`, or void.
pub fn Fields(comptime entry: anytype) type {
    return router_pool.route_options(entry).form;
}

/// The size and the alignment of the largest `State` of the table's routes with `.form`.
pub fn layout_of(comptime routes: anytype) struct { size: usize, alignment: usize } {
    var size: usize = 0;
    var alignment: usize = 1;
    for (0..routes.len) |index| {
        const F = Fields(routes[index]);
        if (F == void) continue;
        size = @max(size, @sizeOf(State(F)));
        alignment = @max(alignment, @alignOf(State(F)));
    }
    return .{ .size = size, .alignment = alignment };
}

fn state_of(comptime P: type, comptime index: usize, entry: *Parts(P).Entry) *State(Fields(Parts(P).table.routes[index])) {
    return @ptrCast(&entry.form);
}

/// Stops the compile at the first route with `.form` that the router cannot read: one whose chain
/// wraps the body, and a function route in a table that keeps no copy of a header. Comptime-only.
pub fn check_table(comptime table: anytype, comptime request_header_bytes: usize) void {
    for (0..table.routes.len) |index| {
        const entry = table.routes[index];
        if (Fields(entry) == void) continue;
        const chain = router_call.table_chain(table) ++ router_call.entry_chain(entry);
        if (router_wrap.wraps_body(chain)) refuse_route(index, entry, "form_wrap_body", "a route with .form takes no middleware with wrap_body, since the router reads the body's bytes as they arrive (decision 180)");
        if (!router_call.is_struct(entry[router_call.handler_part]) and request_header_bytes == 0)
            refuse_route(index, entry, "form_header", "a function route with .form needs the router's request_header_bytes, since its call comes at the body's end (decision 180)");
    }
}

fn refuse_route(comptime index: usize, comptime entry: anytype, comptime name: []const u8, comptime sentence: []const u8) void {
    @compileError(std.fmt.comptimePrint("server.Router: route {d}, \"{s}\": {s}: {s}", .{ index, entry[1], name, sentence }));
}

/// Starts the reader of a route with `.form` at the request's head, and returns whether the
/// route runs. A route with no `.form` always runs.
pub fn start(comptime P: type, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, request: *const event.Request) bool {
    if (comptime Fields(Parts(P).table.routes[index]) == void) return true;
    const content_type = if (request.headers.find(content_type_name)) |line| line.value else "";
    state_of(P, index, entry).reader.init(content_type, &entry.body.held) catch |failure| {
        router_pool.refuse(P, entry, context, engine, switch (failure) {
            error.MediaTypeUnsupported => unsupported_media_type,
            // RFC 7578 §4.1: a `multipart/form-data` body names its boundary.
            error.BoundaryMalformed => bad_request,
        });
        return false;
    };
    return true;
}

/// The status of a body that the reader refused: 413 to values past the entry's
/// `request_body_bytes` (RFC 9110 §15.5.14), and 400 to any other.
fn status_of(failure: anyerror) http.Status {
    return switch (failure) {
        error.NoSpaceLeft, error.Full => router_pool.content_too_large,
        else => bad_request,
    };
}

/// Passes a body event's bytes to the reader of a function route, and returns whether the
/// request goes on. A function route takes no file, so a file part gets 400.
pub fn take_whole(comptime P: type, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, bytes: []const u8) bool {
    const reader = &state_of(P, index, entry).reader;
    var rest = bytes;
    for (0..steps_per_event_max) |_| {
        const step = reader.next(rest) catch |failure| {
            router_pool.refuse(P, entry, context, engine, status_of(failure));
            return false;
        };
        rest = rest[step.consumed..];
        switch (step.event) {
            .more, .end => if (rest.len == 0) return true,
            // Decision 180 ruling 2: a function route with `.form` takes no file.
            .file, .file_bytes, .file_end => {
                router_pool.refuse(P, entry, context, engine, bad_request);
                return false;
            },
        }
    }
    // The close delimiter ends the first call's bytes, and the second reads the rest whole.
    unreachable;
}

/// Passes a body event's bytes to the reader of a stream route, and each piece of a file part
/// to its `on_file`. Whether the request goes on.
pub fn take_streamed(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, bytes: []const u8) bool {
    const form = state_of(P, index, entry);
    var rest = bytes;
    // Bounded: each call reads bytes or reports one of at most `events_per_byte` events of each.
    for (0..events_per_byte * (bytes.len + 1) + 1) |_| {
        const step = form.reader.next(rest) catch |failure| {
            router_pool.refuse(P, entry, context, engine, status_of(failure));
            return false;
        };
        rest = rest[step.consumed..];
        switch (step.event) {
            .more, .end => if (rest.len == 0) return true,
            .file => |head| form.file = head,
            .file_bytes => |piece| if (!give_file(P, pool, index, entry, context, engine, piece, false)) return false,
            .file_end => if (!give_file(P, pool, index, entry, context, engine, "", true)) return false,
        }
    }
    unreachable;
}

/// Calls the route's `on_file` with a piece of the file, and returns whether the request goes on.
/// A route with no `on_file` drops the file, and one that ended its response reads no more.
fn give_file(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype, piece: []const u8, end: bool) bool {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    if (comptime !router_call.has(handler, "on_file")) return true;
    const head = state_of(P, index, entry).file;
    // `FormReader` reports a file only for a part with a `filename`.
    const file: FormFile = .{ .name = head.name, .filename = head.filename.?, .content_type = head.content_type, .bytes = piece, .end = end };
    const outcome = router_call.call_file(handler, context, &entry.request_context, router_pool.state_of(P, handler, entry), &file, &entry.response);
    if (!router_pool.after(P, pool, entry, context, engine, null, outcome)) return false;
    if (!entry.response.ended and entry.response.end_asked == .none) return true;
    // Decision 163 ruling 6: no call of the route after its response ended.
    entry.body.delivered = true;
    return false;
}

/// The fields once the body ended, or null when the router refused the request: 400 to a form
/// that lacks a field or was cut, and 413 to a last value past the storage.
pub fn finish(comptime P: type, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype) ?Fields(Parts(P).table.routes[index]) {
    return state_of(P, index, entry).reader.finish() catch |failure| {
        router_pool.refuse(P, entry, context, engine, status_of(failure));
        return null;
    };
}

/// Calls a stream route's `on_form` with the fields, once the body ended, and returns whether the
/// request goes on. A route with no `on_form` reads no field.
pub fn end_streamed(comptime P: type, pool: *P, comptime index: usize, entry: *Parts(P).Entry, context: *Parts(P).Context, engine: anytype) bool {
    const handler = Parts(P).table.routes[index][router_call.handler_part];
    var fields = finish(P, index, entry, context, engine) orelse return false;
    if (comptime !router_call.has(handler, "on_form")) return true;
    const ctx = &entry.request_context;
    // The context lends a form during this call alone, so it lends none before.
    std.debug.assert(ctx.form_held.pointer == null);
    ctx.form_held = .init(Fields(Parts(P).table.routes[index]), &fields);
    defer ctx.form_held = .{};
    const outcome = router_call.call_form(handler, context, ctx, router_pool.state_of(P, handler, entry), &entry.response);
    return router_pool.after(P, pool, entry, context, engine, null, outcome);
}
