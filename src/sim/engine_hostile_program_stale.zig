//! The stale calls of the engine hostile check's program (`engine_hostile_program.zig`): calls
//! by the handle of a connection whose `ended` the engine reported, and by the id of a request
//! whose `finished` it reported. A program holds such a value after its slot took another
//! connection, so the engine must refuse each call and change nothing (INV-30, decision 119).
//!
//! Each handle the driver passes names one of the engine's slots: `Slots.resolve` asserts it,
//! and a program gets handles from `accept` alone.
const std = @import("std");
const sim = @import("sim");
const server = @import("server");
const engine_hostile_world = @import("engine_hostile_world.zig");

const limits = sim.constants.engine_hostile;
const World = engine_hostile_world.World;
const Violation = engine_hostile_world.Violation;
const ConnectionHandle = engine_hostile_world.ConnectionHandle;
const RequestId = engine_hostile_world.RequestId;

/// What one stale call is.
const Call = enum { send, output, sent, closed, timeouts, name, receive, respond, body, trailers, word, wake, cancel };

/// Makes one call by a handle or an id that names nothing.
pub fn call(world: *World) Violation!void {
    const drawn = world.pick(Call, std.enums.values(Call));
    world.counts.stale_calls += 1;
    world.fold(tag_stale, @intFromEnum(drawn));
    switch (drawn) {
        .send, .output, .sent, .closed, .timeouts, .name, .receive => try by_handle(world, drawn),
        .respond, .body, .trailers, .word, .wake, .cancel => try by_id(world, drawn),
    }
}

/// The handle of a connection that ended, or one no `accept` gave: generation 0 names no
/// connection.
fn handle_of(world: *World) ConnectionHandle {
    if (world.ended_connection()) |handle| return handle;
    return .{ .slot = @intCast(world.random.below(limits.slots)), .generation = 0 };
}

fn by_handle(world: *World, drawn: Call) Violation!void {
    const handle = handle_of(world);
    switch (drawn) {
        .send => {
            const written = world.engine.send_stream(handle, world.output[0..limits.guard_len], world.now_ns);
            if (written != 0) return error.StaleCallTaken;
        },
        .output => if (world.engine.output_stream(handle, world.now_ns).len != 0) return error.StaleCallTaken,
        // The comment on `sent_stream`: for a handle that ended, `sent` is 0.
        .sent => world.engine.sent_stream(handle, 0, world.now_ns),
        .closed => world.engine.transport_closed(handle),
        .timeouts => {
            world.engine.set_timeouts(handle, .{}) catch |refused| {
                if (refused != error.ConnectionUnknown) return error.StaleCallTaken;
                return;
            };
            return error.StaleCallTaken;
        },
        .name => try name(world, handle),
        .receive => try receive(world, handle),
        else => unreachable,
    }
}

/// A connection that ended has no server name, no client address and no number of the program's.
fn name(world: *World, handle: ConnectionHandle) Violation!void {
    if (world.engine.server_name(handle) != null) return error.ServerNameWrong;
    if (world.engine.client_address(handle) != null) return error.ClientAddressWrong;
    if (world.engine.connection_user_data(handle) != null) return error.ConnectionUserDataWrong;
}

/// Bytes for a connection that ended are consumed and dropped, with no event of it.
fn receive(world: *World, handle: ConnectionHandle) Violation!void {
    const bytes = world.output[0..limits.guard_len];
    const consumed = try world.receive(.{ .stream = .{ .connection = handle, .bytes = bytes } });
    if (consumed != bytes.len) return error.DroppedNotConsumed;
    @memset(bytes, engine_hostile_world.guard_byte);
}

/// The id of a request that ended, or with none the id that names no request.
fn id_of(world: *World) RequestId {
    return world.ended_request() orelse engine_hostile_world.no_request;
}

fn by_id(world: *World, drawn: Call) Violation!void {
    const id = id_of(world);
    // The ring keeps an id whose number a later connection of the slot cannot take: a handle's
    // generation differs. So no open request has it.
    if (world.request_of(id) != null) return;
    if (drawn == .cancel) {
        world.engine.cancel(id);
        world.engine.expect_body(id, 1);
        return;
    }
    write_for(world, id, drawn) catch |failure| {
        if (failure != error.RequestUnknown) return error.StaleCallTaken;
        return world.called(true);
    };
    return error.StaleCallTaken;
}

/// Makes a call that writes for `id`, which must return `error.RequestUnknown` (RFC 9110 §3.4).
fn write_for(world: *World, id: RequestId, drawn: Call) anyerror!void {
    switch (drawn) {
        .respond => try world.engine.respond(id, .{ .status = .ok, .end = true, .request_body = .discard }),
        .body => _ = try world.engine.write_body(id, .{ .bytes = "late", .end = true }),
        .trailers => try world.engine.write_trailers(id, &.{}),
        .word => try world.engine.set_user_data(id, 1),
        .wake => try world.engine.wake(id),
        else => unreachable,
    }
}

const tag_stale: u8 = 0xe8;
