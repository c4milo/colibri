//! The tests of the exchanges a client connection holds (`slots.zig`), split out of it for length:
//! the ids and the table's walks, and when a slot gives up a piece that holds no byte (decision
//! 153 ruling 3).
const std = @import("std");
const constants = @import("constants.zig");
const event = @import("event.zig");
const slots_module = @import("slots.zig");

const testing = std.testing;
const RequestId = event.RequestId;
const Request = event.Request;
const Response = event.Response;
const Slot = slots_module.Slot;
const Slots = slots_module.Slots;

/// The request each test slot takes. Test-only.
const test_request: Request = .{ .method = "GET", .path = "/" };

test "ids rise in the order exchanges are taken, and a released slot is taken again" {
    var memory: [constants.limits.requests_max]Slot = undefined;
    var slots: Slots = undefined;
    slots.init(&memory);
    var responses: [constants.limits.requests_max + 1]Response = @splat(.{});
    for (responses[0..constants.limits.requests_max], 1..) |*response, expected| {
        try testing.expectEqual(expected, @intFromEnum(slots.take(&test_request, response).?));
    }
    try testing.expectEqual(null, slots.take(&test_request, &responses[constants.limits.requests_max]));
    slots.release(slots.of_id(@enumFromInt(3)).?);
    try testing.expectEqual(constants.limits.requests_max + 1, @intFromEnum(slots.take(&test_request, &responses[constants.limits.requests_max]).?));
    try testing.expectEqual(1, @intFromEnum(slots.oldest(.queued).?.id));
}

test "decision 186: a table holds as many exchanges as the slots it was given" {
    // One slot, and the most a connection holds: each table refuses the exchange past its slots.
    inline for (.{ 1, constants.limits.connection_requests_max }) |held| {
        var memory: [held]Slot = undefined;
        var slots: Slots = undefined;
        slots.init(&memory);
        var responses: [held + 1]Response = @splat(.{});
        for (responses[0..held]) |*response| try testing.expect(slots.take(&test_request, response) != null);
        try testing.expect(slots.full());
        try testing.expectEqual(null, slots.take(&test_request, &responses[held]));
        try testing.expectEqual(held, slots.count(.queued));
        try testing.expectEqual(held - 1, slots.index_of(slots.of_id(@enumFromInt(held)).?));
    }
}

test "the oldest exchange awaiting its response may be sent or dropping" {
    var memory: [constants.limits.requests_max]Slot = undefined;
    var slots: Slots = undefined;
    slots.init(&memory);
    var responses: [3]Response = @splat(.{});
    for (&responses) |*response| _ = slots.take(&test_request, response).?;
    for (slots.slots) |*slot| {
        if (slot.stage == .queued) slot.stage = .sent;
    }
    slots_module.drop(slots.of_id(@enumFromInt(1)).?, false);
    try testing.expectEqual(@as(RequestId, @enumFromInt(1)), slots.oldest_awaiting().?.id);
    slots.settle_drop(slots.of_id(@enumFromInt(1)).?);
    try testing.expectEqual(@as(RequestId, @enumFromInt(2)), slots.oldest_awaiting().?.id);
    // A connection that carries nothing more ends every exchange it holds.
    slots.end_all(.refused, .closed);
    try testing.expectEqual(.closed, responses[1].result);
    try testing.expect(slots.idle());
    try testing.expectEqual(2, slots.count(.ended));
}

test "https://github.com/c4milo/colibri/issues/175: each walk reads the slots up to the last held" {
    var memory: [constants.limits.connection_requests_max]Slot = undefined;
    var slots: Slots = undefined;
    slots.init(&memory);
    try testing.expectEqual(0, slots.used().len);
    var responses: [4]Response = @splat(.{});
    for (responses[0..3]) |*response| _ = slots.take(&test_request, response).?;
    try testing.expectEqual(3, slots.used().len);
    try testing.expectEqual(memory.len - 3, slots.count(.free));
    // The last slot freed moves the end down. A slot freed below it leaves a free slot, which
    // the next exchange takes.
    slots.release(slots.of_id(@enumFromInt(3)).?);
    try testing.expectEqual(2, slots.used().len);
    slots.release(slots.of_id(@enumFromInt(1)).?);
    try testing.expectEqual(2, slots.used().len);
    try testing.expectEqual(memory.len - 1, slots.count(.free));
    const fourth = slots.take(&test_request, &responses[3]).?;
    try testing.expectEqual(0, slots.index_of(slots.of_id(fourth).?));
    try testing.expectEqual(2, slots.used().len);
    slots.release(slots.of_id(fourth).?);
    try testing.expectEqual(2, slots.used().len);
    // A cancelled exchange whose dropped response ended frees its slot too.
    const second = slots.of_id(@enumFromInt(2)).?;
    second.stage = .sent;
    slots_module.drop(second, false);
    slots.settle_drop(second);
    try testing.expectEqual(0, slots.used().len);
    try testing.expectEqual(memory.len, slots.count(.free));
    // A connection that carries nothing more settles a cancelled drop as free too.
    for (responses[0..2]) |*response| _ = slots.take(&test_request, response).?;
    slots.slots[0].stage = .sent;
    slots.slots[1].stage = .sent;
    slots_module.drop(&slots.slots[1], false);
    slots.end_all(.refused, .closed);
    try testing.expectEqual(1, slots.used().len);
}

/// A request whose body goes in pieces. Test-only.
const streamed_request: Request = .{ .method = "POST", .path = "/", .streamed = .{ .request = true } };

/// A table of one slot that holds `streamed_request`, not yet written.
fn queued_streamed(memory: *[1]Slot, slots: *Slots, response: *Response) *Slot {
    slots.init(memory);
    return slots.of_id(slots.take(&streamed_request, response).?).?;
}

test "decision 153 ruling 3: a request that waits keeps an empty piece until its head goes out" {
    var memory: [1]Slot = undefined;
    var slots: Slots = undefined;
    var response: Response = .{};
    const slot = queued_streamed(&memory, &slots, &response);
    // A `body_taken` event ends the pool's moves of the request, and no byte of this one went
    // out, so the slot has none to report yet.
    try slots_module.hand(slot, "", false);
    try testing.expect(slot.piece_held and !slot.body_taken_unreported);
    try testing.expectEqual(null, slots.first_unreported(.body_taken_unreported));
    slot.head_written();
    try testing.expectEqual(.sent, slot.stage);
    try testing.expect(!slot.piece_held and slot.body_taken_unreported);
    slot.body_taken_unreported = false;
    // A request whose head went out gives up an empty piece at once: it has nothing to write.
    try slots_module.hand(slot, "", false);
    try testing.expect(!slot.piece_held and slot.body_taken_unreported);
}

test "decision 153: the head of a request takes no piece that holds bytes or ends the content" {
    const pieces = [_]struct { piece: []const u8, last: bool }{
        .{ .piece = "x", .last = false },
        .{ .piece = "x", .last = true },
        // RFC 9112 §7.1: an empty last piece is the last chunk, which the content's end writes.
        .{ .piece = "", .last = true },
    };
    for (pieces) |handed| {
        var memory: [1]Slot = undefined;
        var slots: Slots = undefined;
        var response: Response = .{};
        const slot = queued_streamed(&memory, &slots, &response);
        try slots_module.hand(slot, handed.piece, handed.last);
        slot.head_written();
        try testing.expect(slot.piece_held and !slot.body_taken_unreported);
    }
    // A request with no piece handed has nothing to report at its head.
    var memory: [1]Slot = undefined;
    var slots: Slots = undefined;
    var response: Response = .{};
    const slot = queued_streamed(&memory, &slots, &response);
    slot.head_written();
    try testing.expect(!slot.piece_held and !slot.body_taken_unreported);
}
