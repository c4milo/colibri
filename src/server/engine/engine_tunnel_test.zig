//! The tests of a tunnel whose response waits for space, through the engine (decision 196,
//! design §8 step 135): the engine consumes no byte of the tunnel, reports the response's
//! `writable` first, and reads the bytes once the response waits no more. A response of a
//! request that opened no tunnel does not hold its connection's reads.
const std = @import("std");
const http = @import("http");
const support = @import("engine_tcp_test_support.zig");
const server_constants = @import("../constants.zig");

const testing = std.testing;
const engine = &support.engine;

const upgrade_request = "GET /chat HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
/// A request whose content arrives after its head.
const post_head = "POST /chat HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n";
const accept = [_]http.Field{.{ .name = "sec-websocket-accept", .value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" }};
const switching: http.Status = .switching_protocols;
const ok: http.Status = .ok;
/// A masked text frame that holds "Hello" (RFC 6455 §5.7).
const frame = "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58";
/// More content than a connection's output holds.
const long_content: [server_constants.limits.output_len + 1]u8 = @splat('c');

/// How many events of `kind` the engine reported. Test-only.
fn count(kind: support.Kind) usize {
    var total: usize = 0;
    while (support.nth(kind, total) != null) total += 1;
    return total;
}

test "decision 196: a tunnel whose response waits for space reads no byte, and its writable comes first" {
    try support.start(null, .{});
    support.flushing = false;
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, upgrade_request);
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = switching, .headers = &accept, .end = false });
    // The tunnel reads while its response waits for nothing.
    try testing.expectEqual(0, support.give(handle, frame));
    try testing.expectEqual(1, count(.body));
    // The output takes a part of the content, so the response waits for space.
    const taken = try engine.write_body(id, .{ .bytes = &long_content, .end = false });
    try testing.expect(taken < long_content.len);
    // The engine consumes no byte of the tunnel, and reports no event of its bytes.
    try testing.expectEqual(frame.len, support.give(handle, frame));
    try testing.expectEqual(1, count(.body));
    try testing.expectEqual(0, count(.writable));
    // A send empties the output. The `writable` comes before the bytes, in the same read.
    support.flush(handle);
    try testing.expectEqual(0, support.give(handle, frame));
    try testing.expectEqual(1, count(.writable));
    try testing.expectEqual(2, count(.body));
    try testing.expect(support.index_of(.writable).? < seen_index(.body, 1));
}

test "decision 196: a response that waits holds no read of a request that opened no tunnel" {
    try support.start(null, .{});
    support.flushing = false;
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, post_head);
    const id = support.id_of(handle, support.nth(.request, 0).?.number);
    try engine.respond(id, .{ .status = ok, .end = false });
    const taken = try engine.write_body(id, .{ .bytes = &long_content, .end = false });
    try testing.expect(taken < long_content.len);
    // RFC 9112 §6.2: the content that the head declared is read as it arrives.
    try testing.expectEqual(0, support.give(handle, "hello"));
    try testing.expect(support.nth(.body, 0) != null);
}

/// Where the `n`th event of `kind` is among those the engine reported. Test-only.
fn seen_index(kind: support.Kind, n: usize) usize {
    const entry = support.nth(kind, n).?;
    return (@intFromPtr(entry) - @intFromPtr(&support.seen[0])) / @sizeOf(support.Seen);
}
