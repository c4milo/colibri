//! The tests of a route's `request_body_max` (decision 178, design §8 step 83), against an engine
//! that records each call. The router answers 413 at the head when the request's Content-Length
//! states more than the route takes, and while the body arrives once more bytes arrived (RFC
//! 9110 §15.5.14). A route with no option is as before.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const support = @import("router_handle_test_support.zig");
const data = @import("router_data_test_support.zig");
const whole = @import("router_whole_test_support.zig");
const Router = @import("router.zig").Router;

const testing = std.testing;

/// A router of the stream routes of `router_data_test_support.zig`, and the engine that records.
const Fixture = struct {
    app: data.App = .{},
    recorder: support.Recorder = .{},
    pool: data.Pool = .{},

    fn head(fixture: *Fixture, request: event.Request) void {
        const handled = fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .request = request });
        std.debug.assert(handled == .taken);
    }

    fn body(fixture: *Fixture, bytes: []const u8, end: bool) void {
        const received: event.Event = .{ .body = .{ .id = @bitCast(@as(u128, 1)), .user_data = fixture.recorder.user_data, .bytes = bytes, .end = end } };
        std.debug.assert(fixture.pool.handle(&fixture.app, &fixture.recorder, &received) == .taken);
    }

    fn status(fixture: *const Fixture) u16 {
        return @intFromEnum(fixture.recorder.heads[0].status);
    }
};

/// The field section of a request of `stated`, which the next call writes again.
var stated_section: http.FieldSection align(@alignOf(http.FieldSection)) = undefined;
var stated_lines: http.FieldSection.Slice align(@alignOf(http.FieldSection.Slice)) = undefined;

/// A POST of `target` whose one field line states `length` as its Content-Length.
fn stated(target: []const u8, length: []const u8) !event.Request {
    stated_section.init();
    try stated_section.append("content-length", length);
    stated_lines = stated_section.slice();
    var request = support.request_of(1, "POST", target, false);
    request.headers = .init(&stated_lines);
    return request;
}

test "decision 178: a stream route reads a body of request_body_max bytes, and one byte more gets 413" {
    var fixture: Fixture = .{};
    fixture.head(support.request_of(1, "POST", "/collect-limited", false));
    fixture.body("0123", false);
    try testing.expectEqual(0, fixture.recorder.head_count);
    fixture.body("4567", true);
    // The route read each byte, and the router ended its response at the body's end.
    try testing.expectEqual(200, fixture.status());
    try testing.expectEqualStrings("01234567", fixture.app.collected.get());

    var past: Fixture = .{};
    past.head(support.request_of(1, "POST", "/collect-limited", false));
    past.body("0123", false);
    try testing.expectEqual(1, past.app.calls);
    // The ninth byte passes the limit. The router answers, and the route gets no call for it.
    past.body("45678", false);
    try testing.expectEqual(413, past.status());
    try testing.expectEqual(1, past.app.calls);
    // The router reads no more of the body.
    past.body("x", true);
    try testing.expectEqual(1, past.app.calls);
    try testing.expectEqual(1, past.recorder.head_count);
}

test "decision 178: the count of a body's bytes starts again with each request of an entry" {
    var fixture: Fixture = .{};
    for (0..2) |_| {
        fixture.recorder = .{};
        fixture.app = .{};
        fixture.head(support.request_of(1, "POST", "/collect-limited", false));
        fixture.body("01234567", true);
        // A body of the limit is read, the second time as the first.
        try testing.expectEqual(200, fixture.status());
        try testing.expectEqualStrings("01234567", fixture.app.collected.get());
        const finished: event.Event = .{ .finished = .{ .id = @bitCast(@as(u128, 1)), .user_data = fixture.recorder.user_data, .result = .sent } };
        std.debug.assert(fixture.pool.handle(&fixture.app, &fixture.recorder, &finished) == .taken);
    }
}

test "decision 178: a Content-Length past request_body_max gets 413 at the head, with no call of the route" {
    var fixture: Fixture = .{};
    fixture.head(try stated("/collect-limited", "9"));
    try testing.expectEqual(413, fixture.status());
    try testing.expectEqual(0, fixture.app.heads);
    // The limit itself is taken.
    var held: Fixture = .{};
    held.head(try stated("/collect-limited", "8"));
    try testing.expectEqual(1, held.app.heads);
    try testing.expectEqual(0, held.recorder.head_count);
    // A length that no u64 holds passes any limit.
    var huge: Fixture = .{};
    huge.head(try stated("/collect-limited", "99999999999999999999999"));
    try testing.expectEqual(413, huge.status());
    try testing.expectEqual(0, huge.app.heads);
}

test "decision 178: a route with no request_body_max takes a longer body and a longer Content-Length" {
    var fixture: Fixture = .{};
    fixture.head(try stated("/collect", "9"));
    try testing.expectEqual(1, fixture.app.heads);
    try testing.expectEqual(0, fixture.recorder.head_count);
    fixture.body("012345678", true);
    try testing.expectEqual(200, fixture.status());
    try testing.expectEqualStrings("012345678", fixture.app.collected.get());
}

test "decision 178: a function route with request_body_max gets the smaller of it and the entry's memory" {
    // The entry's copy of the header holds the longer target.
    const Pool = Router(whole.App, whole.routes, whole.options_with(whole.exact_header_bytes + "-limited".len));
    var app: whole.App = .{};
    var recorder: support.Recorder = .{};
    var pool: Pool = .{};
    const id: event.RequestId = @bitCast(@as(u128, 1));
    // Nine bytes fit the entry's memory, and pass the route's limit.
    std.debug.assert(whole.limited_len + 1 <= whole.request_body_bytes);
    const head: event.Event = .{ .request = try whole.named_request("/echo-limited", whole.first_name, false) };
    try testing.expect(pool.handle(&app, &recorder, &head) == .taken);
    const body: event.Event = .{ .body = .{ .id = id, .user_data = recorder.user_data, .bytes = "012345678", .end = true } };
    try testing.expect(pool.handle(&app, &recorder, &body) == .taken);
    try testing.expectEqual(413, @intFromEnum(recorder.heads[0].status));
    try testing.expectEqual(0, app.calls);
}

test "decision 184: at its head, a stream route gets no more than the router holds" {
    // The entry holds 16 bytes, less than h2's initial window, so no stream route widens there.
    var wide: Fixture = .{};
    wide.head(support.request_of(1, "POST", "/collect-wide", false));
    try testing.expectEqual(null, wide.recorder.expected_body);
    var open: Fixture = .{};
    open.head(support.request_of(1, "POST", "/collect", false));
    try testing.expectEqual(null, open.recorder.expected_body);
    // A body that ends in its first piece needs no more.
    open.body("01", true);
    try testing.expectEqual(null, open.recorder.expected_body);
    // A stream route with no `on_data` holds none of its body, which the router drops, so its
    // window opens at the head as before.
    var dropping: Fixture = .{};
    dropping.head(support.request_of(1, "POST", "/head-only", false));
    try testing.expectEqual(std.math.maxInt(u64), dropping.recorder.expected_body.?);
}

test "decision 184: once on_data reads a byte, the engine gets the route's whole bound" {
    // The route's limit, whatever the Content-Length states: the router reads no field for it,
    // since h2 opens no more than the request states.
    var wide: Fixture = .{};
    wide.head(try stated("/collect-wide", "5"));
    wide.body("01", false);
    try testing.expectEqual(data.wide_len, wide.recorder.expected_body.?);
    // A route with no limit takes any length, which the engine caps.
    var open: Fixture = .{};
    open.head(support.request_of(1, "POST", "/collect", false));
    open.body("01", false);
    try testing.expectEqual(std.math.maxInt(u64), open.recorder.expected_body.?);
    // The window opens once: a later read asks for nothing more.
    open.body("23", false);
    try testing.expectEqual(1, open.recorder.expect_calls);
    // A route that takes no more than h2's initial window widens nothing.
    var limited: Fixture = .{};
    limited.head(support.request_of(1, "POST", "/collect-limited", false));
    limited.body("01", false);
    try testing.expectEqual(null, limited.recorder.expected_body);
}

test "decision 184: a stream route that keeps every byte gets no more until it reads one" {
    var keeping: Fixture = .{ .app = .{ .keep_len = std.math.maxInt(usize) } };
    keeping.head(support.request_of(1, "POST", "/collect", false));
    keeping.body("0123", false);
    keeping.body("4567", false);
    try testing.expectEqual(null, keeping.recorder.expected_body);
    // Through a wrapper, the kept bytes sit at the end of the stream's storage.
    var wrapped: Fixture = .{ .app = .{ .keep_len = std.math.maxInt(usize) } };
    wrapped.head(support.request_of(1, "POST", "/collect-wrapped", false));
    wrapped.body("0123", false);
    try testing.expectEqual(null, wrapped.recorder.expected_body);
    // The first byte it reads opens the window.
    keeping.app.keep_len = 0;
    keeping.body("89", false);
    try testing.expectEqual(std.math.maxInt(u64), keeping.recorder.expected_body.?);
}

test "decision 179 as amended: no call for a request with no body, or for one refused at its head" {
    var no_body: Fixture = .{};
    no_body.head(support.request_of(1, "POST", "/collect", true));
    try testing.expectEqual(null, no_body.recorder.expected_body);
    var refused: Fixture = .{};
    refused.head(try stated("/collect-wide", "1048577"));
    try testing.expectEqual(413, refused.status());
    try testing.expectEqual(null, refused.recorder.expected_body);
}

/// The bytes a function route of `whole` tells the engine it takes, for a POST of `target`.
fn whole_taken(target: []const u8) !?u64 {
    const Pool = Router(whole.App, whole.routes, whole.options_with(whole.exact_header_bytes + "-limited".len));
    var app: whole.App = .{};
    var recorder: support.Recorder = .{};
    var pool: Pool = .{};
    const head: event.Event = .{ .request = try whole.named_request(target, whole.first_name, false) };
    try testing.expect(pool.handle(&app, &recorder, &head) == .taken);
    return recorder.expected_body;
}

test "decision 179 as amended: a function route whose entry holds no more than h2's window gets no call" {
    // The entry holds 16 bytes, and an h2 stream starts with 65,535 bytes of window.
    try testing.expectEqual(null, try whole_taken("/echo-limited"));
    try testing.expectEqual(null, try whole_taken("/echo"));
}
