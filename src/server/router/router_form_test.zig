//! The tests of a route's `.form` (decision 180, design §8 step 85), against an engine that
//! records each call. A function route gets its call at the body's end with the fields, and a
//! stream route gets each piece of a file part in `on_file` and the fields in `on_form`.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const Response = @import("../response/response.zig").Response;
const RequestContext = @import("../request_context.zig").RequestContext;
const FormFile = @import("../form_file.zig").FormFile;
const support = @import("router_handle_test_support.zig");
const Router = @import("router.zig").Router;

const testing = std.testing;

const Album = struct {
    name: []const u8,
    public: []const u8 = "no",
    note: ?[]const u8,
};
const Caption = struct { caption: []const u8 };

/// The bytes of a file's content that the stream route keeps. Test-only.
const file_len_max = 64;

const App = struct {
    calls: usize = 0,
    /// What the function route read of its body after the router read the form.
    body_left: usize = 0,
    file_name: [file_len_max]u8 = undefined,
    file_name_len: usize = 0,
    file: [file_len_max]u8 = undefined,
    file_len: usize = 0,
    file_ends: usize = 0,
};

fn album(app: *App, ctx: *RequestContext, request: *const event.Request, response: *Response) !void {
    app.calls += 1;
    var left: [1]u8 = undefined;
    app.body_left = try request.body.readSliceShort(&left);
    const fields = ctx.form(Album);
    try response.body().print("{s}|{s}|{s}", .{ fields.name, fields.public, fields.note orelse "-" });
}

fn pairs(app: *App, ctx: *RequestContext, _: *const event.Request, response: *Response) !void {
    app.calls += 1;
    const fields = ctx.form(http.QueryParameters);
    try response.body().print("{d}:{s}", .{ fields.count, fields.get("b") orelse "-" });
}

const Upload = struct {
    pub fn on_request(app: *App, _: *RequestContext, _: *void, _: *const event.Request, _: *Response) !void {
        app.calls += 1;
    }

    pub fn on_file(app: *App, _: *RequestContext, _: *void, file: *const FormFile, _: *Response) !void {
        @memcpy(app.file_name[0..file.filename.len], file.filename);
        app.file_name_len = file.filename.len;
        @memcpy(app.file[app.file_len..][0..file.bytes.len], file.bytes);
        app.file_len += file.bytes.len;
        app.file_ends += @intFromBool(file.end);
    }

    pub fn on_form(_: *App, ctx: *RequestContext, _: *void, response: *Response) !void {
        try response.body().print("{s}", .{ctx.form(Caption).caption});
    }
};

fn on_error(_: *App, _: *RequestContext, _: *const event.Request, _: anyerror, response: *Response) void {
    response.status = .internal_server_error;
}

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .post, "/album", album, .{ .form = Album } },
        .{ .post, "/pairs", pairs, .{ .form = http.QueryParameters } },
        .{ .post, "/upload", Upload, .{ .form = Caption } },
    },
};

/// Bytes of each entry's response memory, its form's values and its copy of a header. Test-only.
const response_buffer_bytes = 128;
const request_body_bytes = 16;
const request_header_bytes = 256;
const Pool = Router(App, routes, .{ .requests = 1, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = request_body_bytes, .request_header_bytes = request_header_bytes });

const pairs_type = "application/x-www-form-urlencoded";
const parts_type = "multipart/form-data; boundary=XYZ";

/// The field section of the last request `posted` made, which the next call writes again.
var section: http.FieldSection align(@alignOf(http.FieldSection)) = undefined;
var lines: http.FieldSection.Slice align(@alignOf(http.FieldSection.Slice)) = undefined;

const Fixture = struct {
    app: App = .{},
    recorder: support.Recorder = .{},
    pool: Pool = .{},

    /// Posts `body` with `content_type` to `target`, the body in pieces of `piece_len` bytes.
    fn post(fixture: *Fixture, target: []const u8, content_type: []const u8, body: []const u8, piece_len: usize) !void {
        section.init();
        try section.append("content-type", content_type);
        lines = section.slice();
        var request = support.request_of(1, "POST", target, false);
        request.headers = .init(&lines);
        std.debug.assert(fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .request = request }) == .taken);
        var start: usize = 0;
        // Bounded: each pass gives one piece, and the last one ends the body.
        for (0..body.len + 1) |_| {
            const piece = body[start..@min(body.len, start + piece_len)];
            start += piece.len;
            const received: event.Event = .{ .body = .{ .id = request.id, .user_data = fixture.recorder.user_data, .bytes = piece, .end = start == body.len } };
            std.debug.assert(fixture.pool.handle(&fixture.app, &fixture.recorder, &received) == .taken);
            if (start == body.len) return;
        }
    }

    /// Ends the request `post` made, as an engine does once the response was sent.
    fn finish(fixture: *Fixture) void {
        const done: event.Finished = .{ .id = support.request_of(1, "POST", "/", false).id, .user_data = fixture.recorder.user_data, .result = .sent };
        std.debug.assert(fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .finished = done }) == .taken);
    }

    fn status(fixture: *const Fixture) u16 {
        return @intFromEnum(fixture.recorder.heads[0].status);
    }

    fn answer(fixture: *const Fixture) []const u8 {
        return fixture.recorder.request_body_bytes();
    }
};

test "decision 180: a function route gets its form's fields at the body's end, however it was cut" {
    const body = "note=see+you&name=Beach&skipped=far+too+long+a+value+to+keep";
    for (1..body.len + 1) |piece_len| {
        var fixture: Fixture = .{};
        try fixture.post("/album", pairs_type, body, piece_len);
        try testing.expectEqual(1, fixture.app.calls);
        try testing.expectEqual(200, fixture.status());
        try testing.expectEqualStrings("Beach|no|see you", fixture.answer());
        // The router read the body, so the route reads it as ended.
        try testing.expectEqual(0, fixture.app.body_left);
    }
}

const parts_body = "--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"name\"\r\n\r\nBeach\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"public\"\r\n\r\nyes\r\n--XYZ--\r\n";

test "decision 180: a function route reads a multipart form's fields too" {
    var fixture: Fixture = .{};
    try fixture.post("/album", parts_type, parts_body, 9);
    try testing.expectEqualStrings("Beach|yes|-", fixture.answer());
}

test "decision 180: http.QueryParameters holds each pair of the form" {
    var fixture: Fixture = .{};
    try fixture.post("/pairs", pairs_type, "a=1&b=2&b=3", 4);
    try testing.expectEqualStrings("3:2", fixture.answer());
}

test "decision 180: the router answers a body that is no form, or no right form, with no call" {
    const Case = struct { target: []const u8, content_type: []const u8, body: []const u8, status: u16 };
    const cases = [_]Case{
        // RFC 9110 §15.5.16.
        .{ .target = "/album", .content_type = "text/plain", .body = "name=a", .status = 415 },
        // RFC 7578 §4.1: a multipart body names its boundary.
        .{ .target = "/album", .content_type = "multipart/form-data", .body = "", .status = 400 },
        // A form that lacks a field with no default, and one cut before its close delimiter.
        .{ .target = "/album", .content_type = pairs_type, .body = "note=x", .status = 400 },
        .{ .target = "/album", .content_type = parts_type, .body = parts_body[0..60], .status = 400 },
        // RFC 9110 §15.5.14: values past `request_body_bytes`.
        .{ .target = "/album", .content_type = pairs_type, .body = "name=0123456789abcdefg", .status = 413 },
        .{ .target = "/pairs", .content_type = pairs_type, .body = "a&" ** 33, .status = 413 },
        // Pairs past `query_parameters_max`, which take no storage.
        .{ .target = "/pairs", .content_type = pairs_type, .body = "=&" ** 33, .status = 413 },
    };
    for (cases) |case| {
        var fixture: Fixture = .{};
        try fixture.post(case.target, case.content_type, case.body, 5);
        try testing.expectEqual(0, fixture.app.calls);
        try testing.expectEqual(case.status, fixture.status());
    }
}

const upload_body = "--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"picture\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" ++
    "PNG\r\nbytes\r--XY\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"caption\"\r\n\r\nSunset\r\n--XYZ--\r\n";

/// A form whose fields `Album` takes whole, and a file part after them.
const album_with_file = "--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"name\"\r\n\r\nBeach\r\n--XYZ\r\n" ++
    "Content-Disposition: form-data; name=\"picture\"; filename=\"a.png\"\r\n\r\nPNG\r\n--XYZ--\r\n";

test "decision 180: a function route answers 400 to a file part" {
    for (1..album_with_file.len + 1) |piece_len| {
        var fixture: Fixture = .{};
        try fixture.post("/album", parts_type, album_with_file, piece_len);
        try testing.expectEqual(0, fixture.app.calls);
        try testing.expectEqual(400, fixture.status());
    }
}

test "decision 180: a stream route gets a file's pieces in on_file and the fields in on_form" {
    for (1..upload_body.len + 1) |piece_len| {
        var fixture: Fixture = .{};
        try fixture.post("/upload", parts_type, upload_body, piece_len);
        try testing.expectEqual(1, fixture.app.calls);
        try testing.expectEqualStrings("a.png", fixture.app.file_name[0..fixture.app.file_name_len]);
        try testing.expectEqualStrings("PNG\r\nbytes\r--XY", fixture.app.file[0..fixture.app.file_len]);
        try testing.expectEqual(1, fixture.app.file_ends);
        // The router ended the response that `on_form` wrote.
        try testing.expectEqual(200, fixture.status());
        try testing.expectEqualStrings("Sunset", fixture.answer());
        try testing.expect(fixture.recorder.ended);
    }
}

test "decision 180: an entry lends each request's form during its call alone" {
    var fixture: Fixture = .{};
    for (0..2) |_| {
        inline for (.{ .{ "/album", pairs_type, "name=a" }, .{ "/upload", parts_type, upload_body } }) |case| {
            fixture.recorder = .{};
            try fixture.post(case[0], case[1], case[2], 3);
            try testing.expectEqual(200, fixture.status());
            fixture.finish();
        }
    }
    try testing.expectEqual(4, fixture.app.calls);
    try testing.expectEqual(null, fixture.pool.entries[0].request_context.form_held.pointer);
}

test "decision 180: a head refused for its Content-Type ends the request, and opens no window" {
    const Case = struct { content_type: []const u8, status: u16 };
    // RFC 9110 §15.5.16, and RFC 7578 §4.1: a multipart body names its boundary.
    for ([_]Case{ .{ .content_type = "text/plain", .status = 415 }, .{ .content_type = "multipart/form-data", .status = 400 } }) |case| {
        var fixture: Fixture = .{};
        section.init();
        try section.append("content-type", case.content_type);
        lines = section.slice();
        var request = support.request_of(1, "POST", "/album", false);
        request.headers = .init(&lines);
        _ = fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .request = request });
        try testing.expectEqual(case.status, fixture.status());
        try testing.expect(fixture.recorder.ended);
        try testing.expectEqual(null, fixture.recorder.expected_body);
    }
}

test "decision 180: a route with .form names no bound, so h2 opens the stream's window to the Content-Length" {
    var fixture: Fixture = .{};
    section.init();
    try section.append("content-type", pairs_type);
    try section.append("content-length", "4096");
    lines = section.slice();
    var request = support.request_of(1, "POST", "/album", false);
    request.headers = .init(&lines);
    _ = fixture.pool.handle(&fixture.app, &fixture.recorder, &.{ .request = request });
    // The route holds no raw byte of its body, so `request_body_bytes` bounds nothing here. h2
    // opens no more than the Content-Length states (decision 179 as amended).
    try testing.expectEqual(std.math.maxInt(u64), fixture.recorder.expected_body.?);
}
