//! The `--routes forms` mode of the test-only server (design §8 step 82, decision 177): the
//! routes that `tools/forms_interop.sh` posts forms to and fetches forms from, so that curl and
//! Go's `mime/multipart` judge colibri's reader and writer.
//!
//! - `POST /form` reads a `multipart/form-data` body through `http.MultipartReader`. It answers
//!   with one line for each part: its name, its file name, its content type, the bytes of its
//!   content and their SHA-256. The route holds no part, so the line is the same check for a
//!   file of 5 GiB as for a field. Its `request_body_max` is 8 GiB (decision 178).
//! - `POST /small` is the same route with a `request_body_max` of 1,024 bytes, so a longer form
//!   gets 413.
//! - `POST /pairs` reads a body of `application/x-www-form-urlencoded` with
//!   `http.QueryParameters.read`, and answers with one line for each pair.
//! - `GET /form` answers with a `multipart/form-data` body that `http.MultipartWriter` wrote,
//!   and `GET /pairs` with pairs that `http.QueryParameters.write` wrote.
//! - `POST /fields` and `POST /fields-upload` name `.form` (decision 180): the router fills their
//!   fields by name, from pairs or parts. Each answers with the two fields, and the second, a
//!   stream route, with a line for each file that `on_file` got too.
//!
//! A form that the reader refuses gets 400 (RFC 9110 §15.5.1).
const std = @import("std");
const server = @import("server");
const http = @import("h2").http;
const constants = @import("../constants.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

/// The media type of each report, and of a body of pairs.
const report_content_type = "text/plain; charset=utf-8";
pub const pairs_content_type = "application/x-www-form-urlencoded";

/// The events that one byte of a piece brings, at most: bytes that the reader held, and the
/// byte's own.
const events_per_byte = 2;

/// Pieces one `on_data` takes, at most. With no middleware's wrapper, the first `next` gives every
/// byte that has arrived in one piece, and the second returns null.
const pieces_per_event_max = 4;

/// The form that `GET /form` writes: two fields and a file. The note holds a line break. The
/// file's name holds a backslash and two quotes, which the writer writes as `%22`, and its
/// content holds every byte value and the first bytes of a delimiter.
pub const written_title = "Holiday pictures";
pub const written_note = "Taken at the beach.\r\nThe second line.";
pub const written_filename = "C:\\beach \"day one\".jpg";
pub const written_file_type = "image/jpeg";
pub const written_file = file_bytes();
const written_parts = [_]http.MultipartWriter.Part{
    .{ .name = "title", .content_len = written_title.len },
    .{ .name = "note", .content_len = written_note.len },
    .{ .name = "picture", .filename = written_filename, .content_type = written_file_type, .content_len = written_file.len },
    .{ .name = "raw", .filename = "raw.bin" },
};
const written_contents = [written_parts.len][]const u8{ written_title, written_note, &written_file, "" };
/// The bytes that name the written form's boundary. A program draws them from its random source.
/// The server names them, so that every answer is the same.
const written_boundary_random: [http.multipart.boundary_random_len]u8 = "colibri's forms!".*;
/// Bytes of the written form's Content-Type, and of one part's delimiter and head, at most.
const written_content_type_len_max = 128;
const written_head_len_max = 256;

/// The pairs that `GET /pairs` writes: a space, an "&", an "=", a "+", a "%", bytes past ASCII,
/// and an empty value.
pub const written_pairs = [_]http.QueryParameters.Pair{
    .{ .name = "album", .value = "Summer 2026 & more" },
    .{ .name = "sum", .value = "1+1=2 at 100%" },
    .{ .name = "caf\xc3\xa9", .value = "\xe2\x98\x83" },
    .{ .name = "empty", .value = "" },
};

/// The route of `POST /form`. Its `State` lives in the request's pool entry.
const Upload = struct {
    pub const State = struct {
        reader: http.MultipartReader = undefined,
        /// The hash and the length of the content of the part that is arriving.
        hash: Sha256 = undefined,
        content_len: u64 = 0,
        report: [constants.forms_report_len_max]u8 = undefined,
        report_len: usize = 0,
    };

    pub fn on_request(_: *void, _: *server.RequestContext, state: *State, request: *const server.Request, _: *server.Response) !void {
        const content_type = request.headers.find("content-type") orelse return error.NotAForm;
        const boundary = http.multipart.boundary(content_type.value) orelse return error.NotAForm;
        try state.reader.init(boundary);
    }

    pub fn on_data(_: *void, _: *server.RequestContext, state: *State, body: *server.RequestBodyStream, response: *server.Response) !void {
        // Bounded: each pass takes one piece.
        for (0..pieces_per_event_max) |_| {
            const piece = body.next() orelse break;
            try read_form(state, piece);
        }
        if (!body.ended()) return;
        try state.reader.finish();
        try response.header("content-type", report_content_type);
        try response.body().writeAll(state.report[0..state.report_len]);
        try response.end();
    }
};

/// Passes `piece` to the reader until it read every byte of it.
fn read_form(state: *Upload.State, piece: []const u8) !void {
    var rest = piece;
    // Bounded: a byte of the piece brings two events at most.
    for (0..events_per_byte * (piece.len + 1)) |_| {
        const step = try state.reader.next(rest);
        rest = rest[step.consumed..];
        switch (step.event) {
            .part => |part| {
                try report(state, "name={s} filename={s} type={s} ", .{ part.name, part.filename orelse "-", part.content_type orelse "-" });
                state.hash = Sha256.init(.{});
                state.content_len = 0;
            },
            .bytes => |bytes| {
                state.hash.update(bytes);
                state.content_len += bytes.len;
            },
            .part_end => {
                var digest: [Sha256.digest_length]u8 = undefined;
                state.hash.final(&digest);
                try report(state, "bytes={d} sha256={s}\n", .{ state.content_len, &std.fmt.bytesToHex(digest, .lower) });
            },
            .more, .end => return,
        }
    }
    return error.FormUnread;
}

/// Adds text to the report of one form.
fn report(state: *Upload.State, comptime format: []const u8, arguments: anytype) !void {
    const text = std.fmt.bufPrint(state.report[state.report_len..], format, arguments) catch return error.ReportTooLong;
    state.report_len += text.len;
}

/// The route of `POST /pairs`: the router calls it once the body arrived, and `request.body`
/// reads each byte of it (decision 163 ruling 4).
fn read_pairs(_: *void, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    var body: [constants.forms_report_len_max]u8 = undefined;
    const body_len = try request.body.readSliceShort(&body);
    // A read that fills the buffer may have left bytes of the body unread.
    if (body_len == body.len) return error.FormTooLong;
    var pairs: http.QueryParameters = .{};
    var storage: [constants.forms_report_len_max]u8 = undefined;
    try pairs.read(body[0..body_len], &storage);
    try response.header("content-type", report_content_type);
    const writer = response.body();
    for (pairs.names[0..pairs.count], pairs.values[0..pairs.count]) |name, value| {
        try writer.print("{s}={s}\n", .{ name, value });
    }
    try response.end();
}

/// The route of `GET /form`: the written form, each head from the writer and each content from
/// where the server holds it.
fn write_form(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const boundary = http.multipart.boundary_from(&written_boundary_random);
    var writer = try http.MultipartWriter.init(&boundary);
    var content_type: [written_content_type_len_max]u8 = undefined;
    try response.header("content-type", try writer.content_type(&content_type));
    const body = response.body();
    var head: [written_head_len_max]u8 = undefined;
    for (written_parts, written_contents) |part, content| {
        try body.writeAll(try writer.part(&head, part));
        try body.writeAll(content);
    }
    try body.writeAll(try writer.finish(&head));
    try response.end();
}

/// The route of `GET /pairs`: the written pairs.
fn write_pairs(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    var pairs: [constants.forms_report_len_max]u8 = undefined;
    try response.header("content-type", pairs_content_type);
    try response.body().writeAll(try http.QueryParameters.write(&pairs, &written_pairs));
    try response.end();
}

/// The fields of `POST /fields` and `POST /fields-upload`, which the router fills by name
/// (decision 180).
const Fields = struct {
    title: []const u8,
    note: ?[]const u8,
};

/// The route of `POST /fields`: a function route with `.form`, which the router calls once the
/// body ended. It reports each field.
fn report_fields(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const fields = ctx.form(Fields);
    try response.header("content-type", report_content_type);
    try response.body().print("title={s}\nnote={s}\n", .{ fields.title, fields.note orelse "-" });
    try response.end();
}

/// The route of `POST /fields-upload`: a stream route with `.form`. `on_file` reports each file's
/// head, bytes and SHA-256 as its pieces arrive, and `on_form` the fields, then the files.
const FieldsUpload = struct {
    pub const State = struct {
        in_file: bool = false,
        hash: Sha256 = undefined,
        content_len: u64 = 0,
        report: [constants.forms_report_len_max]u8 = undefined,
        report_len: usize = 0,
    };

    pub fn on_request(_: *void, _: *server.RequestContext, _: *State, _: *const server.Request, _: *server.Response) !void {}

    pub fn on_file(_: *void, _: *server.RequestContext, state: *State, file: *const server.FormFile, _: *server.Response) !void {
        if (!state.in_file) {
            try report_file(state, "file name={s} filename={s} type={s} ", .{ file.name, file.filename, file.content_type orelse "-" });
            state.in_file = true;
            state.hash = Sha256.init(.{});
            state.content_len = 0;
        }
        state.hash.update(file.bytes);
        state.content_len += file.bytes.len;
        if (!file.end) return;
        var digest: [Sha256.digest_length]u8 = undefined;
        state.hash.final(&digest);
        try report_file(state, "bytes={d} sha256={s}\n", .{ state.content_len, &std.fmt.bytesToHex(digest, .lower) });
        state.in_file = false;
    }

    pub fn on_form(_: *void, ctx: *server.RequestContext, state: *State, response: *server.Response) !void {
        const fields = ctx.form(Fields);
        try response.header("content-type", report_content_type);
        try response.body().print("title={s}\nnote={s}\n", .{ fields.title, fields.note orelse "-" });
        try response.body().writeAll(state.report[0..state.report_len]);
        try response.end();
    }
};

/// Adds text to the report of the files of one form.
fn report_file(state: *FieldsUpload.State, comptime format: []const u8, arguments: anytype) !void {
    const text = std.fmt.bufPrint(state.report[state.report_len..], format, arguments) catch return error.ReportTooLong;
    state.report_len += text.len;
}

/// A form that is none, or that the reader refuses, is the client's error (RFC 9110 §15.5.1).
/// The server's log names the refusal, for the script that reads it.
fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, failure: anyerror, response: *server.Response) void {
    std.debug.print("http-server: form refused: {s}\n", .{@errorName(failure)});
    response.status = .bad_request;
}

pub const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .post, "/form", Upload, .{ .request_body_max = constants.forms_upload_len_max } },
        .{ .post, "/small", Upload, .{ .request_body_max = constants.forms_small_len_max } },
        .{ .post, "/pairs", read_pairs },
        .{ .post, "/fields", report_fields, .{ .form = Fields } },
        .{ .post, "/fields-upload", FieldsUpload, .{ .form = Fields, .request_body_max = constants.forms_upload_len_max } },
        .{ .get, "/form", write_form },
        .{ .get, "/pairs", write_pairs },
    },
};

/// One worker's pool of request entries. An entry's body memory holds the body of `POST /pairs`.
/// The reader of `POST /form` reads every byte of a piece, so an upload takes none of it.
pub const Pool = server.Router(void, routes, .{
    .requests = constants.forms_requests_max,
    .response_buffer_bytes = constants.forms_response_buffer_bytes,
    .request_body_bytes = constants.routes_request_body_bytes,
    .request_header_bytes = constants.routes_request_header_bytes,
});

/// The written file's bytes: each byte counts up, and each run of 256 bytes ends with a CRLF and
/// two hyphens, as a delimiter begins.
fn file_bytes() [constants.forms_file_len]u8 {
    const branches_per_byte = 4;
    @setEvalBranchQuota(constants.forms_file_len * branches_per_byte);
    const run_len = std.math.maxInt(u8) + 1;
    const run_end = "\r\n--";
    var bytes: [constants.forms_file_len]u8 = undefined;
    for (&bytes, 0..) |*byte, index| {
        const in_run = index % run_len;
        byte.* = if (in_run < run_len - run_end.len) @truncate(index) else run_end[in_run - (run_len - run_end.len)];
    }
    return bytes;
}
