//! Example: a server reads the fields of two forms by name, through routes of `server.Router` that
//! name `.form`, over h2 in cleartext (decision 180). The client is the one of `server_form.zig`,
//! which reads the same two forms by hand.
//!
//! A route's `.form` names a struct whose fields are `[]const u8` or `?[]const u8`, with a default
//! or none. The router reads the request's body as it arrives, with `http.FormReader`, and fills
//! the struct by field name. It takes both bodies of an HTML form: urlencoded pairs, and
//! `multipart/form-data` parts. Each value goes into the entry's `request_body_bytes`.
//!
//! The run goes in this order:
//! 1. The client posts the form with no file. `create_album` is a function route, so the router
//!    calls it once the body ended, and `ctx.form(Album)` holds its two fields, decoded.
//! 2. The client posts the upload, which holds two fields and a file. `Upload` is a stream route.
//!    The router calls its `on_file` with each piece of the file as it arrives, and with `end`
//!    once the file ended. A program writes the bytes to its disk. The example compares them with
//!    the bytes the client sent.
//! 3. Once the body ended, the router calls `on_form`, where `ctx.form(Picture)` holds the two
//!    fields. The route answers, and the router ends the response.
//!
//! The router answers 415 to a body that is no form, 413 to values past `request_body_bytes`,
//! and 400 to a form that lacks a field with no default. It answers 400 to a file part for a
//! function route too.
//!
//! The program checks what arrived: both forms' fields and the file byte for byte, and the file's
//! name with its quotes. The client must get both answers, and the connection must end. Anything
//! else exits with an error, which is how `zig build examples` and CI know the example still works.
//!
//! Run it with `zig build example-server_form`, which runs both programs, or every example with `zig
//! build examples`.
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;
const http = colibri.http;
const peer = @import("peer.zig");
const link_module = @import("harness").link;
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Link = link_module.Link;

/// Turns of the client and the server before the example gives up.
const turns_max = 256;

/// The longest either side sleeps when nothing waits, in nanoseconds: 100 ms.
const wait_ns_max: u64 = 100_000_000;

/// The bytes the server writes before it sends them, at most.
const output_len = 16384;

/// Events the server takes in one turn, and calls to `send_stream` one `send` event takes, at most.
const events_per_turn_max = 64;
const sends_per_event_max = 4;

/// The bytes of the file's name that the upload's route keeps, at most.
const name_len_max = 64;

/// The most bytes of an upload's body that the route takes. The router answers 413 past it (RFC
/// 9110 §15.5.14), at the head when the request's Content-Length says so.
const upload_len_max = 1024 * 1024;

/// Requests the router answers at once: one form at a time.
const requests_max = 1;
/// Bytes of the entry's response memory: the answer.
const response_buffer_bytes = 256;
/// Bytes of the entry's body memory, which holds the form's values. The router answers 413 to
/// values past it (RFC 9110 §15.5.14). It holds no byte of the file.
const request_body_bytes = 128;
/// Bytes of the entry's copy of a request's header. A function route with `.form` runs once the
/// request's body arrived, so the router keeps a copy of the header for it.
const request_header_bytes = 256;

pub const Error = error{
    /// The connection had not ended within `turns_max` turns.
    ExchangeUnfinished,
    /// What arrived is not what was sent.
    ExchangeWrong,
    /// The connection still had unsent bytes after `sends_per_event_max` calls to `send_stream`.
    SendUnfinished,
};

/// One TCP connection, and no QUIC connection.
const Engine = server.Engine(.{ .tcp_connections = 1, .quic_connections = 0 });

// The link and the engine hold hundreds of kilobytes, so they live outside the stack.
var link: Link align(@alignOf(Link)) = undefined;
var output: [output_len]u8 = undefined;
var engine_config: server.Config align(@alignOf(server.Config)) = undefined;
var engine: Engine align(@alignOf(Engine)) = undefined;
/// Where each `receive` of the engine writes what it took and the event it reports. The
/// program owns it, as it owns the engine (decision 165).
var received: server.ReceiveResult align(@alignOf(server.ReceiveResult)) = undefined;
/// The connection of the socket the client connected, until the client closes it.
var accepted: ?server.ConnectionHandle align(@alignOf(server.ConnectionHandle)) = null;
/// Connections that are over.
var ended: u32 = 0;

/// The server's own state, which each callback gets: the albums whose fields arrived as the
/// client holds them, the uploads whose fields and file arrived as the client sent them, and the
/// uploads whose response went whole.
const App = struct {
    albums: u32 = 0,
    stored: u32 = 0,
    sent: u32 = 0,
};
var app: App align(@alignOf(App)) = .{};

/// The fields of the form with no file. A form with no `public` pair gets the default.
const Album = struct {
    name: []const u8,
    public: []const u8 = "no",
};

/// The fields of the upload. The file is no field: `on_file` gets it.
const Picture = struct {
    title: []const u8,
    note: ?[]const u8,
};

/// The route table: a function route, which takes the form with no file, and a stream route,
/// which takes the upload, of `upload_len_max` bytes at most. The router answers any other
/// request with 404, 405 or 501 itself.
const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .post, peer.album_path, create_album, .{ .form = Album } },
        .{ .post, peer.path, Upload, .{ .form = Picture, .request_body_max = upload_len_max } },
    },
};

const Router = server.Router(App, routes, .{ .requests = requests_max, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = request_body_bytes, .request_header_bytes = request_header_bytes });
var router: Router align(@alignOf(Router)) = undefined;

/// The function route of the form with no file. The router read its body, so `ctx.form` holds
/// the fields, each name and value decoded: "+" is a space, and `%26` is "&".
fn create_album(app_state: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const album = ctx.form(Album);
    app_state.albums += @intFromBool(std.mem.eql(u8, album.name, peer.album_name) and std.mem.eql(u8, album.public, peer.album_public));
    try response.body().writeAll(peer.answer);
}

/// The stream route of the upload. Its `State` lives in the request's pool entry.
const Upload = struct {
    /// What the route holds for one upload: the file's name, with a browser's escapes read back,
    /// and how much of the file arrived as the client sent it.
    pub const State = struct {
        name: [name_len_max]u8 = undefined,
        name_len: usize = 0,
        received: usize = 0,
        whole: bool = false,
    };

    pub fn on_request(_: *App, _: *server.RequestContext, _: *State, _: *const server.Request, _: *server.Response) !void {}

    /// Runs for each piece of the file as it arrives, and once more with `end`. The slices are
    /// valid during the call alone. A program writes the bytes to its disk here.
    pub fn on_file(_: *App, _: *server.RequestContext, state: *State, file: *const server.FormFile, _: *server.Response) !void {
        if (!std.mem.eql(u8, file.name, "picture")) return error.FileUnknown;
        if (state.name_len == 0) state.name_len = (try http.multipart.unescape(file.filename, &state.name)).len;
        if (file.bytes.len > peer.picture.len - state.received) return error.FileWrong;
        if (!std.mem.eql(u8, file.bytes, peer.picture[state.received..][0..file.bytes.len])) return error.FileWrong;
        state.received += file.bytes.len;
        state.whole = file.end and state.received == peer.picture.len;
    }

    /// Runs once the body ended, with the form's fields. The router ends the response.
    pub fn on_form(_: *App, ctx: *server.RequestContext, state: *State, response: *server.Response) !void {
        const picture = ctx.form(Picture);
        const fields_whole = std.mem.eql(u8, picture.title, peer.title) and std.mem.eql(u8, picture.note orelse "", peer.note);
        const name_whole = std.mem.eql(u8, state.name[0..state.name_len], peer.picture_name);
        if (!fields_whole or !name_whole or !state.whole) return error.FormWrong;
        try response.body().writeAll(peer.answer);
    }

    /// Runs once the request is over. A `sent` result says the response went whole.
    pub fn on_finished(app_state: *App, _: *server.RequestContext, state: *State, result: server.Result) void {
        app_state.stored += @intFromBool(state.whole);
        app_state.sent += @intFromBool(result == .sent);
    }
};

/// Chooses the status after a route's error, before the head went out: a form that is not the one
/// the route takes is the client's error (RFC 9110 §15.5.1).
fn on_error(_: *App, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .bad_request;
}

pub fn main() !void {
    try link.init();
    defer link.deinit();
    const now_ns = link.now_ns(.server);
    // Each value has its default but the CPU features, which the program asks of its CPU once.
    engine_config = .{ .cpu_features = .detect() };
    // Cleartext needs no Unix time: no certificate is judged and no ticket is issued.
    try engine.init(&engine_config, .{ .unix_seconds = 0, .monotonic_ns = now_ns });
    router.init();
    // The listener accepts the socket the client connects. The link stands where the socket would
    // be, so it is connected from the start.
    accepted = engine.accept(.{ .tls = false }, now_ns) orelse return error.ExchangeWrong;
    try peer.init(&link);
    for (0..turns_max) |_| {
        try peer.turn();
        try server_turn();
        if (peer.over() and ended == 1) return check();
        // No byte waits for either side. A program sleeps here until the socket has bytes or a
        // deadline passes, whichever comes first.
        if (!link.pending()) try link.wait(.server, sleep_ns());
    }
    return error.ExchangeUnfinished;
}

/// One turn of the server: fire its deadlines, pass the engine what the socket read, and act on
/// every event it reports. Then a socket the client closed reads nothing more.
fn server_turn() !void {
    const input = try link.receive(.server);
    const now_ns = link.now_ns(.server);
    engine.on_instant(now_ns);
    var consumed: usize = 0;
    if (accepted) |connection| consumed = try read_stream(connection, input, now_ns);
    link.consume(.server, consumed);
    if (peer.closed() and accepted != null) {
        // The client closed its socket. The program closes its own end and tells the engine, and
        // the connection's `ended` follows.
        engine.transport_closed(accepted.?);
        accepted = null;
    }
    // With no input, `receive` returns the events the engine has to report.
    for (0..events_per_turn_max) |_| {
        engine.receive(.none, now_ns, &received);
        try serve(if (received.event) |*event| event else return, now_ns);
    }
}

/// Passes the engine the bytes the socket read, until it consumes nothing and reports nothing.
/// It returns how many bytes the engine consumed.
fn read_stream(connection: server.ConnectionHandle, input: []u8, now_ns: u64) !usize {
    var consumed: usize = 0;
    for (0..events_per_turn_max) |_| {
        const read: server.StreamBytes = .{ .connection = connection, .bytes = input[consumed..] };
        engine.receive(.{ .stream = read }, now_ns, &received);
        consumed += received.consumed;
        const event = if (received.event) |*reported| reported else {
            if (received.consumed == 0) break;
            continue;
        };
        try serve(event, now_ns);
    }
    return consumed;
}

/// Acts on one event of the server. The router takes each event of a request, calls the route's
/// callbacks, and hands back the events of the connection.
fn serve(event: *const server.Event, now_ns: u64) !void {
    switch (router.handle(&app, &engine, event)) {
        .taken => {},
        .event => |other| switch (other.*) {
            .send => |connection| try flush(connection, now_ns),
            .ended => |over| {
                if (over.failed) return error.ExchangeWrong;
                ended += 1;
            },
            // The client closes its socket first, so the server never says `close`. It reads
            // each request whole, so it never closes in stages (decision 160).
            else => return error.ExchangeWrong,
        },
    }
}

/// Sends the bytes the connection has for its socket, after its `send` event.
fn flush(connection: server.ConnectionHandle, now_ns: u64) !void {
    if (accepted == null or connection != accepted.?) return error.ExchangeWrong;
    for (0..sends_per_event_max) |_| {
        const written = engine.send_stream(connection, &output, now_ns);
        try link.send(.server, output[0..written]);
        if (written < output.len) return;
    }
    return error.SendUnfinished;
}

/// How long both sides may sleep: until the soonest deadline of either, and never longer than
/// `wait_ns_max`.
fn sleep_ns() u64 {
    var wait_ns: u64 = wait_ns_max;
    if (engine.deadline_ns()) |deadline_ns| wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.server));
    if (peer.deadline_ns()) |deadline_ns| wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.client));
    // A wait of 0 would poll, so the shortest sleep is one nanosecond.
    return @max(wait_ns, 1);
}

/// Each route read its form as the client sent it, the client got both answers, the upload's
/// response went whole, and the connection ended.
fn check() Error!void {
    if (peer.check() and app.albums == 1 and app.stored == 1 and app.sent == 1 and ended == 1) {
        std.debug.print("server_form_fields: both forms' fields and the file arrived as the client sent them\n", .{});
        return;
    }
    std.debug.print("server_form_fields: albums {d}, stored {d}, sent {d}, ended {d}\n", .{ app.albums, app.stored, app.sent, ended });
    return error.ExchangeWrong;
}
