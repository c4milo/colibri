//! Example: a server reads two forms through routes of `server.Router`, over h2 in cleartext: one
//! with no file, and the upload of a file.
//!
//! The form with no file is a body of `application/x-www-form-urlencoded`. A function route
//! reads it whole, and `http.QueryParameters.read` reads its pairs, as it reads a query's.
//!
//! The upload is a `multipart/form-data` body (RFC 7578), which a stream route reads.
//! `http.MultipartReader` reads the body as it arrives, and holds no part (decision 177). The
//! route passes it each piece of the body. The reader hands back one event a call: a part's
//! head, bytes of the part's content, the part's end, or the body's end. A slice of an event is
//! valid until the next call, so the route copies what it keeps: here the two fields and the
//! file's name. A program writes the file's bytes to its disk as they arrive. The example
//! compares them with the bytes the client sent.
//!
//! The run goes in this order:
//! 1. The client posts the form with no file. `create_album` reads its two pairs and answers.
//! 2. The client posts the upload. `on_request` reads the boundary from the request's
//!    Content-Type with `http.multipart.boundary`, and starts the reader on it.
//! 3. `on_data` gets each piece with `next`, and passes it to `read_form`, which calls the
//!    reader until it read every byte of the piece.
//! 4. The reader holds what it cannot judge yet itself: a head that is not whole, and the count
//!    of the bytes that may begin a delimiter. So the route keeps no byte of a piece, and the
//!    router's body memory holds none of the upload.
//! 5. Once `ended` is true, `finish` refuses a body that was cut before its close delimiter, and
//!    the route answers.
//! 6. `on_finished` counts the form. The client closes its socket, and the connection ends.
//!
//! The client is in `server_form_peer.zig`, which posts the form with `http.MultipartWriter`. The
//! link of `link.zig` stands where a program's socket would be.
//!
//! The program checks what arrived. The first route must read the album's name as the client
//! holds it. The stream route must read both fields and the file byte for byte, and the file's
//! name with its quotes. The client must get both answers, and the connection must end. Anything else exits with an error, which is how `zig build examples` and CI know the
//! example still works.
//!
//! Run it with `zig build example-server_form`, or every example with `zig build examples`.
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

/// The events that one byte of a piece brings, at most: bytes that the reader held, and the
/// byte's own.
const events_per_byte = 2;

/// Pieces one `on_data` takes, at most. With no middleware's wrapper, the first `next` gives every
/// byte that has arrived in one piece, and the second returns null.
const pieces_per_event_max = 4;

/// The bytes of a field's value and of the file's name that the route keeps, at most. A longer
/// one ends the request with an error.
const value_len_max = 64;

/// The bytes of the form with no file that `create_album` reads, and one more: a body that
/// fills them is too long.
const album_form_len = 128;

/// The most bytes of an upload's body that the route takes. The router answers 413 past it (RFC
/// 9110 §15.5.14), at the head when the request's Content-Length says so.
const upload_len_max = 1024 * 1024;

/// Requests the router answers at once: one form at a time.
const requests_max = 1;
/// Bytes of the entry's response memory: the copies of the header, and the answer.
const response_buffer_bytes = 256;
/// Bytes of the entry's body memory: every byte of a function route's body, here the form with
/// no file. Bytes past it get 413 (RFC 9110 §15.5.14). The upload's route reads each piece
/// whole, so the upload takes none of this memory.
const request_body_bytes = album_form_len;
/// Bytes of the entry's copy of a request's header. A function route runs once the request's
/// body arrived, so the router keeps a copy of the header for it.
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

/// The server's own state, which each callback gets: the albums whose pairs arrived as the client
/// holds them, the uploads whose every part arrived as the client sent it, the bytes of content
/// that the reader handed on from its own copy of a delimiter, and the uploads whose response
/// went whole.
const App = struct {
    albums: u32 = 0,
    stored: u32 = 0,
    held: usize = 0,
    sent: u32 = 0,
};
var app: App align(@alignOf(App)) = .{};

/// The route table: a function route, which takes the form with no file, and a stream route,
/// which takes the upload, of `upload_len_max` bytes at most. The router answers any other
/// request with 404, 405 or 501 itself.
const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .post, peer.album_path, create_album },
        .{ .post, peer.path, Upload, .{ .request_body_max = upload_len_max } },
    },
};

const Router = server.Router(App, routes, .{ .requests = requests_max, .response_buffer_bytes = response_buffer_bytes, .request_body_bytes = request_body_bytes, .request_header_bytes = request_header_bytes });
var router: Router align(@alignOf(Router)) = undefined;

/// The function route of the form with no file. `request.body` reads the whole body, which the
/// request's entry holds. `read` decodes each name and value into `storage`: "+" is a space, and
/// `%26` is "&".
fn create_album(app_state: *App, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    const content_type = request.headers.find("content-type") orelse return error.NotAForm;
    if (!std.ascii.eqlIgnoreCase(content_type.value, peer.pairs_type)) return error.NotAForm;
    var form: [album_form_len]u8 = undefined;
    const form_len = try request.body.readSliceShort(&form);
    // A read that fills the buffer may have left bytes of the body unread.
    if (form_len == form.len) return error.FormTooLong;
    var pairs: http.QueryParameters = .{};
    var storage: [album_form_len]u8 = undefined;
    try pairs.read(form[0..form_len], &storage);
    const name = pairs.get("name") orelse return error.FieldMissing;
    const public = pairs.get("public") orelse return error.FieldMissing;
    app_state.albums += @intFromBool(std.mem.eql(u8, name, peer.album_name) and std.mem.eql(u8, public, peer.album_public));
    try response.body().writeAll(peer.answer);
    try response.end();
}

/// The part whose content is arriving.
const Field = enum { none, title, note, picture };

/// A value that the route keeps: its bytes and how many of them arrived.
const Value = struct {
    bytes: [value_len_max]u8 = undefined,
    len: usize = 0,

    fn add(value: *Value, bytes: []const u8) !void {
        if (bytes.len > value_len_max - value.len) return error.ValueTooLong;
        @memcpy(value.bytes[value.len..][0..bytes.len], bytes);
        value.len += bytes.len;
    }

    fn slice(value: *const Value) []const u8 {
        return value.bytes[0..value.len];
    }
};

/// The stream route of the form. Its `State` lives in the request's pool entry.
const Upload = struct {
    /// What the route holds for one form: the reader, the part that is arriving, the fields and
    /// the file's name, and how much of the file arrived as the client sent it.
    pub const State = struct {
        reader: http.MultipartReader = undefined,
        field: Field = .none,
        title: Value = .{},
        note: Value = .{},
        picture_name: Value = .{},
        picture_len: usize = 0,
        held: usize = 0,
    };

    /// Runs at the request's head. The request's Content-Type names the form's boundary. A
    /// request with another media type, or with no boundary, is no form.
    pub fn on_request(_: *App, _: *server.RequestContext, state: *State, request: *const server.Request, _: *server.Response) !void {
        const content_type = request.headers.find("content-type") orelse return error.NotAForm;
        const boundary = http.multipart.boundary(content_type.value) orelse return error.NotAForm;
        try state.reader.init(boundary);
    }

    /// Runs at each event of the request's body. It passes each piece to the reader, which reads
    /// every byte of it. Once the body ended, it answers.
    pub fn on_data(_: *App, _: *server.RequestContext, state: *State, body: *server.RequestBodyStream, response: *server.Response) !void {
        // Bounded: each pass takes one piece.
        for (0..pieces_per_event_max) |_| {
            const piece = body.next() orelse break;
            try read_form(state, piece);
        }
        if (!body.ended()) return;
        // A body that ended before its close delimiter was cut.
        try state.reader.finish();
        try response.body().writeAll(peer.answer);
        try response.end();
    }

    /// Runs once the request is over. A `sent` result says the response went whole.
    pub fn on_finished(app_state: *App, _: *server.RequestContext, state: *State, result: server.Result) void {
        app_state.stored += @intFromBool(arrived_whole(state));
        app_state.held += state.held;
        app_state.sent += @intFromBool(result == .sent);
    }
};

/// Passes `piece` to the reader until it read every byte of it. Each call reads the front of
/// the bytes and reports one event.
fn read_form(state: *Upload.State, piece: []const u8) !void {
    var rest = piece;
    // Bounded: a byte of the piece brings two events at most.
    for (0..events_per_byte * (piece.len + 1)) |_| {
        const step = try state.reader.next(rest);
        rest = rest[step.consumed..];
        switch (step.event) {
            // The head's slices are valid until the next call, so the route copies what it keeps.
            .part => |part| state.field = try field_of(state, part),
            .bytes => |bytes| {
                // A step that read no byte hands on bytes that began a delimiter in an earlier
                // piece, and that no boundary followed.
                if (step.consumed == 0) state.held += bytes.len;
                try store(state, bytes);
            },
            .part_end => state.field = .none,
            // The reader read every byte of the piece.
            .more => return,
            // The close delimiter arrived, and the reader ignores each byte after it.
            .end => return,
        }
    }
    return error.FormUnread;
}

/// Which field a part's head names. For the file it keeps the file's name, with the escapes of a
/// browser read back: `%22` is a quote.
fn field_of(state: *Upload.State, part: http.MultipartReader.Part) !Field {
    if (std.mem.eql(u8, part.name, "title")) return .title;
    if (std.mem.eql(u8, part.name, "note")) return .note;
    if (!std.mem.eql(u8, part.name, "picture")) return error.FieldUnknown;
    const filename = part.filename orelse return error.FileExpected;
    const content_type = part.content_type orelse return error.FileExpected;
    if (!std.mem.eql(u8, content_type, peer.picture_type)) return error.FileExpected;
    const name = try http.multipart.unescape(filename, &state.picture_name.bytes);
    state.picture_name.len = name.len;
    return .picture;
}

/// Takes bytes of the content of the part that is arriving. A program writes the file's bytes to
/// its disk here. The example compares them with the bytes the client sent.
fn store(state: *Upload.State, bytes: []const u8) !void {
    switch (state.field) {
        .title => try state.title.add(bytes),
        .note => try state.note.add(bytes),
        .picture => {
            if (bytes.len > peer.picture.len - state.picture_len) return error.FileWrong;
            if (!std.mem.eql(u8, bytes, peer.picture[state.picture_len..][0..bytes.len])) return error.FileWrong;
            state.picture_len += bytes.len;
        },
        .none => return error.FormUnread,
    }
}

/// Whether each part arrived as the client sent it.
fn arrived_whole(state: *const Upload.State) bool {
    return std.mem.eql(u8, state.title.slice(), peer.title) and
        std.mem.eql(u8, state.note.slice(), peer.note) and
        std.mem.eql(u8, state.picture_name.slice(), peer.picture_name) and
        state.picture_len == peer.picture.len;
}

/// Chooses the status after a route's error, before the head went out: a body that is no form,
/// or a form the reader refuses, is the client's error (RFC 9110 §15.5.1).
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
/// response went whole, and the connection ended. Each block of the file ends as a delimiter
/// begins, so the reader handed those bytes on from its own copy once the next piece came.
fn check() Error!void {
    const held = peer.picture.len / peer.block_len * peer.block_end.len;
    if (peer.check() and app.albums == 1 and app.stored == 1 and app.held == held and app.sent == 1 and ended == 1) {
        std.debug.print("server_form: the pairs, both fields and the file arrived as the client sent them\n", .{});
        return;
    }
    std.debug.print("server_form: albums {d}, stored {d}, held {d}, sent {d}, ended {d}\n", .{ app.albums, app.stored, app.held, app.sent, ended });
    return error.ExchangeWrong;
}
