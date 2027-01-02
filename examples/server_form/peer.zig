//! The client of `server_form.zig`: it posts two forms. This file is not an example by itself,
//! but it shows the client's form calls, and `docs/usage.md` quotes them from here.
//!
//! The client is one `client.ConnectionPool(.{ .quic = false })`, which speaks h2 in cleartext with
//! prior knowledge (decision 117).
//!
//! The first form has no file. `http.QueryParameters.write` writes its two pairs as a body of
//! `application/x-www-form-urlencoded`, which goes whole.
//!
//! The second form is one `multipart/form-data` body (RFC 7578) of three parts: two fields and a
//! file. `http.MultipartWriter` writes each part's delimiter and head into `head`, and the close
//! delimiter. The pool sends each field's value and the file from where the program holds them,
//! so no content is copied into the body (decision 177).
//!
//! The request body is streamed (decision 153), and the pool holds one piece of it at a time. So
//! the client hands one piece a turn, once the pool took the piece before: each part's head, the
//! part's content a block at a time, and the close delimiter. `body_len` adds them up before the
//! first one goes, so the request states its Content-Length.
//!
//! The file's name holds two quotes. The writer escapes each as `%22`, as a browser does, and
//! the server's route reads them back with `http.multipart.unescape`. Each block of the file
//! ends with a CRLF and two hyphens, as a delimiter begins. So the server's reader leaves those
//! bytes unread until the next block shows that no boundary follows them.
const std = @import("std");
const colibri = @import("colibri");
const client = colibri.client;
const http = colibri.http;
const link_module = @import("harness").link;

const Link = link_module.Link;

/// The path that takes the form with no file, and the form's two values. The album's name holds
/// a space and an "&", which the writer encodes.
pub const album_path = "/albums";
pub const album_name = "Summer 2026 & more";
pub const album_public = "yes";
pub const pairs_type = "application/x-www-form-urlencoded";

/// The path that takes the form with the file.
pub const path = "/pictures";

/// The form's two fields and its file. The note holds a line break, and the file's name holds
/// two quotes.
pub const title = "Holiday pictures";
pub const note = "Taken at the beach.\r\nThe second line.";
pub const picture_name = "beach \"day one\".jpg";
pub const picture_type = "image/jpeg";
pub const picture = picture_bytes();

/// The bytes of the file, and of the blocks that the client hands the pool: a program reads its
/// file a block at a time, and holds no more of it. A field's value goes in one block.
const picture_len = 3000;
pub const block_len = 1000;
/// The last bytes of each block of the file: what a delimiter begins with.
pub const block_end = "\r\n--";

/// What the server answers once it stored a form.
pub const answer = "stored\n";

/// The pairs of the form with no file, as the program holds them: not encoded.
const album_pairs = [_]http.QueryParameters.Pair{
    .{ .name = "name", .value = album_name },
    .{ .name = "public", .value = album_public },
};
/// The bytes of the encoded pairs, at most: a byte may take three.
const album_body_len_max = 128;

/// The 16 bytes the boundary is made of. A program draws them from its random source for each
/// request. The example names them, so that every run sends the same bytes.
const boundary_random = [http.multipart.boundary_random_len]u8{ 0x3b, 0x9e, 0x51, 0xc0, 0x7a, 0x12, 0xe4, 0x88, 0x06, 0xbd, 0x2f, 0x93, 0x44, 0xd7, 0x6a, 0xf1 };

/// The form's parts, in the order they go. A part with no file name is a field. `content_len`
/// is the bytes that the program sends after the part's head.
const parts = [_]http.MultipartWriter.Part{
    .{ .name = "title", .content_len = title.len },
    .{ .name = "note", .content_len = note.len },
    .{ .name = "picture", .filename = picture_name, .content_type = picture_type, .content_len = picture.len },
};
/// The content of each part, where the program holds it.
const contents = [parts.len][]const u8{ title, note, &picture };

comptime {
    // Each content goes in whole blocks or in one block, and none is empty.
    for (contents) |content| std.debug.assert(content.len > 0);
    std.debug.assert(picture_len % block_len == 0 and block_len > block_end.len);
}

/// The origin, and its port: 80 for "http" (RFC 9110 §4.2.1).
const origin = "localhost";
const server_port = 80;
const server_host = [_]u8{ 192, 0, 2, 1 };
const server_addresses = [_]client.Address{.init(&server_host, 0)};

/// The bytes of the response's body and of its headers that the client holds.
const answer_len_max = 64;
const section_len = 256;
/// The bytes of one part's delimiter and head, at most, and of the request's Content-Type.
const head_len_max = 256;
const content_type_len_max = 128;

/// Calls of `send_stream` for one `send`, at most: one turn's frames fit in one output.
const send_stream_calls_max = 4;

pub const Error = error{
    /// What arrived is not what the server must send.
    ExchangeWrong,
};

const ConnectionPool = client.ConnectionPool(.{ .quic = false });
var pool: ConnectionPool align(@alignOf(ConnectionPool)) = undefined;
var pool_memory: [ConnectionPool.memory_bytes(.{})]u8 align(ConnectionPool.memory_alignment) = undefined;
var config: client.Config align(@alignOf(client.Config)) = undefined;

var link: *Link = undefined;
/// What `send_stream` writes, which the link then sends.
var output: [client.constants.limits.stream_output_len_min]u8 = undefined;

/// Calls of `receive` for one read of the socket, at most. Each call takes one byte or more of
/// the link's queue, or reports an event and takes no byte, or ends the loop.
const receive_calls_max = (link_module.queue_len_max + 1) * (ConnectionPool.receive_events_without_input_max(.{}) + 1);

/// The writer of the form's body, and where it writes each head and the request's Content-Type.
/// The pool reads `head` until the piece's `body_taken`, so the next head is written only then.
var form: http.MultipartWriter align(@alignOf(http.MultipartWriter)) = undefined;
var head: [head_len_max]u8 = undefined;
var content_type: [content_type_len_max]u8 = undefined;

/// The request of the form with no file, and where its body is written.
var album_body: [album_body_len_max]u8 = undefined;
var album: client.Request align(@alignOf(client.Request)) = undefined;
var album_id: client.RequestId align(@alignOf(client.RequestId)) = @enumFromInt(0);
var album_stored: bool = false;

/// The request of the form with the file, whose header names the form's boundary and whose body
/// goes in pieces.
var headers: [1]client.Header align(@alignOf(client.Header)) = undefined;
var post: client.Request align(@alignOf(client.Request)) = undefined;
var answer_buffer: [answer_len_max]u8 = undefined;
var header_buffer: [section_len]u8 = undefined;
var response: client.Response align(@alignOf(client.Response)) = .{
    .body = &answer_buffer,
    .headers = .{ .buffer = &header_buffer },
};
var post_id: client.RequestId align(@alignOf(client.RequestId)) = @enumFromInt(0);

/// The connection of the socket, once the pool opened it.
var socket: ?client.ConnectionHandle align(@alignOf(client.ConnectionHandle)) = null;

/// Where the body stands: the part whose pieces go next, whether its head went, and the bytes
/// of its content that went. After the last part, the close delimiter goes, and the body is over.
var part: usize = 0;
var head_handed: bool = false;
var content_handed: usize = 0;
var body_over: bool = false;

/// What the client saw: the pieces it handed and the pool took, and whether the post finished,
/// the socket closed and the shut-down pool is over.
var handed: usize = 0;
var taken: usize = 0;
var finished: bool = false;
var socket_closed: bool = false;
var pool_closed: bool = false;

/// Starts the pool on the stream link the example holds, and posts the form with no file. The
/// server's listener accepted the socket the link stands for.
pub fn init(stream: *Link) !void {
    link = stream;
    config = .{ .authority = origin, .protocols = .{ .h11 = false, .h3 = false }, .cpu_features = .detect() };
    const known: client.Destination = .{ .addresses = &server_addresses, .port = server_port };
    try pool.init(&pool_memory, &config, &known, null);
    try post_album();
}

/// Requests the POST of the form with no file. `write` encodes each name and value: a space
/// goes as "+", and the "&" of the album's name as `%26`. The body goes whole.
fn post_album() !void {
    album = .{
        .method = "POST",
        .path = album_path,
        .headers = &.{.{ .name = "content-type", .value = pairs_type }},
        .body = try http.QueryParameters.write(&album_body, &album_pairs),
    };
    album_id = try pool.request(&album, &response);
}

/// Requests the POST of the form with the file. The boundary is 32 characters that the
/// program's random bytes name, and the request's Content-Type carries it. The body's length is
/// known before a byte of it is written, so the request states it.
fn post_form() !void {
    const boundary = http.multipart.boundary_from(&boundary_random);
    form = try http.MultipartWriter.init(&boundary);
    headers[0] = .{ .name = "content-type", .value = try form.content_type(&content_type) };
    post = .{
        .method = "POST",
        .path = path,
        .headers = &headers,
        .streamed = .{ .request = true, .request_len = form.body_len(&parts) },
    };
    post_id = try pool.request(&post, &response);
}

/// Hands the pool the next piece of the body, once it took the piece before. The pool copies no
/// piece: it sends each from where the program holds it, until the piece's `body_taken`.
fn hand_next() !void {
    if (!album_stored or body_over or taken < handed) return;
    const piece = try next_piece();
    try pool.write_body(post_id, piece, if (body_over) .last else .more);
    handed += 1;
}

/// The next piece of the body: a part's delimiter and head, which the writer writes into `head`,
/// then the part's content a block at a time, and after the last part the close delimiter.
fn next_piece() ![]const u8 {
    if (part == parts.len) {
        body_over = true;
        return form.finish(&head);
    }
    if (!head_handed) {
        head_handed = true;
        return form.part(&head, parts[part]);
    }
    const content = contents[part];
    const block = content[content_handed..][0..@min(block_len, content.len - content_handed)];
    content_handed += block.len;
    if (content_handed == content.len) {
        part += 1;
        head_handed = false;
        content_handed = 0;
    }
    return block;
}

/// One turn of the client: hand the next piece of the body, then pass the pool what the socket
/// read, until it consumes nothing and reports nothing. With no socket it passes `.none`, which
/// returns the events the pool has to report.
pub fn turn() !void {
    try hand_next();
    const input = try link.receive(.client);
    const now_ns = link.now_ns(.client);
    var consumed: usize = 0;
    for (0..receive_calls_max) |_| {
        const held = input[consumed..];
        const read: client.Input = if (socket != null and held.len > 0) .{ .stream = .{ .connection = socket.?, .bytes = held } } else .none;
        const result = pool.receive(read, now_ns);
        consumed += result.consumed;
        const event = result.event orelse {
            if (result.consumed == 0) break;
            continue;
        };
        try report(event, now_ns);
        // A closed socket reads nothing more.
        if (event == .close) consumed = input.len;
    }
    link.consume(.client, consumed);
    // A server that sent nothing for the read timeout loses its connection. The next turn reports it.
    pool.on_instant(now_ns);
}

/// Acts on one event of the pool.
fn report(event: client.Event, now_ns: u64) !void {
    switch (event) {
        .open => |open| try open_socket(open),
        .send => |connection| try send_bytes(connection, now_ns),
        .close => |connection| close_socket(connection),
        .connected => |connected| if (connected.protocol != .h2) return error.ExchangeWrong,
        // The connection reads the piece no more, so `head` may hold the next part's head. The
        // next piece goes at the next turn.
        .body_taken => |id| {
            if (id != post_id) return error.ExchangeWrong;
            taken += 1;
        },
        .finished => |ended| try on_finished(ended),
        // The response's body is not streamed, so it arrives whole with `finished`.
        .headers, .body => {},
        // A pool in cleartext gets no ticket.
        .ticket => return error.ExchangeWrong,
        .closed => pool_closed = true,
    }
}

/// A post ended: the server must answer that it stored the form. The form with the file goes
/// after the one with none, and the pool shuts down after both.
fn on_finished(ended: client.Finished) !void {
    if (ended.response.result != .response or ended.response.status != .ok) return error.ExchangeWrong;
    if (!std.mem.eql(u8, ended.response.body_received(), answer)) return error.ExchangeWrong;
    if (ended.id == album_id and !album_stored) {
        album_stored = true;
        // The exchange is over, so its response's memory takes the next one.
        response = .{ .body = &answer_buffer, .headers = .{ .buffer = &header_buffer } };
        return post_form();
    }
    finished = true;
    pool.shutdown();
}

/// Starts the connection an `open` event named. The link stands where the socket would be, and is
/// connected from the start.
fn open_socket(open: client.Open) !void {
    if (socket != null) return error.ExchangeWrong;
    socket = open.connection;
    pool.start_tcp(open.connection, 0, null) catch return error.ExchangeWrong;
}

fn send_bytes(connection: client.ConnectionHandle, now_ns: u64) !void {
    for (0..send_stream_calls_max) |_| {
        const written = pool.send_stream(connection, &output, now_ns);
        try link.send(.client, output[0..written]);
        if (written < output.len) return;
    }
    return error.ExchangeWrong;
}

/// Closes the socket. The server receives the close at its next turn.
fn close_socket(connection: client.ConnectionHandle) void {
    std.debug.assert(std.meta.eql(socket, connection));
    socket = null;
    socket_closed = true;
}

/// Whether the client closed its socket.
pub fn closed() bool {
    return socket_closed;
}

/// Whether the shut-down pool is over.
pub fn over() bool {
    return pool_closed;
}

/// The soonest instant the pool wants `on_instant` at, or null.
pub fn deadline_ns() ?u64 {
    return pool.deadline_ns();
}

/// Whether the pool took every piece and the server answered that it stored each form.
pub fn check() bool {
    if (album_stored and finished and body_over and taken == handed) return true;
    std.debug.print("server_form_peer: finished {}, taken {d} of {d} pieces\n", .{ finished, taken, handed });
    return false;
}

/// The file's bytes, at comptime: each byte counts up, and each block ends with `block_end`.
fn picture_bytes() [picture_len]u8 {
    const branches_per_byte = 4;
    @setEvalBranchQuota(picture_len * branches_per_byte);
    const body_len = block_len - block_end.len;
    var bytes: [picture_len]u8 = undefined;
    for (&bytes, 0..) |*byte, index| {
        const in_block = index % block_len;
        byte.* = if (in_block < body_len) @truncate(index) else block_end[in_block - body_len];
    }
    return bytes;
}
