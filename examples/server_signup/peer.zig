//! The client of `server_signup.zig`: it posts the forms a browser posts to the sign-up service,
//! one after another, and checks each answer. This file is not an example by itself.
//!
//! The client is one `client.ConnectionPool(.{ .quic = false })`, which speaks h2 in cleartext
//! with prior knowledge (decision 117). Each form goes as one whole body, as a browser writes it:
//! `name=value` pairs, or `multipart/form-data` parts under a boundary (RFC 7578).
//!
//! The posts go in this order, and the service must answer each as `posts` says:
//! 1. Ada signs up with pairs, and ticks the newsletter's box. She gets 303 to `/accounts/0`.
//! 2. Grace signs up with parts, a display name and the "pro" plan. She gets 303 to
//!    `/accounts/1`.
//! 3. Ada's address again, in capitals, gets 409.
//! 4. An address with no domain gets 422, with the field and what it needs.
//! 5. A form with no password gets 400 from the router, with no call of the route.
//! 6. Ada's avatar of 40 KiB gets 201, with the SHA-256 of the bytes the client sent. The bytes
//!    go in several h2 DATA frames, so the route's `on_file` gets them in several pieces.
//! 7. An avatar for an account that does not exist gets 404 at the head.
//! 8. An avatar file that is no image gets 415.
const std = @import("std");
const colibri = @import("colibri");
const client = colibri.client;
const http = colibri.http;
const link_module = @import("harness").link;

const Link = link_module.Link;
const Sha256 = std.crypto.hash.sha2.Sha256;

const pairs_type = "application/x-www-form-urlencoded";
/// The boundary of each multipart body. A browser draws one at random for each form.
const boundary = "colibri-form-5c8e1f30";
const parts_type = "multipart/form-data; boundary=" ++ boundary;

/// The avatar's bytes: a PNG's signature, then bytes that stand for the picture. The service
/// checks the part's type and not the bytes, so they need not be a whole picture.
pub const avatar = avatar_bytes();
const avatar_len = 40 * 1024;
const png_signature = "\x89PNG\r\n\x1a\n";

/// What the service must answer: no body to check, a body, a Location, or the JSON of the
/// avatar's SHA-256.
const Answer = union(enum) {
    none,
    body: []const u8,
    location: []const u8,
    avatar_digest,
};

/// One form the client posts, and the answer it must get.
const Post = struct {
    path: []const u8,
    content_type: []const u8,
    body: []const u8,
    status: http.Status,
    answer: Answer = .none,
};

const posts = [_]Post{
    .{ .path = "/signup", .content_type = pairs_type, .body = "email=ada%40example.com&password=correct+horse+battery&newsletter=on", .status = .see_other, .answer = .{ .location = "/accounts/0" } },
    .{ .path = "/signup", .content_type = parts_type, .body = grace_form, .status = .see_other, .answer = .{ .location = "/accounts/1" } },
    .{ .path = "/signup", .content_type = pairs_type, .body = "email=ADA%40example.com&password=another+long+one", .status = .conflict, .answer = .{ .body = "email: an account holds this address already\n" } },
    .{ .path = "/signup", .content_type = pairs_type, .body = "email=bob&password=correct+horse+battery", .status = .unprocessable_content, .answer = .{ .body = "email: write an address such as ada@example.com\n" } },
    .{ .path = "/signup", .content_type = pairs_type, .body = "email=bob%40example.com", .status = .bad_request },
    .{ .path = "/accounts/0/avatar", .content_type = parts_type, .body = avatar_form, .status = .created, .answer = .avatar_digest },
    .{ .path = "/accounts/7/avatar", .content_type = parts_type, .body = avatar_form, .status = .not_found },
    .{ .path = "/accounts/1/avatar", .content_type = parts_type, .body = page_form, .status = .unsupported_media_type },
};

/// Grace's sign-up, as parts.
const grace_form = field("email", "grace@example.com") ++ field("password", "COBOL-1959-flow") ++
    field("display_name", "Grace Hopper") ++ field("plan", "pro") ++ close_delimiter;
/// The avatar's upload: its text, and the image as a file part.
pub const alt = "Ada at her desk";
const avatar_form = field("alt", alt) ++ file("avatar", "ada.png", "image/png", &avatar) ++ close_delimiter;
/// An upload whose file is a page, not an image.
const page_form = field("alt", "My page") ++ file("avatar", "page.html", "text/html", "<p>Hello</p>") ++ close_delimiter;

/// RFC 7578 §4.2: each part names its field in a Content-Disposition of `form-data`.
fn field(comptime name: []const u8, comptime value: []const u8) []const u8 {
    return "--" ++ boundary ++ "\r\nContent-Disposition: form-data; name=\"" ++ name ++ "\"\r\n\r\n" ++ value ++ "\r\n";
}

/// RFC 7578 §4.2 and §4.4: a file part names its file and its type.
fn file(comptime name: []const u8, comptime filename: []const u8, comptime content_type: []const u8, comptime content: []const u8) []const u8 {
    return "--" ++ boundary ++ "\r\nContent-Disposition: form-data; name=\"" ++ name ++ "\"; filename=\"" ++ filename ++
        "\"\r\nContent-Type: " ++ content_type ++ "\r\n\r\n" ++ content ++ "\r\n";
}

/// RFC 2046 §5.1.1: the delimiter with two hyphens after it ends the body.
const close_delimiter = "--" ++ boundary ++ "--\r\n";

/// The origin, and its port: 80 for "http" (RFC 9110 §4.2.1).
const origin = "localhost";
const server_port = 80;
const server_host = [_]u8{ 192, 0, 2, 1 };
const server_addresses = [_]client.Address{.init(&server_host, 0)};

/// The bytes of the response's body and of its headers that the client holds.
const answer_len_max = 128;
const section_len = 256;

/// Calls of `send_stream` for one `send`, at most: one turn's frames fit in one output.
const send_stream_calls_max = 64;

pub const Error = error{
    /// What arrived is not what the service must send.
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

/// The post in flight: its request, its one header, and where its answer goes.
var headers: [1]client.Header align(@alignOf(client.Header)) = undefined;
var request: client.Request align(@alignOf(client.Request)) = undefined;
var answer_buffer: [answer_len_max]u8 = undefined;
var header_buffer: [section_len]u8 = undefined;
var response: client.Response align(@alignOf(client.Response)) = .{
    .body = &answer_buffer,
    .headers = .{ .buffer = &header_buffer },
};
var request_id: client.RequestId align(@alignOf(client.RequestId)) = @enumFromInt(0);
/// The posts the service answered as `posts` says.
var answered: usize = 0;

/// The answer the avatar's upload must get, which `init` writes from the avatar's SHA-256.
var avatar_answer_buffer: [answer_len_max]u8 = undefined;
var avatar_answer: []const u8 = "";

/// The connection of the socket, once the pool opened it.
var socket: ?client.ConnectionHandle align(@alignOf(client.ConnectionHandle)) = null;
var socket_closed: bool = false;
var pool_closed: bool = false;

/// Starts the pool on the stream link the example holds, and posts the first form. The server's
/// listener accepted the socket the link stands for.
pub fn init(stream: *Link) !void {
    link = stream;
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(&avatar, &digest, .{});
    avatar_answer = try std.fmt.bufPrint(&avatar_answer_buffer, "{{\"sha256\":\"{s}\",\"bytes\":{d}}}\n", .{ std.fmt.bytesToHex(digest, .lower), avatar.len });
    config = .{ .authority = origin, .protocols = .{ .h11 = false, .h3 = false }, .cpu_features = .detect() };
    const known: client.Destination = .{ .addresses = &server_addresses, .port = server_port };
    try pool.init(&pool_memory, &config, &known, null);
    try post_next();
}

/// Posts the next form of `posts`, whole. An exchange that is over gives its response's memory to
/// the next one.
fn post_next() !void {
    const next = posts[answered];
    headers[0] = .{ .name = "content-type", .value = next.content_type };
    request = .{ .method = "POST", .path = next.path, .headers = &headers, .body = next.body };
    response = .{ .body = &answer_buffer, .headers = .{ .buffer = &header_buffer } };
    request_id = try pool.request(&request, &response);
}

/// One turn of the client: pass the pool what the socket read, until it consumes nothing and
/// reports nothing. With no socket it passes `.none`, which returns the events the pool has to
/// report.
pub fn turn() !void {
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
        .finished => |ended| try on_finished(ended),
        // Each body goes whole, and each answer arrives whole with `finished`.
        .body_taken, .headers, .body => {},
        // A pool in cleartext gets no ticket.
        .ticket => return error.ExchangeWrong,
        .closed => pool_closed = true,
    }
}

/// A post ended: the service must answer it as `posts` says. The next post goes then, and the
/// pool shuts down after the last.
fn on_finished(ended: client.Finished) !void {
    const expected = posts[answered];
    if (ended.id != request_id or !answered_as(ended.response, expected)) {
        std.debug.print("server_signup_peer: POST {s} got {d}\n", .{ expected.path, @intFromEnum(ended.response.status) });
        return error.ExchangeWrong;
    }
    answered += 1;
    if (answered < posts.len) return post_next();
    pool.shutdown();
}

fn answered_as(got: *const client.Response, expected: Post) bool {
    if (got.result != .response or got.status != expected.status) return false;
    return switch (expected.answer) {
        .none => true,
        .body => |body| std.mem.eql(u8, got.body_received(), body),
        .location => |location| std.mem.eql(u8, got.headers.get("location") orelse "", location),
        .avatar_digest => std.mem.eql(u8, got.body_received(), avatar_answer),
    };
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

/// Whether the service answered every post as `posts` says.
pub fn check() bool {
    if (answered == posts.len) return true;
    std.debug.print("server_signup_peer: {d} of {d} posts answered\n", .{ answered, posts.len });
    return false;
}

/// The avatar's bytes, at comptime: the PNG signature, then bytes that count up.
fn avatar_bytes() [avatar_len]u8 {
    const branches_per_byte = 4;
    @setEvalBranchQuota(avatar_len * branches_per_byte);
    var bytes: [avatar_len]u8 = undefined;
    @memcpy(bytes[0..png_signature.len], png_signature);
    for (bytes[png_signature.len..], png_signature.len..) |*byte, index| byte.* = @truncate(index);
    return bytes;
}
