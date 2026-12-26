//! The peer of the h11 hostile check (`h11_hostile_check.zig`): at each step it writes one unit
//! of bytes, which the program then gives the connection in pieces of any length. A unit is one
//! message, several messages, bytes that are no message, or nothing and the close of the
//! transport.
//!
//! A server's peer writes requests (RFC 9112 §3), and a client's peer writes responses (§4) to
//! the requests the program wrote, the oldest first (§9.2). Most values are an honest peer's.
//! One in `hostile_one_in` is false: a start line of another shape, a line end that is no CRLF,
//! no Host or two, a field line that is none, a head past a limit, a response that no request
//! asked for, and the false values of a body (`h11_hostile_peer_body.zig`). A seed of the
//! `honest` shape sends none of them.
const std = @import("std");
const sim = @import("sim");
const h11_hostile_world = @import("h11_hostile_world.zig");
const h11_hostile_peer_body = @import("h11_hostile_peer_body.zig");

const limits = sim.constants.h11_hostile;
const World = h11_hostile_world.World;
const Violation = h11_hostile_world.Violation;

/// What the peer does at one step.
pub const Kind = enum(u8) {
    /// One message.
    message,
    /// Several messages in one piece: pipelined requests (RFC 9112 §9.3.2), or responses.
    burst,
    /// Bytes that are no whole message.
    fragment,
    /// The close of the transport (RFC 9112 §8).
    close,
};

/// A start line, and what an honest message under it is.
const Start = struct {
    line: []const u8,
    /// The Host of a request with this target (RFC 9112 §3.2).
    host: []const u8 = "a.example",
    /// A CONNECT request, which has no content (RFC 9110 §9.3.6).
    connect: bool = false,
    http10: bool = false,
    /// A 204 or a 304, which has no body (RFC 9112 §6.3 rule 1). A 304 may declare a length.
    bodiless: bool = false,
    declares: bool = false,
    /// A 2xx, which opens a tunnel in answer to CONNECT (RFC 9112 §6.3 rule 2).
    successful: bool = false,
};

/// A field line or two, and whether they carry the close option (RFC 9110 §7.6.1).
const Extra = struct {
    text: []const u8,
    close: bool = false,
};

/// The false value of a head, or none.
const HeadFalse = enum(u8) {
    none,
    /// A start line of a shape RFC 9112 §3 or §4 does not have.
    start_line,
    /// A start line one byte past `start_line_len_max`.
    start_long,
    /// A line end that is no CRLF (RFC 9112 §2.2).
    line_end,
    /// No Host, two, or one that is no host (RFC 9112 §3.2).
    host_missing,
    host_twice,
    host_false,
    /// A field line that is none (RFC 9112 §5).
    field_false,
    /// More lines than `field_count_max`, a value past `field_value_len_max`, and a head with no
    /// end past the longest head.
    lines_many,
    value_long,
    head_long,
};

const request_lines = [_]Start{
    .{ .line = "GET / HTTP/1.1" },
    .{ .line = "GET /a/b?c=d HTTP/1.1" },
    .{ .line = "HEAD / HTTP/1.1" },
    .{ .line = "POST /form HTTP/1.1" },
    .{ .line = "PUT /x HTTP/1.1" },
    .{ .line = "DELETE /x HTTP/1.1" },
    .{ .line = "OPTIONS * HTTP/1.1" },
    .{ .line = "GET http://a.example/x HTTP/1.1" },
    .{ .line = "GET / HTTP/1.0", .http10 = true },
    .{ .line = "CONNECT a.example:443 HTTP/1.1", .host = "a.example:443", .connect = true },
};

const request_lines_false = [_][]const u8{
    "GET /",
    "GET  / HTTP/1.1",
    " GET / HTTP/1.1",
    "G@T / HTTP/1.1",
    "GET / HTTP/2.0",
    "GET / HTTP/1.x",
    "GET / http/1.1",
    "GET / HTTP/1.1 ",
    "GET /a b HTTP/1.1",
    "GET\t/ HTTP/1.1",
    "GET a.example:443 HTTP/1.1",
    "GET * HTTP/1.1",
    "CONNECT / HTTP/1.1",
    "GET http://b.example/ HTTP/1.1",
    "GET / HTTP/11.1",
    "",
};

const status_lines = [_]Start{
    .{ .line = "HTTP/1.1 200 OK", .successful = true },
    .{ .line = "HTTP/1.1 200 ", .successful = true },
    .{ .line = "HTTP/1.1 404 Not Found" },
    .{ .line = "HTTP/1.1 500 Internal Server Error" },
    .{ .line = "HTTP/1.1 599 Unassigned" },
    .{ .line = "HTTP/1.1 204 No Content", .bodiless = true, .successful = true },
    .{ .line = "HTTP/1.1 304 Not Modified", .bodiless = true, .declares = true },
    .{ .line = "HTTP/1.0 200 OK", .http10 = true, .successful = true },
};

const status_lines_false = [_][]const u8{
    "HTTP/1.1 99 Low",
    "HTTP/1.1 600 High",
    "HTTP/1.1 1000 Four",
    "HTTP/1.1 20 Two",
    "HTTP/1.1 2xx Digits",
    "HTTP/1.1  200 OK",
    "HTTP/1.1 200",
    "HTTP/1.1 200OK",
    "HTTP/2.0 200 OK",
    "http/1.1 200 OK",
    "HTTP/1.1 101 Switching Protocols",
    "200 OK",
    "GET / HTTP/1.1",
    "",
};

/// Interim responses an honest server sends before a final one (RFC 9110 §15.2). It sends no
/// 101 to a request that carried no Upgrade (§15.2.2): `switch_protocols` writes the 101 that
/// answers a websocket upgrade.
const interim_heads = [_][]const u8{
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 102 Processing\r\n\r\n",
    "HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n",
};

const request_extras = [_]Extra{
    .{ .text = "Accept: */*\r\n" },
    .{ .text = "Connection: keep-alive\r\n" },
    .{ .text = "Connection: close\r\n", .close = true },
    .{ .text = "connection: x, Close\r\n", .close = true },
    .{ .text = "Expect: 100-continue\r\n" },
    .{ .text = "Upgrade: websocket\r\nConnection: upgrade\r\n" },
    .{ .text = "X-Empty:\r\n" },
    .{ .text = "Cookie: a=b; c=d\r\n" },
    .{ .text = "TE: trailers\r\nConnection: TE\r\n" },
};

const response_extras = [_]Extra{
    .{ .text = "Server: x\r\n" },
    .{ .text = "Connection: keep-alive\r\n" },
    .{ .text = "Connection: close\r\n", .close = true },
    .{ .text = "Date: Thu, 10 Dec 2026 00:00:00 GMT\r\n" },
    // RFC 9112 §5.2: a client reads a folded value as one value.
    .{ .text = "X-Fold: a\r\n b\r\n" },
    .{ .text = "X-Empty:\r\n" },
    .{ .text = "Upgrade: h2c\r\n" },
    .{ .text = "Upgrade: websocket\r\nConnection: Upgrade\r\n" },
};

/// The field lines of a 101 that names the websocket upgrade (RFC 6455 §4.2.2), and lines of a
/// 101 that does not, or that declares a length (RFC 9110 §8.6).
const switch_lines = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
const switch_lines_false = [_][]const u8{
    "",
    "Upgrade: websocket\r\n",
    "Connection: Upgrade\r\n",
    "Upgrade: h2c\r\nConnection: Upgrade\r\n",
    "Upgrade: websocket, h2c\r\nConnection: Upgrade\r\n",
    "Upgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 5\r\n",
};

const hosts_false = [_][]const u8{ "Host: a b\r\n", "Host : a.example\r\n", "Host: b.example:x\r\n", "Host:\r\n" };

const fields_false = [_][]const u8{
    "No colon\r\n",
    ": no name\r\n",
    " X: starts with a space\r\n",
    "X : a\r\n",
    "X: a\x00b\r\n",
    "X\x01: a\r\n",
    "X: a\r\n b\r\n",
    "X: a\rb\r\n",
};

const line_ends_false = [_][]const u8{ "\n", "\r", "\r\r\n", "\n\r" };

/// Bytes that are no whole message: line ends, a chunk and a last chunk with no head, an interim
/// response, text, and bytes no line holds.
const fragments = [_][]const u8{
    "\r\n",
    "\r\n\r\n",
    "\r",
    "\n",
    "0\r\n\r\n",
    "5\r\nhello\r\n",
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
    "tunnel bytes",
    "\x00\xff\x80\x7f",
    " ",
};

/// One false response in this many, at a peer with no request to answer, is sent all the same
/// (RFC 9112 §9.2). The others wait, so a client's connection lives to read a response's values.
const unrequested_one_in: u64 = 8;

/// One response in this many follows interim responses, and one run of those in this many is a
/// flood (RFC 9110 §15.2).
const interim_one_in: u64 = 4;
const interim_flood_one_in: u64 = 8;
const interims_max: u64 = 2;

/// Takes one step of the peer and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = draw_kind(world);
    switch (kind) {
        .message => unit(world, 1),
        .burst => unit(world, draw_repeats(world)),
        .fragment => {
            world.unit_begin();
            fragment(world);
            world.unit_end();
        },
        .close => world.close_transport(),
    }
    return kind;
}

fn draw_kind(world: *World) Kind {
    if (world.one_in(limits.ending_one_in)) return .close;
    if (world.one_in(limits.fragment_one_in)) return .fragment;
    if (world.one_in(limits.burst_one_in)) return .burst;
    return .message;
}

fn draw_repeats(world: *World) u64 {
    if (world.one_in(limits.burst_long_one_in)) return limits.burst_long;
    return world.random.between(1 + 1, limits.burst_short_max);
}

/// Writes `repeats` messages as one unit, which has space whole or is not written.
fn unit(world: *World, repeats: u64) void {
    world.unit_begin();
    for (0..repeats) |_| message(world);
    world.unit_end();
}

fn message(world: *World) void {
    switch (world.peer_mode) {
        .messages => {},
        .free => return world.append(world.pick([]const u8, &fragments)),
        // An honest peer sends nothing more. Another does once in `hostile_one_in`.
        .silent => if (!world.hostile()) return,
    }
    if (world.plan.role == .server) request(world) else response(world);
}

/// Bytes that are no whole message. An honest peer sends them only where the subject reads no
/// message.
fn fragment(world: *World) void {
    const free = world.peer_mode == .free;
    const drawn = world.coin();
    if (!free and (world.plan.shape == .honest or !drawn)) return;
    if (world.one_in(limits.hostile_one_in)) return world.append_fill('a', world.pick(usize, &limits.fill_lens));
    world.append(world.pick([]const u8, &fragments));
}

fn head_false(world: *World) HeadFalse {
    if (!world.hostile()) return .none;
    const values = comptime std.enums.values(HeadFalse);
    return world.pick(HeadFalse, values[1..]);
}

/// A request (RFC 9112 §3): its line, a Host, field lines, and its body.
fn request(world: *World) void {
    const start = world.pick(Start, &request_lines);
    const false_value = head_false(world);
    start_line(world, start, false_value, "GET /", &request_lines_false);
    host_line(world, start, false_value);
    const close = extra_lines(world, &request_extras, false_value);
    if (false_value == .head_long) return;
    const body = h11_hostile_peer_body.draw(world, .{ .bodiless = start.connect, .http10 = start.http10 });
    h11_hostile_peer_body.lines(world, body);
    world.append("\r\n");
    h11_hostile_peer_body.bytes(world, body);
    // RFC 9112 §9.6 and RFC 9110 §9.3.6: the server reads no request after one that closes the
    // connection, and none after a CONNECT.
    if (start.connect or start.http10 or close) world.peer_mode = .free;
}

/// A response (RFC 9112 §4) to the oldest request the peer has not answered, after interim
/// responses at some draws. With no such request, an honest peer sends none (§9.2).
fn response(world: *World) void {
    var asked: h11_hostile_world.Asked = .other;
    if (world.asked_len > 0) {
        asked = world.asked_oldest();
        world.asked_pop();
    } else if (!world.hostile() or !world.one_in(unrequested_one_in)) return;
    interims(world);
    // RFC 6455 §4.2.2: a server answers a request that asked the websocket upgrade with a 101 that
    // names it, at one draw in two here. At the others it answers as it answers a GET.
    if (asked == .websocket and world.coin()) return switch_protocols(world);
    const start = world.pick(Start, &status_lines);
    const false_value = head_false(world);
    start_line(world, start, false_value, "HTTP/1.1 200 ", &status_lines_false);
    const close = extra_lines(world, &response_extras, false_value);
    if (false_value == .head_long) return;
    const tunnel = asked == .connect and start.successful;
    const body = h11_hostile_peer_body.draw(world, .{
        .response = true,
        .bodiless = tunnel or asked == .head or start.bodiless,
        .declares = !tunnel and (asked == .head or start.declares),
        .http10 = start.http10,
    });
    h11_hostile_peer_body.lines(world, body);
    world.append("\r\n");
    h11_hostile_peer_body.bytes(world, body);
    after_response(world, body, tunnel or close or start.http10);
}

/// A 101 (Switching Protocols) to a request that asked the websocket upgrade. The client reads a
/// tunnel after it, so the peer then sends any bytes (RFC 9110 §15.2.2, decision 191).
fn switch_protocols(world: *World) void {
    world.append("HTTP/1.1 101 Switching Protocols\r\n");
    world.append(if (world.hostile()) world.pick([]const u8, &switch_lines_false) else switch_lines);
    world.append("\r\n");
    world.peer_mode = .free;
}

/// What the peer may send after a response (RFC 9112 §6.3 rules 2 and 8, §9.6).
fn after_response(world: *World, body: h11_hostile_peer_body.Body, reads_no_message: bool) void {
    if (reads_no_message or body.framing == .close_delimited) world.peer_mode = .free;
    // Bytes after a coded stream that ends at the close are no part of the stream (decision 91).
    if (body.framing == .coded_close) world.peer_mode = .silent;
}

fn interims(world: *World) void {
    if (!world.one_in(interim_one_in)) return;
    const count = if (world.one_in(interim_flood_one_in)) limits.burst_long else world.random.between(1, interims_max);
    for (0..count) |_| world.append(world.pick([]const u8, &interim_heads));
}

/// The start line and its line end.
fn start_line(world: *World, start: Start, false_value: HeadFalse, long_prefix: []const u8, false_lines: []const []const u8) void {
    switch (false_value) {
        .start_line => world.append(world.pick([]const u8, false_lines)),
        .start_long => {
            world.append(long_prefix);
            world.append_fill('a', limits.fill_start_line);
        },
        else => world.append(start.line),
    }
    world.append(if (false_value == .line_end) world.pick([]const u8, &line_ends_false) else "\r\n");
}

fn host_line(world: *World, start: Start, false_value: HeadFalse) void {
    if (false_value == .host_missing) return;
    if (false_value == .host_false) return world.append(world.pick([]const u8, &hosts_false));
    const repeats: usize = if (false_value == .host_twice) 1 + 1 else 1;
    for (0..repeats) |_| {
        world.append(world.pick([]const u8, &.{ "Host: ", "host:", "HOST:\t" }));
        world.append(start.host);
        world.append("\r\n");
    }
}

/// Writes the field lines beside Host and the framing, and returns whether an honest one
/// carries the close option.
fn extra_lines(world: *World, extras: []const Extra, false_value: HeadFalse) bool {
    var close = false;
    for (0..world.random.below(limits.extra_lines_max + 1)) |_| {
        const extra = world.pick(Extra, extras);
        world.append(extra.text);
        close = close or extra.close;
    }
    switch (false_value) {
        .field_false => world.append(world.pick([]const u8, &fields_false)),
        .lines_many => for (0..limits.lines_past_max) |_| world.append("X: y\r\n"),
        .value_long => {
            world.append("X-Long: ");
            world.append_fill('a', limits.fill_value);
            world.append("\r\n");
        },
        .head_long => world.append_fill('a', limits.fill_head),
        else => {},
    }
    return close;
}
