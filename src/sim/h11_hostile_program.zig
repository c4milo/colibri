//! The program of the h11 hostile check (`h11_hostile_check.zig`): one call a step. Each call
//! keeps the contract its doc comment states, since a program that breaks one is in error and
//! colibri may halt on it. What the seed chooses is the order and the values: a call between any
//! two pieces of the peer's bytes, a response before the request ended, a second response, a
//! body piece with no body or after its end, a space of any length, and each call on a
//! connection that failed or closed (decision 187 rulings 1 and 2).
//!
//! The contracts the driver keeps:
//!   - `receive` gets the bytes it did not consume again, at the start of its input, and space to
//!     decode into when the connection has a decoder pool (decision 98);
//!   - `write_request` is a client's call and `write_response` a server's;
//!   - a server's program sets `request_body` to `.keep_reading` before `write_response` alone.
const std = @import("std");
const sim = @import("sim");
const h11 = @import("h11");
const h11_hostile_world = @import("h11_hostile_world.zig");

const limits = sim.constants.h11_hostile;
const World = h11_hostile_world.World;
const Violation = h11_hostile_world.Violation;
const Field = h11.http.Field;

/// What the program does at one step.
pub const Kind = enum(u8) {
    receive,
    /// A request at a client, and a response at a server.
    head,
    body,
    count,
    chunk_head,
    end,
    pending,
    fail,
    /// The calls and the reads that change nothing.
    query,
};

/// The kinds a step draws from. `receive` and the calls that move an exchange on come more often.
const draws = [_]Kind{
    .receive, .receive, .receive, .receive, .receive, .head,       .head,
    .head,    .body,    .end,     .end,     .count,   .chunk_head, .pending,
    .fail,    .query,
};

/// The statuses a response carries: two that RFC 9110 §15 does not allow, two interim ones, 101,
/// which answers a websocket upgrade alone (decision 191), and final ones, two of which take no
/// content (§15.3.5, §15.4.5).
const status_below: u16 = 99;
const status_continue: u16 = 100;
const status_switching_protocols = h11_hostile_world.status_switching_protocols;
const status_early_hints: u16 = 103;
const status_ok: u16 = 200;
const status_no_content: u16 = 204;
const status_not_modified: u16 = 304;
const status_not_found: u16 = 404;
const status_last: u16 = 599;
const status_above: u16 = 600;
const statuses = [_]u16{
    status_ok,         status_ok,            status_ok,       status_not_found,
    status_no_content, status_not_modified,  status_continue, status_early_hints,
    status_last,       0,                    status_below,    status_switching_protocols,
    status_above,      std.math.maxInt(u16),
};

/// `write_response` takes the first `statuses_taken` of `statuses`.
const statuses_taken: usize = 9;

const reasons = [_][]const u8{ "OK", "", "two\r\nlines" };

/// One head, one space and one trailer section in this many is drawn from every value, where
/// the others are ones the call takes.
const odd_one_in: u64 = 4;

/// A request line of the program, and what it asks (RFC 9112 §6.3), as the connection reads its
/// method.
const Line = struct {
    method: []const u8,
    target: []const u8 = "/",
    asked: h11_hostile_world.Asked = .other,
};

/// Request lines that `write_request` takes.
const lines = [_]Line{
    .{ .method = "GET" },
    .{ .method = "GET", .target = "/a?b=c" },
    .{ .method = "GET", .target = "http://a.example/x" },
    .{ .method = "POST" },
    .{ .method = "PUT", .target = "/x" },
    .{ .method = "OPTIONS", .target = "*" },
    .{ .method = "HEAD", .asked = .head },
    .{ .method = "CONNECT", .target = "a.example:443", .asked = .connect },
    .{ .method = "head" },
};

/// Methods and targets that it refuses, or takes only together (RFC 9112 §3.2).
const methods_odd = [_][]const u8{ "GET", "CONNECT", "OPTIONS", "no token", "" };
const targets_odd = [_][]const u8{ "/", "*", "a.example:443", "", "/a b" };

const host: Field = .{ .name = "Host", .value = "a.example" };
const pad: Field = .{ .name = "X-Pad", .value = "v" };

/// The lines that ask the websocket upgrade in a request, and name it in a 101 (RFC 9110 §7.8).
const upgrade_lines = [_]Field{ .{ .name = "Upgrade", .value = "websocket" }, .{ .name = "Connection", .value = "Upgrade" } };
const upgrade_request_lines = [_]Field{host} ++ upgrade_lines;

/// More field lines than a head holds: `core.constants.limits.field_count_max` and one more.
const many_len = h11.core.constants.limits.field_count_max + 1;
const many_lines: [many_len]Field = @splat(pad);
const many_request_lines: [many_len]Field = .{host} ++ @as([many_len - 1]Field, @splat(pad));

/// The counts of field lines beside the limit: colibri adds one line to a response that closes
/// the connection, and two to a request of a client with decoders.
const lines_added_max: usize = 3;

/// The field lines of the requests the program writes. `write_request` takes the first
/// `request_fields_taken`, and refuses each of the others or takes it by the count of its lines.
const request_fields_taken: usize = 7;
const request_fields = [_][]const Field{
    &.{host},
    &.{ host, .{ .name = "Content-Length", .value = "5" } },
    &.{ host, .{ .name = "Content-Length", .value = "0" } },
    &.{ host, .{ .name = "Transfer-Encoding", .value = "chunked" } },
    &.{ host, .{ .name = "Expect", .value = "100-continue" }, .{ .name = "Content-Length", .value = "5" } },
    &.{ host, .{ .name = "Connection", .value = "close" } },
    // Decision 191: a GET takes these lines, and each other method refuses them.
    &upgrade_request_lines,
    &.{ host, .{ .name = "Upgrade", .value = "websocket" } },
    &.{ host, .{ .name = "Upgrade", .value = "h2c" }, .{ .name = "Connection", .value = "Upgrade" } },
    &.{},
    &.{ host, host },
    &.{.{ .name = "Host", .value = "a b" }},
    &.{ host, .{ .name = "Content-Length", .value = "5" }, .{ .name = "Transfer-Encoding", .value = "chunked" } },
    &.{ host, .{ .name = "Content-Length", .value = "x" } },
    &.{ host, .{ .name = "Content-Length", .value = "18446744073709551616" } },
    &.{ host, .{ .name = "Bad Name", .value = "x" } },
    many_request_lines[0 .. many_len - lines_added_max],
    many_request_lines[0 .. many_len - lines_added_max + 1],
    many_request_lines[0 .. many_len - 1],
    &many_request_lines,
};

/// The field lines of the responses the program writes. `write_response` takes the first
/// `response_fields_taken` under most statuses.
const response_fields_taken: usize = 6;
/// The entry of `response_fields` that declares a body of no bytes.
const response_fields_empty: usize = 2;
const response_fields = [_][]const Field{
    &.{.{ .name = "Content-Length", .value = "5" }},
    &.{.{ .name = "Content-Length", .value = "5" }},
    &.{.{ .name = "Content-Length", .value = "0" }},
    &.{.{ .name = "Content-Length", .value = "1024" }},
    &.{.{ .name = "Transfer-Encoding", .value = "chunked" }},
    &.{.{ .name = "Transfer-Encoding", .value = "chunked" }},
    &.{},
    &.{ .{ .name = "Connection", .value = "close" }, .{ .name = "Content-Length", .value = "5" } },
    &.{ .{ .name = "Content-Length", .value = "5" }, .{ .name = "Transfer-Encoding", .value = "chunked" } },
    &.{.{ .name = "Content-Length", .value = "x" }},
    &.{.{ .name = "Content-Length", .value = "18446744073709551615" }},
    &.{.{ .name = "Content-Length", .value = "18446744073709551616" }},
    &.{.{ .name = "Transfer-Encoding", .value = "gzip" }},
    &.{.{ .name = "Bad Name", .value = "x" }},
    &upgrade_lines,
    many_lines[0 .. many_len - lines_added_max],
    many_lines[0 .. many_len - lines_added_max + 1],
    many_lines[0 .. many_len - 1],
    &many_lines,
};

const trailer_sets = [_][]const Field{
    &.{},
    &.{.{ .name = "X-T", .value = "1" }},
    &.{.{ .name = "Bad Name", .value = "x" }},
};

/// The lengths a call counts or declares beside the body lengths: every value of the type.
const count_lens = [_]u64{ 0, 1, limits.body_len_declared, limits.body_len_long, std.math.maxInt(u64) };

/// The failures a program names when it ends a connection (decision 110), and the statuses of the
/// response a server must then write: none, three that such a response carries, and two that carry
/// no such response.
const failures = [_]h11.Connection.Failure{ error.RequestTimeout, error.SendTimeout, error.TlsFailed, error.CodingCorrupt };
const failure_statuses = [_]?h11.http.Status{ null, .request_timeout, .service_unavailable, .bad_request, .ok, .no_content };

/// Takes one step of the program and returns its kind.
pub fn step(world: *World) Violation!Kind {
    const kind = allowed_or_query(world, world.pick(Kind, &draws));
    try call(world, kind);
    return kind;
}

/// A program that seldom reads asks a question where another would call `receive`. So does each
/// program at most of the calls that end what its connection does.
fn allowed_or_query(world: *World, kind: Kind) Kind {
    return switch (kind) {
        .receive => if (world.plan.shape != .deaf or world.one_in(limits.deaf_receive_one_in)) kind else .query,
        .fail => if (world.one_in(limits.ending_one_in)) kind else .query,
        else => kind,
    };
}

fn call(world: *World, kind: Kind) Violation!void {
    const connection = &world.connection;
    switch (kind) {
        .receive => try receive(world),
        .head => if (world.plan.role == .client) try request(world) else try respond(world),
        .body => try body(world),
        .count => count(world),
        .chunk_head => {
            const space = draw_space(world);
            try world.sent(connection.write_chunk_head(space, world.pick(u64, &count_lens)), space.len);
        },
        .end => try end(world),
        .pending => {
            const space = draw_space(world);
            try world.sent(connection.write_pending(space), space.len);
            query(world);
        },
        .fail => {
            const failure = connection.fail(world.pick(h11.Connection.Failure, &failures), world.pick(?h11.http.Status, &failure_statuses));
            world.fold(tag_fail, @intFromBool(failure == error.ConnectionFailed));
        },
        .query => query(world),
    }
}

/// Gives the connection a piece more of the peer's bytes, of any length, and calls `receive`
/// once, or until a call consumes nothing and returns no event.
fn receive(world: *World) Violation!void {
    const undelivered = world.queued_len - world.delivered_len;
    const kind = world.pick(Piece, &pieces);
    const piece = switch (kind) {
        .none => 0,
        .byte => @min(undelivered, 1),
        .short => @min(undelivered, world.random.between(1, limits.piece_short_max)),
        .all => undelivered,
    };
    world.delivered_len += @intCast(piece);
    // A short piece is read until the connection takes no more, so a line or a section often
    // stands half read when the next call comes.
    const drains = kind == .byte or kind == .short or world.coin();
    const calls: usize = if (drains) limits.receive_calls_max else 1;
    for (0..calls) |_| {
        if (!try world.receive_once()) break;
    }
    if (world.plan.role == .server and world.one_in(limits.answer_at_once_one_in)) try answer_at_once(world);
}

/// Writes a whole response at once after a read, wherever the request stands: before its head,
/// inside its body, or after its end (RFC 9110 §10.1.1). One in two says that the program keeps
/// reading the body.
fn answer_at_once(world: *World) Violation!void {
    if (world.coin()) world.connection.request_body = .keep_reading;
    const space = world.space(limits.output_len);
    try world.sent(world.connection.write_response(space, status_ok, reasons[0], response_fields[response_fields_empty]), space.len);
}

/// The piece of the peer's bytes one step delivers.
const Piece = enum { none, byte, short, all };

/// The draws of a piece. Most pieces are short, so most messages arrive in many pieces, and a
/// call often finds half a line.
const pieces = [_]Piece{ .none, .byte, .byte, .short, .short, .short, .short, .all };

fn request(world: *World) Violation!void {
    var line = world.pick(Line, &lines);
    var fields = world.pick([]const Field, request_fields[0..request_fields_taken]);
    if (world.one_in(odd_one_in)) {
        line = .{ .method = world.pick([]const u8, &methods_odd), .target = world.pick([]const u8, &targets_odd), .asked = line.asked };
        fields = world.pick([]const Field, &request_fields);
    }
    // The connection reads what a request asks from its method (RFC 9112 §6.3 rules 1 and 2).
    if (std.mem.eql(u8, line.method, "CONNECT")) line.asked = .connect else if (!std.mem.eql(u8, line.method, "HEAD")) line.asked = .other;
    // A GET with the lines of the websocket upgrade asks it, and waits for a 101 (decision 191).
    if (fields.ptr == &upgrade_request_lines and std.mem.eql(u8, line.method, "GET")) line.asked = .websocket;
    const space = draw_space(world);
    const result = world.connection.write_request(space, line.method, line.target, fields);
    // The peer answers each request the client wrote (RFC 9112 §9.2).
    if (result) |_| world.note_request(line.asked) else |_| {}
    try world.sent(result, space.len);
}

fn respond(world: *World) Violation!void {
    // The program sets `.keep_reading` before `write_response` (decision 160 ruling 5).
    if (world.one_in(limits.keep_reading_one_in)) world.connection.request_body = .keep_reading;
    var status = world.pick(u16, statuses[0..statuses_taken]);
    var reason = reasons[0];
    var fields = world.pick([]const Field, response_fields[0..response_fields_taken]);
    if (world.one_in(odd_one_in)) {
        status = world.pick(u16, &statuses);
        reason = world.pick([]const u8, &reasons);
        fields = world.pick([]const Field, &response_fields);
    }
    // The request read last asked the websocket upgrade: one draw in two answers it with the 101
    // that names it (decision 191). The connection refuses the 101 where the request is answered.
    if (world.connection.asked == .websocket and world.coin()) {
        status = status_switching_protocols;
        fields = &upgrade_lines;
    }
    const space = draw_space(world);
    const result = world.connection.write_response(space, status, reason, fields);
    // The connection writes a 101 only where it then holds a tunnel (decision 191).
    if (status == status_switching_protocols) world.counts.switches_written += @intFromBool(!std.meta.isError(result));
    try world.sent(result, space.len);
}

/// A space for a write: all of `output_len` at most draws, and any space of `write_spaces` at the
/// others.
fn draw_space(world: *World) []u8 {
    if (!world.one_in(odd_one_in)) return world.space(limits.output_len);
    return world.space(world.pick(usize, &limits.write_spaces));
}

fn body(world: *World) Violation!void {
    const data = h11_hostile_world.payload[0..world.pick(usize, &limits.body_lens)];
    const space = draw_space(world);
    try world.sent(world.connection.write_body(space, data), space.len);
}

fn count(world: *World) void {
    const len = world.pick(u64, &count_lens);
    world.called(world.connection.count_body(len));
}

fn end(world: *World) Violation!void {
    const trailers = if (world.one_in(odd_one_in)) world.pick([]const Field, &trailer_sets) else trailer_sets[0];
    const space = draw_space(world);
    try world.sent(world.connection.write_end(space, trailers), space.len);
}

fn query(world: *World) void {
    const connection = &world.connection;
    var answers: u64 = @intFromBool(connection.has_pending());
    answers = answers << 1 | @intFromBool(connection.should_close());
    answers = answers << 1 | @intFromBool(connection.failure != null);
    world.fold(tag_query, answers);
    world.fold(tag_query, connection.section.len());
    world.fold(tag_query, connection.trailers.len());
}

const tag_fail: u8 = 0xe0;
const tag_query: u8 = 0xe1;
