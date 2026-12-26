//! The connection that the h11 calls replay drives (`h11_calls_replay.zig`, design §8 step 112):
//! one colibri h11 connection in its server role, the peer's bytes, and the program's calls.
//!
//! The model's wire holds tokens (`spec/tla/h11_server_calls/H11ServerCallsState.tla`). The
//! world writes each token's bytes at the end of `wire` and keeps each token's length, so a
//! count of tokens is a count of bytes. The program holds the first `delivered_tokens` of them,
//! and passes them to `receive`, which consumes from the start.
//!
//! `apply` makes one step of a walk and returns the result class of the code's call, in the
//! model's words. `state` reads the connection's fields, which a program does not read: the
//! replay compares each with the model's (CLAUDE.md, "A check calls what a program calls").
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h11 = @import("h11");
const h11_calls_walk = @import("h11_calls_walk.zig");

const limits = sim.constants.h11_calls;
const Connection = h11.Connection;
const Field = h11.http.Field;
const Event = h11_calls_walk.Event;
const OutputSpace = h11_calls_walk.OutputSpace;

pub const Error = error{
    /// The peer's tokens or their bytes pass the world's space.
    WireFull,
    /// `receive` consumed bytes that end inside a token.
    ConsumedInsideToken,
    /// A step names more body bytes than the world holds.
    BodyTooLong,
};

/// What the code returned for one step.
pub const Applied = struct {
    /// The result class, in the model's words. It is valid until the next call of `apply`.
    result: []const u8,
    /// The step was a call that the connection refused with an error.
    refused: bool = false,
};

const payload: [limits.body_len_max]u8 = @splat('x');
const chunk_bytes = "1\r\nx\r\n";
const last_bytes = "0\r\n\r\n";
const line_end_len = "\r\n".len;

/// A byte of a tunnel: the first byte of a WebSocket text frame (RFC 6455 §5.2). No token holds
/// it (RFC 9110 §5.6.2), so it starts no request head.
const tunnel_bytes = "\x81";

const close_field: Field = .{ .name = "Connection", .value = "close" };
/// The field lines of a 101 that names the websocket upgrade (RFC 9110 §7.8).
const upgrade_fields = [_]Field{ .{ .name = "Upgrade", .value = "websocket" }, .{ .name = "Connection", .value = "Upgrade" } };
const chunked_field: Field = .{ .name = "Transfer-Encoding", .value = "chunked" };
const trailer_fields = [_]Field{.{ .name = "X-Trailer", .value = "t" }};

/// The decimal digits of each Content-Length the model's responses and requests name.
const lengths = [_][]const u8{ "0", "1", "2", "3", "4", "5", "6", "7", "8", "9" };

pub const World = struct {
    connection: Connection,
    wire: [limits.wire_len]u8,
    wire_len: usize,
    /// The bytes of each token on the wire, the oldest first.
    token_lens: [limits.tokens_max]u16,
    tokens_len: u32,
    delivered_tokens: u32,
    output: [limits.output_len]u8,
    result: [limits.result_len_max]u8,

    /// Starts a connection with `discard_len_max`, and an empty wire.
    pub fn start(world: *World, discard_len_max: u64) void {
        world.connection.init(.{ .cpu_features = .none(), .discard_len_max = discard_len_max });
        world.wire = @splat(0);
        world.wire_len = 0;
        world.token_lens = @splat(0);
        world.tokens_len = 0;
        world.delivered_tokens = 0;
        world.output = @splat(0);
        world.result = @splat(0);
    }

    pub fn apply(world: *World, event: Event) Error!Applied {
        const connection = &world.connection;
        return switch (event) {
            .init => .{ .result = "-" },
            .peer => |unit| world.send(unit),
            .receive => |more| world.receive(more),
            .response => |response| world.respond(response),
            .interim => |named| written(connection.write_response(world.space_of(named), limits.status_interim, "Continue", &.{})),
            .upgrade => |switched| written(connection.write_response(world.space_of(switched.space), limits.status_upgrade, "Switch", if (switched.named) &upgrade_fields else &.{})),
            .badstatus => written(connection.write_response(&world.output, limits.status_invalid, "None", &.{})),
            .body => |body| written(connection.write_body(world.space_of(body.space), try data(body.len))),
            .count => |len| written(counted(connection.count_body(len))),
            .chunkhead => |head| written(connection.write_chunk_head(world.space_of(head.space), head.len)),
            .end => |end| written(connection.write_end(world.space_of(end.space), if (end.trailers) &trailer_fields else &.{})),
            .pending => |named| written(connection.write_pending(world.space_of(named))),
            .closed => world.transport_closed(),
            .fail => |status| world.fail(status),
        };
    }

    fn space_of(world: *World, named: OutputSpace) []u8 {
        return if (named == .full) &world.output else world.output[0..0];
    }

    /// Writes a unit of the peer's bytes at the end of the wire, a token at a time.
    fn send(world: *World, unit: h11_calls_walk.Unit) Error!Applied {
        switch (unit) {
            .head => |head| try world.send_head(head),
            .byte => try world.token("x"),
            .tunnel => try world.token(tunnel_bytes),
            // RFC 9112 §3: a request line has a method, a target and a version.
            .garbage_head => try world.token("G\r\n\r\n"),
            // RFC 9112 §2.2: a lone LF, which colibri takes as no line end.
            .garbage_chunk => try world.token("\n"),
            .chunk => for (chunk_bytes) |*byte| try world.token(byte[0..1]),
            .last => for (last_bytes) |*byte| try world.token(byte[0..1]),
        }
        return .{ .result = "sent" };
    }

    /// One request head, as one token: its request line, Host, its framing and the close option.
    fn send_head(world: *World, head: h11_calls_walk.Head) Error!void {
        const line = switch (head.shape) {
            .n => "GET / HTTP/1.1\r\nHost: a\r\n",
            .h => "HEAD / HTTP/1.1\r\nHost: a\r\n",
            .c => "CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n",
            .k => "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n",
            // RFC 6455 §4.1: a GET that offers the websocket upgrade.
            .w => "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
            .f => "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: ",
        };
        if (head.len >= lengths.len) return error.BodyTooLong;
        const length = if (head.shape == .f) lengths[head.len] else "";
        const length_end = if (head.shape == .f) "\r\n" else "";
        const close_line = if (head.close) "Connection: close\r\n" else "";
        const head_start = world.wire_len;
        for ([_][]const u8{ line, length, length_end, close_line, "\r\n" }) |part| try world.append(part);
        try world.mark(world.wire_len - head_start);
    }

    fn token(world: *World, bytes: []const u8) Error!void {
        try world.append(bytes);
        try world.mark(bytes.len);
    }

    fn append(world: *World, bytes: []const u8) Error!void {
        if (bytes.len > world.wire.len - world.wire_len) return error.WireFull;
        @memcpy(world.wire[world.wire_len..][0..bytes.len], bytes);
        world.wire_len += bytes.len;
    }

    /// Records that the last `len` bytes of the wire are one token.
    fn mark(world: *World, len: usize) Error!void {
        if (world.tokens_len == world.token_lens.len) return error.WireFull;
        world.token_lens[world.tokens_len] = @intCast(len);
        world.tokens_len += 1;
    }

    /// The bytes of the first `tokens` tokens of the wire.
    fn token_bytes(world: *const World, tokens: u32) usize {
        assert(tokens <= world.tokens_len);
        var bytes: usize = 0;
        for (world.token_lens[0..tokens]) |len| bytes += len;
        return bytes;
    }

    /// Calls `receive` with the tokens the program holds after it takes `more`. The result is
    /// the tokens consumed and the event: `none`, `request`, `data<bytes>`, `end` or
    /// `tunnel<tokens>`, or `failed` for the connection's error.
    fn receive(world: *World, more: h11_calls_walk.More) Error!Applied {
        world.delivered_tokens = switch (more) {
            .held => world.delivered_tokens,
            .one => @min(world.delivered_tokens + 1, world.tokens_len),
            .all => world.tokens_len,
        };
        const input = world.wire[0..world.token_bytes(world.delivered_tokens)];
        const received = world.connection.receive(input, &.{}) catch return .{ .result = "failed" };
        var name: []const u8 = "none";
        var len: usize = 0;
        var tunnel = false;
        if (received.event) |event| switch (event) {
            .data => |bytes| {
                name = @tagName(event);
                len = bytes.len;
            },
            .tunnel => |bytes| {
                // A tunnel's event holds each byte that the call consumed.
                if (bytes.len != received.consumed) return .{ .result = "tunnel_bytes_differ" };
                name = @tagName(event);
                tunnel = true;
            },
            else => name = @tagName(event),
        };
        const tokens = try world.consume(received.consumed);
        // The model counts a tunnel in tokens, and a request head inside one is one token.
        if (tunnel) len = tokens;
        const with_len = len > 0;
        const result = if (with_len)
            std.fmt.bufPrint(&world.result, "{d}:{s}{d}", .{ tokens, name, len })
        else
            std.fmt.bufPrint(&world.result, "{d}:{s}", .{ tokens, name });
        return .{ .result = result catch unreachable };
    }

    /// Takes the first `bytes` of the wire off it, and returns the tokens they are.
    fn consume(world: *World, bytes: usize) Error!u32 {
        var tokens: u32 = 0;
        var counted_bytes: usize = 0;
        for (world.token_lens[0..world.delivered_tokens]) |len| {
            if (counted_bytes == bytes) break;
            counted_bytes += len;
            tokens += 1;
        }
        if (counted_bytes != bytes) return error.ConsumedInsideToken;
        @memmove(world.wire[0 .. world.wire_len - bytes], world.wire[bytes..world.wire_len]);
        @memmove(world.token_lens[0 .. world.tokens_len - tokens], world.token_lens[tokens..world.tokens_len]);
        world.wire_len -= bytes;
        world.tokens_len -= tokens;
        world.delivered_tokens -= tokens;
        return tokens;
    }

    /// Sets `request_body`, as a program does before the call, and writes a final response head
    /// with the field lines of its framing.
    fn respond(world: *World, response: h11_calls_walk.Response) Error!Applied {
        if (response.len >= lengths.len) return error.BodyTooLong;
        const length: Field = .{ .name = "Content-Length", .value = lengths[response.len] };
        var fields: [fields_max]Field = @splat(close_field);
        var count: usize = 0;
        if (response.framing == .zero or response.framing == .fixed or response.framing == .both) {
            fields[count] = if (response.framing == .both) .{ .name = length.name, .value = lengths[1] } else length;
            count += 1;
        }
        if (response.framing == .chunked or response.framing == .both) {
            fields[count] = chunked_field;
            count += 1;
        }
        if (response.close) count += 1;
        world.connection.request_body = if (response.keep) .keep_reading else .discard;
        return written(world.connection.write_response(world.space_of(response.space), response.status, "Reason", fields[0..count]));
    }

    /// The field lines of a response at most: a Content-Length, a Transfer-Encoding and the
    /// close option.
    const fields_max = 3;

    fn transport_closed(world: *World) Applied {
        const closed = world.connection.transport_closed();
        // RFC 9112 §6.3: no request body runs until the close, and a server has no request of
        // its own outstanding.
        if (closed.ended_body or closed.unanswered != 0) return .{ .result = "ended_body_or_unanswered" };
        return .{ .result = if (closed.incomplete) "incomplete" else "whole" };
    }

    /// Calls `fail` as a deadline does (decision 110): with 408 before the whole request
    /// arrived, and with no status when the peer did not take the response.
    fn fail(world: *World, status: u16) Applied {
        const failure = if (status == 0)
            world.connection.fail(error.SendTimeout, null)
        else
            world.connection.fail(error.RequestTimeout, @enumFromInt(status));
        return .{ .result = @errorName(failure) };
    }

    /// The connection's state, in the fields the model has.
    pub fn state(world: *const World) h11_calls_walk.State {
        const connection = &world.connection;
        return .{
            .phase = connection.phase,
            .end_unreported = connection.end_unreported,
            .close_after = connection.close_after,
            .answered = connection.answered,
            .responded = connection.responded,
            .failed = connection.failure != null,
            .reply_status = connection.reply_status orelse 0,
            .writer_kind = connection.writer.kind,
            .writer_remaining = connection.writer.remaining,
            .writer_crlf_unsent = connection.writer.crlf_unsent,
            .reader_kind = connection.reader.kind,
            .reader_remaining = connection.reader.remaining,
            .chunk_state = connection.reader.decoder.state,
            .scanned = connection.reader.decoder.search.scanned,
            .discard_left = connection.discard_left,
            .wire_tokens = world.tokens_len,
            .delivered_tokens = world.delivered_tokens,
        };
    }

    /// Whether `has_pending` and `should_close` say what the fields say (decision 92).
    pub fn observers_agree(world: *const World) bool {
        const connection = &world.connection;
        const pending = connection.reply_status != null;
        const closes = connection.phase == .closed and !pending;
        return connection.has_pending() == pending and connection.should_close() == closes;
    }
};

fn data(len: u8) Error![]const u8 {
    if (len > payload.len) return error.BodyTooLong;
    return payload[0..len];
}

/// `count_body` writes no byte, so its result is that of a call that wrote none.
fn counted(result: Connection.SendError!void) Connection.SendError!usize {
    try result;
    return 0;
}

/// The result class of a write call: `wrote` for bytes, `nothing` for none, or the error's name.
fn written(result: anyerror!usize) Applied {
    const bytes = result catch |refusal| return .{ .result = @errorName(refusal), .refused = true };
    return .{ .result = if (bytes > 0) "wrote" else "nothing" };
}
