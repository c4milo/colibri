//! The bodies of the peer of the h11 hostile check (`h11_hostile_peer.zig`): the field lines that
//! say how a body ends (RFC 9112 §6.3), and the body's bytes.
//!
//! An honest body is what its head says: Content-Length bytes (§6.2), chunks whose sizes are
//! true and a last chunk (§7.1), a `gzip` or `deflate` stream that ends where the body ends
//! (§7.2), or bytes until the close (§6.3 rule 8). One value in `hostile_one_in` is false, and
//! `False` names each kind.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h11_hostile_world = @import("h11_hostile_world.zig");

const limits = sim.constants.h11_hostile;
const World = h11_hostile_world.World;

/// How a body ends, as its head says it.
pub const Framing = enum(u8) {
    /// No framing field and no byte (RFC 9112 §6.3 rules 1 and 7).
    none,
    /// A Content-Length, and no byte: a response to HEAD, and a 304 (RFC 9110 §8.6).
    declared_only,
    /// One Content-Length (RFC 9112 §6.2).
    fixed,
    /// A Content-Length that lists one value twice (RFC 9110 §8.6).
    fixed_list,
    chunked,
    /// `gzip` or `deflate`, then chunked (RFC 9112 §6.1).
    coded_chunked,
    /// A response with no framing field, which ends at the close (RFC 9112 §6.3 rule 8).
    close_delimited,
    /// A response in `gzip` or `deflate` with no chunked, which ends at the close.
    coded_close,
};

/// The false value of a body, or none.
pub const False = enum(u8) {
    none,
    /// One byte fewer than the Content-Length, or one more (RFC 9112 §6.2).
    length_short,
    length_long,
    /// A Content-Length that is no one value (RFC 9112 §6.3 rule 5).
    length_false,
    /// Content-Length with Transfer-Encoding (RFC 9112 §6.3 rule 3).
    both,
    /// A Transfer-Encoding that h11 refuses (RFC 9112 §6.1, decision 91).
    codings_false,
    /// A chunk-size line that is false (RFC 9112 §7.1).
    chunk_false,
    /// A chunk-size past every length that 64 bits hold (RFC 9112 §7.1).
    chunk_size_past,
    /// Chunks, and no last chunk.
    no_last_chunk,
    /// A trailer section that is no field lines (RFC 9112 §7.1.2).
    trailer_false,
    /// A coded stream that is corrupt, that ends before its end, or that bytes follow.
    stream_false,
    stream_cut,
    stream_trailing,
};

pub const Body = struct {
    framing: Framing,
    /// The bytes of the body before any coding.
    len: usize,
    false_value: False = .none,
    /// The coded stream of a coded body, and whether it is `gzip` or `deflate`.
    gzip: bool = true,
    stream: []const u8 = &.{},
};

/// What the message allows its body to be.
pub const Allowed = struct {
    /// A response, which may end at the close.
    response: bool = false,
    /// The message has no body: a CONNECT request, a response to HEAD, a 204 and a 304.
    bodiless: bool = false,
    /// A bodiless message that may declare a length all the same: a response to HEAD, and a 304.
    declares: bool = false,
    /// An HTTP/1.0 message, which carries no Transfer-Encoding (RFC 9112 §6.1).
    http10: bool = false,
};

/// `gzip` streams (RFC 1952) of "hello" and of a longer text, and both as two members (§2.2).
const gzip_hello = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\x48\xcd\xc9\xc9\x07\x00\x86\xa6\x10\x36\x05\x00\x00\x00";
const gzip_text = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x4b\xce\xcf\xc9\x4c\x2a\xca\x54\x48\x49\x4d\xce\x4f\x49\x2d\x56\x48\xaf\xca\x2c\x50\x48\xcc\x4b\x01\x0a\xa4\xe5\x24\x96\xa4\x2a\x94\x14\x25\xe6\x15\xa7\xa5\x16\x29\x00\xe5\x33\xf3\xd2\x8b\xf5\x80\x8c\x41\xaa\x05\x00\x3f\xff\x5a\x9c\xcc\x00\x00\x00";
const gzip_streams = [_][]const u8{ gzip_hello, gzip_text, gzip_hello ++ gzip_text };

/// zlib streams (RFC 1950) of the same two texts, which the `deflate` coding carries (RFC 9110
/// §8.4.1.2).
const zlib_hello = "\x78\x9c\xcb\x48\xcd\xc9\xc9\x07\x00\x06\x2c\x02\x15";
const zlib_text = "\x78\x9c\x4b\xce\xcf\xc9\x4c\x2a\xca\x54\x48\x49\x4d\xce\x4f\x49\x2d\x56\x48\xaf\xca\x2c\x50\x48\xcc\x4b\x01\x0a\xa4\xe5\x24\x96\xa4\x2a\x94\x14\x25\xe6\x15\xa7\xa5\x16\x29\x00\xe5\x33\xf3\xd2\x8b\xf5\x80\x8c\x41\xaa\x05\x00\x4e\x38\x4b\x5d";
const zlib_streams = [_][]const u8{ zlib_hello, zlib_text };

/// Streams that are false: a zlib stream whose Adler-32 is wrong, one that names a preset
/// dictionary (RFC 1950 §2.3), a gzip member whose CRC-32 is wrong, and bytes that are no stream.
const streams_false = [_][]const u8{
    "\x78\x9c\xcb\x48\xcd\xc9\xc9\x07\x00\x06\x2c\x02\x16",
    "\x78\x20\x00\x00\x00\x01\xcb\x48\xcd\xc9\xc9\x07\x00\x06\x2c\x02\x15",
    "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\x48\xcd\xc9\xc9\x07\x00\x86\xa6\x10\x37\x05\x00\x00\x00",
    "not a stream",
};

/// Content-Length values that are no one length a u64 holds (RFC 9110 §8.6).
const lengths_false = [_][]const u8{
    "Content-Length: 5\r\nContent-Length: 6\r\n",
    "Content-Length: 5, 6\r\n",
    "Content-Length: 18446744073709551615\r\n",
    "Content-Length: 18446744073709551616\r\n",
    "Content-Length: 99999999999999999999999999\r\n",
    "Content-Length: -1\r\n",
    "Content-Length: +5\r\n",
    "Content-Length: 0x5\r\n",
    "Content-Length: \r\n",
    "Content-Length: 5,\r\n",
};

/// Transfer-Encoding values that h11 refuses, or that say the body ends another way.
const codings_false = [_][]const u8{
    "chunked, chunked",
    "gzip",
    "chunked, gzip",
    "identity",
    "br, chunked",
    "gzip, deflate, chunked",
    "chunked;q=1",
    "",
    ",",
    "gzip, gzip, chunked",
};

/// Chunk extensions an honest peer sends (RFC 9112 §7.1.1).
const extensions = [_][]const u8{ "", "", ";a=b", ";a=\"b c\"", ";flag", ";note=\"a longer chunk extension value\";last" };

/// The last chunk, as an honest peer writes it (RFC 9112 §7.1).
const last_chunks = [_][]const u8{ "0", "000", "0;a=b" };

/// Trailer sections an honest peer sends (RFC 9112 §7.1.2).
const trailers = [_][]const u8{ "", "", "X-T: 1\r\n", "X-T: 1\r\nX-U: 2\r\n" };

/// Trailer sections that are no field lines.
const trailers_false = [_][]const u8{ "No colon\r\n", "X: a\n", " X: a\r\n", "X : a\r\n", "X: a\r\rX: b\r\n" };

/// Chunk-size lines that are no chunk-size, or one past every length (RFC 9112 §7.1).
const sizes_false = [_][]const u8{ "g", "", "-1", "0x5", "FFFFFFFFFFFFFFFF", "5;=", "5 5", "5;a=\"b" };

/// Chunk-sizes that 64 bits do not hold (RFC 9112 §7.1).
const sizes_past = [_][]const u8{ "10000000000000000", "FFFFFFFFFFFFFFFFF", "123456789abcdef0123;a=b" };

/// What follows a chunk's data in place of its CRLF.
const data_ends_false = [_][]const u8{ "", "\n", "\r", "x\r\n" };

/// What a false chunk does.
const ChunkFalse = enum(u8) { size_more, size_less, size_text, line_long, data_end };

/// The bytes that follow a coded stream which ends before the body does.
const stream_trailing = "junk";

/// The part of a coded stream that the peer sends when it ends the stream before its end.
const stream_cut_divisor: usize = 2;

/// The digits of the longest length the peer writes.
const digits_max: usize = 20;

/// Draws the body of one message: an honest one that `allowed` admits, and one in
/// `hostile_one_in` with a false value.
pub fn draw(world: *World, allowed: Allowed) Body {
    var body: Body = .{ .framing = draw_framing(world, allowed), .len = world.pick(usize, &limits.body_lens) };
    body.gzip = world.coin();
    body.stream = if (body.gzip) world.pick([]const u8, &gzip_streams) else world.pick([]const u8, &zlib_streams);
    if (world.hostile()) make_false(world, &body);
    return body;
}

fn draw_framing(world: *World, allowed: Allowed) Framing {
    if (allowed.bodiless) return if (allowed.declares and world.coin()) .declared_only else .none;
    var candidates: [std.meta.fields(Framing).len]Framing = undefined;
    var count: usize = 0;
    const add = struct {
        fn add(list: []Framing, len: *usize, framing: Framing) void {
            list[len.*] = framing;
            len.* += 1;
        }
    }.add;
    add(&candidates, &count, .fixed);
    add(&candidates, &count, .fixed_list);
    if (!allowed.response) add(&candidates, &count, .none);
    if (allowed.response) add(&candidates, &count, .close_delimited);
    if (!allowed.http10) add(&candidates, &count, .chunked);
    // Decision 91: a connection with no decoder pool decodes no coding, so an honest peer sends
    // it none. A client with no pool offers none (RFC 9112 §7.4).
    if (!allowed.http10 and world.has_pool) add(&candidates, &count, .coded_chunked);
    if (!allowed.http10 and world.has_pool and allowed.response) add(&candidates, &count, .coded_close);
    return world.pick(Framing, candidates[0..count]);
}

/// Gives `body` a false value, and the framing that carries it.
fn make_false(world: *World, body: *Body) void {
    const values = comptime std.enums.values(False);
    body.false_value = world.pick(False, values[1..]);
    switch (body.false_value) {
        .none => unreachable,
        .length_short, .length_long => {
            body.framing = .fixed;
            body.len = @max(body.len, 1);
        },
        .length_false, .both, .codings_false => {},
        .chunk_false, .chunk_size_past, .no_last_chunk, .trailer_false => body.framing = .chunked,
        .stream_false, .stream_cut, .stream_trailing => {
            if (body.framing != .coded_close) body.framing = .coded_chunked;
            if (body.false_value == .stream_false) body.stream = world.pick([]const u8, &streams_false);
        },
    }
}

/// Writes the field lines that say how `body` ends.
pub fn lines(world: *World, body: Body) void {
    switch (body.false_value) {
        .length_false => return world.append(world.pick([]const u8, &lengths_false)),
        .both => return world.append("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n"),
        .codings_false => {
            world.append("Transfer-Encoding: ");
            world.append(world.pick([]const u8, &codings_false));
            return world.append("\r\n");
        },
        else => {},
    }
    switch (body.framing) {
        .none, .close_delimited => {},
        .declared_only, .fixed => {
            world.append("Content-Length: ");
            append_decimal(world, body.len);
            world.append("\r\n");
        },
        .fixed_list => {
            world.append("content-length: ");
            append_decimal(world, body.len);
            world.append(", ");
            append_decimal(world, body.len);
            world.append("\r\n");
        },
        .chunked => world.append(world.pick([]const u8, &.{ "Transfer-Encoding: chunked\r\n", "transfer-encoding: Chunked\r\n" })),
        .coded_chunked => coded_lines(world, body, true),
        .coded_close => coded_lines(world, body, false),
    }
}

/// The Transfer-Encoding of a coded body: in one line, or one line for each coding (RFC 9110
/// §5.3).
fn coded_lines(world: *World, body: Body, chunked: bool) void {
    const coding = if (!body.gzip) "deflate" else world.pick([]const u8, &.{ "gzip", "x-gzip", "GZIP" });
    world.append("Transfer-Encoding: ");
    world.append(coding);
    if (chunked) world.append(if (world.coin()) ", chunked" else "\r\nTransfer-Encoding: chunked");
    world.append("\r\n");
}

/// Writes the bytes of `body`, after the empty line that ends its head.
pub fn bytes(world: *World, body: Body) void {
    const plain = h11_hostile_world.payload[0..body.len];
    switch (body.false_value) {
        // The head names a framing that the bytes do not follow.
        .both, .codings_false => return chunks(world, plain, .none),
        .length_false => return world.append(plain),
        else => {},
    }
    switch (body.framing) {
        .none => {},
        // A body the message must not have follows a false head (RFC 9112 §6.3 rule 1).
        .declared_only => if (body.false_value != .none) world.append(plain),
        .fixed, .fixed_list => fixed(world, body),
        .close_delimited => world.append(plain),
        .chunked => chunks(world, plain, body.false_value),
        .coded_chunked => chunks(world, stream_of(body), body.false_value),
        .coded_close => {
            world.append(stream_of(body));
            if (body.false_value == .stream_trailing) world.append(stream_trailing);
        },
    }
}

fn fixed(world: *World, body: Body) void {
    const len = switch (body.false_value) {
        .length_short => body.len - 1,
        .length_long => @min(body.len + 1, h11_hostile_world.payload.len),
        else => body.len,
    };
    world.append(h11_hostile_world.payload[0..len]);
}

/// The coded stream of `body`, or its first part when the stream ends before its end.
fn stream_of(body: Body) []const u8 {
    if (body.false_value == .stream_cut) return body.stream[0 .. body.stream.len / stream_cut_divisor];
    return body.stream;
}

/// Writes `data` as a chunked body (RFC 9112 §7.1): chunks of lengths the seed draws, the last
/// chunk, and a trailer section.
fn chunks(world: *World, data: []const u8, false_value: False) void {
    var rest = data;
    var chunk_false: False = if (false_value == .chunk_false or false_value == .chunk_size_past) false_value else .none;
    for (0..limits.chunks_max) |_| {
        if (rest.len == 0) break;
        const len: usize = @intCast(world.random.between(1, rest.len));
        chunk(world, rest[0..len], chunk_false);
        chunk_false = .none;
        rest = rest[len..];
    }
    if (rest.len > 0) chunk(world, rest, .none);
    // A body of no bytes has no chunk to make false, so a false line stands where one would.
    if (chunk_false != .none) chunk(world, stream_trailing, chunk_false);
    if (false_value == .stream_trailing) chunk(world, stream_trailing, .none);
    if (false_value == .no_last_chunk) return;
    world.append(world.pick([]const u8, &last_chunks));
    world.append("\r\n");
    if (false_value == .trailer_false) {
        world.append(world.pick([]const u8, &trailers_false));
        if (world.coin()) world.append_fill('a', limits.fill_trailers);
    } else {
        world.append(world.pick([]const u8, &trailers));
    }
    world.append("\r\n");
}

/// Writes one chunk of `data`: its size in hexadecimal, an extension, a CRLF, the data and a CRLF.
fn chunk(world: *World, data: []const u8, false_value: False) void {
    assert(data.len > 0);
    if (false_value == .chunk_size_past) return chunk_past(world, data);
    if (false_value == .chunk_false) return chunk_false_of(world, data);
    append_hex(world, data.len);
    world.append(world.pick([]const u8, &extensions));
    world.append("\r\n");
    world.append(data);
    world.append("\r\n");
}

/// Writes one chunk of `data` under a chunk-size that 64 bits do not hold.
fn chunk_past(world: *World, data: []const u8) void {
    world.append(world.pick([]const u8, &sizes_past));
    world.append("\r\n");
    world.append(data);
    world.append("\r\n");
}

fn chunk_false_of(world: *World, data: []const u8) void {
    const kind: ChunkFalse = @enumFromInt(world.random.below(std.meta.fields(ChunkFalse).len));
    switch (kind) {
        .size_more => append_hex(world, data.len + 1),
        .size_less => append_hex(world, data.len - 1),
        .size_text => world.append(world.pick([]const u8, &sizes_false)),
        .line_long => {
            append_hex(world, data.len);
            world.append(";");
            world.append_fill('a', limits.fill_chunk_line);
        },
        .data_end => append_hex(world, data.len),
    }
    world.append("\r\n");
    world.append(data);
    world.append(if (kind == .data_end) world.pick([]const u8, &data_ends_false) else "\r\n");
}

fn append_decimal(world: *World, value: usize) void {
    var digits: [digits_max]u8 = undefined;
    world.append(std.fmt.bufPrint(&digits, "{d}", .{value}) catch unreachable);
}

/// Writes a chunk-size: hexadecimal digits of either case, with or without leading zeros (RFC
/// 9112 §7.1).
fn append_hex(world: *World, value: usize) void {
    var digits: [digits_max]u8 = undefined;
    if (world.coin()) return world.append(std.fmt.bufPrint(&digits, "{x}", .{value}) catch unreachable);
    world.append(std.fmt.bufPrint(&digits, "00{X}", .{value}) catch unreachable);
}
