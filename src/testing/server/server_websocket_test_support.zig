//! What the tests of the `--routes websocket` mode share (`server_websocket_test.zig`): a
//! tunnel to one worker with no socket (`server_worker_test_support.zig`), and its client.
//!
//! A client's `websocket.Connection` writes each frame with its mask. A test hands the worker
//! those frames in runs of a length it names, so that a run cuts a frame at each place. It then
//! reads what the worker holds to send: each echo, and the frames that hold it. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const websocket = @import("websocket");
const constants = @import("../constants.zig");
const cpu = @import("../cpu.zig");
const server_mode = @import("server_mode.zig");
const server_worker = @import("server_worker.zig");
const support = @import("server_worker_test_support.zig");

const testing = std.testing;
const Kind = websocket.Kind;

/// The handshake of a tunnel to the route at `path`, before its last line.
fn upgrade_of(comptime path: []const u8) []const u8 {
    return "GET " ++ path ++ " HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" ++
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
}
const offer = "Sec-WebSocket-Extensions: " ++ websocket.deflate.offer ++ "\r\n";
const switched = "HTTP/1.1 101 ";
/// The masking key of each frame of the client: RFC 6455 §5.7's.
const mask_key: websocket.frame.MaskKey = "\x37\xfa\x21\x3d".*;

pub const message_len_max = constants.websocket.message_len_max;
/// The most bytes of payload in one frame of an echo.
pub const payload_len_max = constants.websocket.frame_payload_len;
/// The most bytes of one run: what the worker's socket reads at once.
pub const run_len_max: usize = constants.wire_read_len;
/// Space for the frames a test's client writes before it hands them, and for what the worker
/// sends back: the longest message this many times.
const messages_held_max = 4;
const frames_len_max = messages_held_max * message_len_max;
/// Space for the bytes of a compressed echo that one call inflates.
const decoded_len = 4096;
/// Calls that one message takes at most: of `write_data` for a frame of the client, of
/// `receive` for an echo, and sends of the worker for one run.
const writes_max = 4;
const passes_max = 256;
const sends_max = 64;
/// The frames that hold one echo, at most.
const echo_frames_max = message_len_max / payload_len_max + writes_max;

const Decoders = websocket.deflate.Pool(.{ .count = 1 });

comptime {
    // One run holds a frame with the longest payload of an echo's frame, whole.
    assert(run_len_max >= payload_len_max + websocket.frame.header_len(payload_len_max, true));
}

/// The client of the test that runs, and the bytes it holds.
var client: websocket.Connection align(@alignOf(websocket.Connection)) = undefined;
var decoders: Decoders align(@alignOf(Decoders)) = .{};
var encoder: websocket.deflate.Encoder align(@alignOf(websocket.deflate.Encoder)) = undefined;
/// The frames the client wrote, and how many of their bytes `hand_part` handed.
var frames: [frames_len_max]u8 = undefined;
pub var frames_len: usize = 0;
var handed_len: usize = 0;
/// The bytes the worker sent, and how many of them the client read.
pub var sent: [frames_len_max]u8 = undefined;
pub var sent_len: usize = 0;
pub var read_len: usize = 0;
/// The Pongs the client read, and the payload of the Ping that each answers.
pub var pongs: usize = 0;
pub const ping_payload = "between";
pub var ping_expected: []const u8 = ping_payload;
/// The bytes of each message a test sends.
var plain: [message_len_max]u8 = undefined;

/// A worker in the mode, and its one socket.
pub const Tunnel = struct {
    worker: *server_worker.Worker,
    index: usize,
};

/// Starts worker 0 in the `--routes websocket` mode, and opens a tunnel to `GET /echo`, with
/// permessage-deflate when `deflate` asks. The test sets the mode back. Test-only.
pub fn open(deflate: bool) !Tunnel {
    return open_route("/echo", deflate);
}

/// Opens a tunnel as `open` does, to the route at `path`. Test-only.
pub fn open_route(comptime path: []const u8, deflate: bool) !Tunnel {
    server_mode.routes_mode = .websocket;
    const worker = try support.fresh_worker();
    const index = support.accept(worker, 0);
    const upgrade = comptime upgrade_of(path);
    const request = if (deflate) upgrade ++ offer ++ "\r\n" else upgrade ++ "\r\n";
    support.deliver(worker, index, request, constants.tick_ns);
    const answer = support.staged(worker, index);
    try testing.expectStringStartsWith(answer, switched);
    try testing.expectEqual(deflate, std.mem.find(u8, answer, websocket.deflate.name) != null);
    support.send_took(worker, index, answer.len);
    decoders.init();
    client.init(.{
        .role = .client,
        .message_len_max = message_len_max,
        .deflate = if (deflate) .{} else null,
        .decoders = if (deflate) decoders.storage() else null,
        .cpu_features = cpu.features(),
    });
    frames_len = 0;
    handed_len = 0;
    sent_len = 0;
    read_len = 0;
    pongs = 0;
    flood_read_len = 0;
    flood_sent_len = 0;
    return .{ .worker = worker, .index = index };
}

/// Where the body's writer of the tunnel's response writes next in the response's memory. It
/// moves by each byte that leaves through the writer, and stays for a byte that the route wrote
/// where the connection's next bytes go (decision 195). A fresh worker's first request takes
/// the pool's first entry. Test-only.
pub fn writer_start(tunnel: Tunnel) usize {
    const response = &tunnel.worker.session.routes.websocket.entries[0].response;
    assert(response.writer.end == 0);
    return @intFromPtr(response.writer.buffer.ptr);
}

/// The runs of the tunnel's response that wait for the engine. Test-only.
pub fn runs_waiting(tunnel: Tunnel) usize {
    const response = &tunnel.worker.session.routes.websocket.entries[0].response;
    return response.piece_count - response.piece_sent;
}

/// Hands the worker each of the client's frames in one run, and takes nothing of what it
/// sends: `take_sent` does. Test-only.
pub fn hand_held(tunnel: Tunnel) void {
    assert(frames_len > handed_len and frames_len - handed_len <= run_len_max);
    support.deliver(tunnel.worker, tunnel.index, frames[handed_len..frames_len], constants.tick_ns);
    frames_len = 0;
    handed_len = 0;
}

/// The client of `flood_turn`. It sends the one frame that `frames` holds, over and over, and
/// reads each byte it is sent, which must be the one echo that `sent` holds, over and over.
/// `flood_read_len` counts the bytes of its frames that the worker's socket read, and
/// `flood_sent_len` the bytes of the echoes that the worker sent. Test-only.
pub var flood_read_len: usize = 0;
pub var flood_sent_len: usize = 0;
var flood_run: [run_len_max]u8 = undefined;

/// One turn of a loop whose client sends as fast as the worker reads, when `sends` says so:
/// the socket's receive fills the space that its input has, as `arm` submits it. Then the
/// socket's send takes each byte in flight. Test-only.
pub fn flood_turn(tunnel: Tunnel, sends: bool) !void {
    const socket = &tunnel.worker.sockets[tunnel.index];
    const frame = frames[0..frames_len];
    const free = run_len_max - socket.unread().len;
    if (sends and free > 0) {
        for (flood_run[0..free], flood_read_len..) |*octet, at| octet.* = frame[at % frame.len];
        support.deliver(tunnel.worker, tunnel.index, flood_run[0..free], constants.tick_ns);
        flood_read_len += free;
    }
    const staged = support.staged(tunnel.worker, tunnel.index);
    if (staged.len == 0) return;
    const echo = sent[0..sent_len];
    for (staged, flood_sent_len..) |octet, at| try testing.expectEqual(echo[at % echo.len], octet);
    flood_sent_len += staged.len;
    support.send_took(tunnel.worker, tunnel.index, staged.len);
}

/// `len` bytes that no period of a frame or of a key repeats. Test-only.
pub fn bytes_of(len: usize) []const u8 {
    const period = 251;
    for (plain[0..len], 0..) |*octet, index| octet.* = @intCast(index % period);
    return plain[0..len];
}

/// `len` bytes of text, which compress. Test-only.
pub fn text_of(len: usize) []const u8 {
    const words = "colibri echoes each message. ";
    for (plain[0..len], 0..) |*octet, index| octet.* = words[index % words.len];
    return plain[0..len];
}

/// Adds one frame of a message to the client's frames, with `payload` whole. A compressed
/// message's last frame may be two: an encoder may end a message with a frame of its own.
/// Test-only.
pub fn add_frame(kind: Kind, payload: []const u8, last: bool, compress: bool) !void {
    const coder: ?*websocket.deflate.Encoder = if (compress) &encoder else null;
    var rest = payload;
    for (0..writes_max) |_| {
        const wrote = try client.write_data(frames[frames_len..], rest, .{ .kind = kind, .last = last, .mask_key = mask_key, .encoder = coder });
        frames_len += wrote.written;
        rest = rest[wrote.consumed..];
        if (rest.len == 0 and (wrote.ended or !last)) return;
    }
    return error.TestUnexpectedResult;
}

/// Adds a Ping with `payload` to the client's frames. Test-only.
pub fn add_ping(payload: []const u8) !void {
    frames_len += try client.write_ping(frames[frames_len..], payload, mask_key);
}

/// Hands the worker the next `len` bytes of the client's frames in one run, and takes what it
/// sends. `hand` hands the rest. Test-only.
pub fn hand_part(tunnel: Tunnel, len: usize) !void {
    assert(len > 0 and len <= run_len_max and len <= frames_len - handed_len);
    support.deliver(tunnel.worker, tunnel.index, frames[handed_len..][0..len], constants.tick_ns);
    handed_len += len;
    try take_sent(tunnel);
}

/// The worker's time passes to `now_ns`, so each timer due by then fires, and the test takes
/// what the worker sends. Test-only.
pub fn pass_time(tunnel: Tunnel, now_ns: u64) !void {
    server_worker.handle(tunnel.worker, &.{}, tunnel.worker.session.deadline_ns(), now_ns);
    try take_sent(tunnel);
}

/// Hands the worker the client's frames in runs of `run_len` bytes, and takes what it sends
/// after each run. Test-only.
pub fn hand(tunnel: Tunnel, run_len: usize) !void {
    assert(run_len > 0 and run_len <= run_len_max);
    var offset: usize = handed_len;
    // Bounded: each pass hands one byte at least.
    for (0..frames_len) |_| {
        if (offset == frames_len) break;
        const len = @min(run_len, frames_len - offset);
        support.deliver(tunnel.worker, tunnel.index, frames[offset..][0..len], constants.tick_ns);
        offset += len;
        try take_sent(tunnel);
    }
    assert(offset == frames_len);
    frames_len = 0;
    handed_len = 0;
}

/// Takes each byte the worker holds to send. Test-only.
pub fn take_sent(tunnel: Tunnel) !void {
    for (0..sends_max) |_| {
        const staged = support.staged(tunnel.worker, tunnel.index);
        if (staged.len == 0) return;
        @memcpy(sent[sent_len..][0..staged.len], staged);
        sent_len += staged.len;
        support.send_took(tunnel.worker, tunnel.index, staged.len);
    }
    return error.TestUnexpectedResult;
}

/// What the frames of the next message in `sent` are.
pub const Framing = struct {
    /// The data frames that hold the message, and the payload of the first.
    count: usize,
    first_payload_len: u64,
    /// The first frame's "Per-Message Compressed" bit (RFC 7692 §6.1).
    compressed: bool,
};

/// Reads the headers of the next message's frames, from the place the client read to. A
/// server masks no frame (RFC 6455 §5.1), so the headers are as the worker wrote them.
/// Test-only.
pub fn framing_of_next() !Framing {
    var framing: Framing = .{ .count = 0, .first_payload_len = 0, .compressed = false };
    var at = read_len;
    for (0..echo_frames_max) |_| {
        const read = (try websocket.frame.read_header(sent[at..sent_len])) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(null, read.header.mask_key);
        at += read.len + @as(usize, @intCast(read.header.payload_len));
        // A Pong may stand before a message, or between its frames (RFC 6455 §5.4).
        if (read.header.opcode.is_control()) continue;
        if (framing.count == 0) {
            framing.first_payload_len = read.header.payload_len;
            framing.compressed = read.header.rsv1;
        }
        framing.count += 1;
        if (read.header.fin) return framing;
    }
    return error.TestUnexpectedResult;
}

/// Requires the bytes of one `data` event to be the next bytes of `expected`, and returns the
/// bytes of the message read so far. Test-only.
pub fn expect_data(expected: []const u8, echo_len: usize, bytes: []const u8) !usize {
    try testing.expect(bytes.len <= expected.len - echo_len);
    try testing.expectEqualSlices(u8, expected[echo_len..][0..bytes.len], bytes);
    return echo_len + bytes.len;
}

/// Reads the next message the worker sent with the client's connection, and requires it to be
/// `expected`, of `kind`. It counts each Pong before the message's end. Test-only.
pub fn expect_message(kind: Kind, expected: []const u8) !void {
    var decoded: [decoded_len]u8 = undefined;
    var echo_len: usize = 0;
    for (0..passes_max) |_| {
        const received = try client.receive(sent[read_len..sent_len], &decoded);
        read_len += received.consumed;
        const event = received.event orelse {
            // The worker sent less than a whole message.
            try testing.expect(received.consumed > 0);
            continue;
        };
        switch (event) {
            .message => |got| try testing.expectEqual(kind, got),
            .data => |bytes| echo_len = try expect_data(expected, echo_len, bytes),
            .end => return testing.expectEqual(expected.len, echo_len),
            .pong => |payload| try count_pong(payload),
            .ping, .close => return error.TestUnexpectedResult,
        }
    }
    return error.TestUnexpectedResult;
}

/// Counts a Pong, which returns the Ping's payload (RFC 6455 §5.5.3). Test-only.
pub fn count_pong(payload: []const u8) !void {
    try testing.expectEqualStrings(ping_expected, payload);
    pongs += 1;
}

/// Reads what the worker sent after the last echo, which holds Pongs alone. Test-only.
pub fn read_pongs() !void {
    var decoded: [decoded_len]u8 = undefined;
    for (0..passes_max) |_| {
        if (read_len == sent_len) return;
        const received = try client.receive(sent[read_len..sent_len], &decoded);
        read_len += received.consumed;
        const event = received.event orelse return error.TestUnexpectedResult;
        if (event != .pong) return error.TestUnexpectedResult;
        try count_pong(event.pong);
    }
    return error.TestUnexpectedResult;
}

/// Requires the next message the worker sent to be `expected`, of `kind`, in `frame_count`
/// data frames, the first with `first_payload_len` bytes and no compression. Test-only.
pub fn expect_echo(kind: Kind, expected: []const u8, frame_count: usize, first_payload_len: usize) !void {
    const framing = try framing_of_next();
    try testing.expectEqual(frame_count, framing.count);
    try testing.expectEqual(@as(u64, first_payload_len), framing.first_payload_len);
    try testing.expect(!framing.compressed);
    try expect_message(kind, expected);
}

/// Requires the client to have read each byte the worker sent, and empties what it sent.
/// Test-only.
pub fn expect_all_read() !void {
    try testing.expectEqual(sent_len, read_len);
    sent_len = 0;
    read_len = 0;
}

/// The frames an echo of `len` bytes takes with no compression: `payload_len_max` bytes each,
/// and the rest in the last (RFC 6455 §5.4). Test-only.
pub fn frames_of(len: usize) usize {
    return @max(1, std.math.divCeil(usize, len, payload_len_max) catch unreachable);
}

/// Sends one message in one frame, in runs of `run_len` bytes, and requires its echo.
/// Test-only.
pub fn expect_round(tunnel: Tunnel, kind: Kind, message: []const u8, run_len: usize) !void {
    try add_frame(kind, message, true, false);
    try hand(tunnel, run_len);
    try expect_echo(kind, message, frames_of(message.len), @min(message.len, payload_len_max));
    try expect_all_read();
}
