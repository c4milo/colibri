//! What the client's tests share: the connection they drive, the exchanges it carries, and a peer
//! in the same process that answers it: h2's or h11's server side in cleartext, and over TLS a
//! `tls.record.Server` over the test identity of `src/testing/testdata/`. The session sources are
//! SplitMix64 from a seed, so every run draws the same bytes. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const h11 = @import("h11");
const http = @import("http");
const h2 = @import("h2");
const tls = @import("tls");
const stdx = @import("stdx");
const testdata = @import("testdata");
const connection_module = @import("connection.zig");
const event = @import("../event.zig");
const client_constants = @import("../constants.zig");
const slots_module = @import("../slots.zig");
const coding_support = @import("../coding_test_support.zig");

pub const Connection = connection_module.Connection;
pub const Config = connection_module.Config;
pub const Request = event.Request;
pub const Response = event.Response;
pub const Event = event.Event;
pub const Header = event.Header;

pub const leaf = testdata.leaf;
pub const root = testdata.root;
pub const root_name = testdata.root_name;
pub const root_spki = testdata.root_spki;
pub const private_key: *const [tls.constants.protocol.p256_private_key_len]u8 = testdata.private_key;
pub const public_key: *const [tls.constants.protocol.p256_public_key_len]u8 = testdata.public_key;

/// The test identity's key, as `tls.pem.key` fills it from `identity.key.pem` (decision 147).
pub const key: tls.Key = p256_key: {
    var filled: tls.Key = .{ .scheme = .ecdsa_secp256r1_sha256 };
    @memcpy(filled.private_key[0..private_key.len], private_key);
    @memcpy(filled.public_key[0..public_key.len], public_key);
    break :p256_key filled;
};

/// The instant the tests judge the chain at. Any instant inside the identity's validity works,
/// from `testdata.not_before_seconds` to `testdata.not_after_seconds`.
pub const now_seconds: u64 = testdata.now_seconds;
/// The context the tests' TLS values hold (decision 175): the build target's CPU features, since a
/// test runs where it was built, and the stream the sessions draw from. No test's result depends
/// on the features.
pub const crypto: stdx.crypto.Context = stdx.crypto.init(.target(), stream.random());

/// Sets PSTATE.DIT on the test's thread where the core has FEAT_DIT, as a program does on each
/// thread that runs TLS (decision 175), so stdx states the thread's timing to chapulin on arm64
/// and a session runs AES-GCM there as it does on x86-64. Elsewhere it does nothing.
pub fn set_timing() void {
    _ = stdx.platform.set_data_independent_timing(stdx.platform.CpuFeatures.detect(), true);
}
/// The instant each call passes, in nanoseconds. The tests hold it still.
pub const now_ns: u64 = 1_000_000;
pub const authority = "localhost";

/// A request and the response it gets, as one test places them. A program places the two apart,
/// and the tests keep them side by side (decision 124). Test-only.
pub const Exchange = struct {
    request: Request,
    response: Response = .{},
};

pub const chain = [_][]const u8{ leaf, root };
/// The test identity as a server holds it: the chain and its key.
pub const identities = [_]tls.Identity{.{ .chain = &chain, .key = &key }};
pub const anchors = [_]tls.Anchor{.{ .subject = root_name, .spki = root_spki }};
pub const cookie_key: [tls.constants.protocol.server_key_len]u8 = @splat(cookie_key_octet);
pub const ticket_key: [tls.constants.protocol.server_key_len]u8 = @splat(ticket_key_octet);
const cookie_key_octet: u8 = 0x07;
const ticket_key_octet: u8 = 0x0b;

/// The ALPN lists: the client's preference, h2 first (decision 88), and each a server selects from.
pub const protocols_both = [_][]const u8{ "h2", "http/1.1" };
pub const protocols_h11 = [_][]const u8{"http/1.1"};
pub const protocols_h2 = [_][]const u8{"h2"};

/// Space for everything one test's connection sends, and for what its peer sends.
pub const buffer_len: usize = 262_144;
/// Events one test collects at most, and rounds of moving bytes it takes at most.
pub const events_max: usize = 64;
const rounds_max: usize = 64;

/// The connection the tests drive, its configuration, and the bytes in flight each way, outside
/// any stack frame.
pub var connection: Connection align(@alignOf(Connection)) = undefined;
/// The slots of the connection's exchanges, which the pool gives a connection it runs (decision
/// 184): the count of a `Config` that names none.
pub var slots: [client_constants.limits.requests_max]slots_module.Slot align(@alignOf(slots_module.Slot)) = undefined;
pub var config: Config align(@alignOf(Config)) = .{ .cpu_features = .none(), .authority = authority };
pub var to_peer: [buffer_len]u8 = undefined;
pub var to_peer_len: usize = 0;
pub var to_client: [buffer_len]u8 = undefined;
pub var to_client_len: usize = 0;
/// The events the last `drive` collected, in order.
pub var events: [events_max]Event align(@alignOf(Event)) = undefined;
pub var events_len: usize = 0;

/// The peers: h2's and h11's server side, and the TLS server under either.
pub var peer_h2: h2.Connection align(@alignOf(h2.Connection)) = undefined;
pub var peer_h11: h11.Connection align(@alignOf(h11.Connection)) = undefined;

/// A cleartext connection speaking `protocol`, and a peer of the same protocol, with nothing read
/// or written.
pub fn start_cleartext(protocol: connection_module.Protocol) !void {
    try start_configured(.{ .cpu_features = .none(), .authority = authority, .protocols = only(protocol) });
}

/// The versions that allow `protocol` alone among those a TCP connection speaks.
pub fn only(protocol: connection_module.Protocol) Protocols {
    return switch (protocol) {
        .h11 => .{ .h2 = false },
        .h2 => .{ .h11 = false },
        // RFC 9114 §3.1: a TCP connection never speaks h3.
        .h3 => unreachable,
    };
}

const protocols_module = @import("../protocols.zig");
pub const Protocols = protocols_module.Protocols;

/// The decoder pool the coding tests give a connection, and the codings it offers, gzip first
/// (decision 101).
pub const Pool = h11.coding.Pool(.{ .count = pool_decoders });
pub var pool: Pool align(@alignOf(Pool)) = .{};
pub const codings = [_]http.content_coding.Coding{ .gzip, .deflate };
pub const pool_decoders: usize = 2;

/// As `start_cleartext`, with the client offering `codings` and decoding with `pool`, every
/// decoder free.
pub fn start_coding(protocol: connection_module.Protocol) !void {
    try start_offering(protocol, &codings);
}

/// As `start_coding`, with a configuration that states `cpu_features` (decision 169).
pub fn start_coding_on(protocol: connection_module.Protocol, cpu_features: h11.coding.CpuFeatures) !void {
    pool.init();
    try start_configured(.{ .cpu_features = cpu_features, .authority = authority, .protocols = only(protocol), .codings = &codings, .decoders = pool.storage() });
}

/// As `start_coding`, with the client offering `offered`.
pub fn start_offering(protocol: connection_module.Protocol, offered: []const http.content_coding.Coding) !void {
    pool.init();
    const storage = pool.storage();
    try start_configured(.{ .cpu_features = .none(), .authority = authority, .protocols = only(protocol), .codings = offered, .decoders = storage });
}

/// As `start_offering`, with the `zstd` and `br` pools of `coding_test_support.zig` beside the
/// `gzip` one, each given when `offered` names a coding it serves, and every decoder free.
pub fn start_offering_all(protocol: connection_module.Protocol, offered: []const http.content_coding.Coding) !void {
    try start_offering_all_on(protocol, offered, .none());
}

/// As `start_offering_all`, with a configuration that states `cpu_features` (decision 169).
pub fn start_offering_all_on(protocol: connection_module.Protocol, offered: []const http.content_coding.Coding, cpu_features: h11.coding.CpuFeatures) !void {
    pool.init();
    const storage = pool.storage();
    coding_support.reset_pools();
    try start_configured(.{
        .cpu_features = cpu_features,
        .authority = authority,
        .protocols = only(protocol),
        .codings = offered,
        .decoders = if (names(offered, .gzip) or names(offered, .deflate)) storage else null,
        .zstd_decoders = if (names(offered, .zstd)) coding_support.zstd_pool.storage() else null,
        .br_decoders = if (names(offered, .br)) coding_support.br_pool.storage() else null,
    });
}

fn names(offered: []const http.content_coding.Coding, coding: http.content_coding.Coding) bool {
    return std.mem.indexOfScalar(http.content_coding.Coding, offered, coding) != null;
}

pub fn start_configured(value: Config) !void {
    config = value;
    const protocol = protocols_module.cleartext(value.protocols).?;
    try connection.init(&config, &slots, 0, null, .{});
    to_peer_len = 0;
    to_client_len = 0;
    events_len = 0;
    switch (protocol) {
        .h2 => peer_h2.init(.{ .role = .server }),
        .h11 => peer_h11.init(.{ .cpu_features = .none(), .role = .server }),
        .h3 => unreachable,
    }
}

/// Sends the client's unsent bytes to the peer's buffer.
pub fn client_send() void {
    to_peer_len += connection.send(to_peer[to_peer_len..], now_ns);
}

/// Reads what the peer sent until the client consumes nothing and reports nothing, and keeps the
/// events.
pub fn client_receive() !void {
    // Bounded: each pass consumes a byte or reports an event, and both are finite.
    for (0..buffer_len + events_max) |_| {
        const received = connection.receive(to_client[0..to_client_len], now_ns);
        @memmove(to_client[0 .. to_client_len - received.consumed], to_client[received.consumed..to_client_len]);
        to_client_len -= received.consumed;
        const reported = received.event orelse {
            if (received.consumed == 0) return;
            continue;
        };
        if (events_len == events.len) return error.TestUnexpectedResult;
        events[events_len] = reported;
        events_len += 1;
    }
    return error.TestUnexpectedResult;
}

/// The first event of `tag` the client reported, or null.
pub fn find(tag: std.meta.Tag(Event)) ?Event {
    for (events[0..events_len]) |reported| {
        if (reported == tag) return reported;
    }
    return null;
}

/// How many events of `tag` the client reported.
pub fn count(tag: std.meta.Tag(Event)) usize {
    var counted: usize = 0;
    for (events[0..events_len]) |reported| counted += @intFromBool(reported == tag);
    return counted;
}

/// The h2 peer's events, which `peer_h2_read` fills.
pub var peer_events: [events_max]h2.Event align(@alignOf(h2.Event)) = undefined;
pub var peer_events_len: usize = 0;

/// The h2 peer reads every whole frame the client sent, keeps its events, and writes what it has to
/// send.
pub fn peer_h2_read() !void {
    var consumed: usize = 0;
    for (0..rounds_max * rounds_max) |_| {
        const received = try peer_h2.receive(to_peer[consumed..to_peer_len], now_ns);
        if (received.consumed == 0) {
            if (!peer_h2.has_pending()) break;
            peer_h2_write_pending();
            continue;
        }
        consumed += received.consumed;
        if (received.event) |peer_event| {
            if (peer_events_len == peer_events.len) return error.TestUnexpectedResult;
            peer_events[peer_events_len] = peer_event;
            peer_events_len += 1;
        }
    }
    @memmove(to_peer[0 .. to_peer_len - consumed], to_peer[consumed..to_peer_len]);
    to_peer_len -= consumed;
    peer_h2_write_pending();
}

/// Writes what the h2 peer sends on its own, such as its SETTINGS and acknowledgments.
pub fn peer_h2_write_pending() void {
    to_client_len += peer_h2.write_pending(to_client[to_client_len..], now_ns);
}

/// Writes the peer's SETTINGS frame setting `id` to `value`. Test-only.
pub fn peer_setting(id: u16, value: u32) !void {
    var payload: [h2.constants.protocol.setting_len]u8 = undefined;
    var writer = h2.core.Writer.init(&payload);
    try writer.write_int_big(u16, id);
    try writer.write_int_big(u32, value);
    var frame = h2.core.Writer.init(to_client[to_client_len..]);
    try h2.frame.write_header(&frame, .{ .length = @intCast(writer.written().len), .type = .settings, .flags = 0, .stream_id = 0 });
    try frame.write_bytes(writer.written());
    to_client_len += frame.written().len;
}

/// Rounds `pump_h2` moves bytes both ways: enough for a preface, its acknowledgment, a request
/// and its answer, and the window updates of a large content.
const pump_rounds: usize = 8;

/// Moves bytes both ways a few rounds, over an h2 peer that answers nothing by itself.
pub fn pump_h2() !void {
    for (0..pump_rounds) |_| {
        client_send();
        try peer_h2_read();
        try client_receive();
    }
}

/// The h2 peer answers stream `stream_id` with `status`, `fields`, `content` and END_STREAM.
pub fn peer_h2_answer(stream_id: u32, status: u16, fields: []const h2.hpack.Field, content: []const u8) !void {
    const head_end = content.len == 0;
    to_client_len += try peer_h2.write_response(to_client[to_client_len..], stream_id, status, fields, head_end);
    if (head_end) return;
    const sent = try peer_h2.write_data(to_client[to_client_len..], stream_id, content, true);
    assert(sent.consumed == content.len);
    to_client_len += sent.written;
}

/// The h2 peer answers stream `stream_id` with `status`, `content`, and a trailer section of
/// `trailers` that ends the stream (RFC 9113 §8.1).
pub fn peer_h2_answer_trailers(stream_id: u32, status: u16, content: []const u8, trailers: []const h2.hpack.Field) !void {
    to_client_len += try peer_h2.write_response(to_client[to_client_len..], stream_id, status, &.{}, false);
    const sent = try peer_h2.write_data(to_client[to_client_len..], stream_id, content, false);
    assert(sent.consumed == content.len);
    to_client_len += sent.written;
    to_client_len += try peer_h2.write_trailers(to_client[to_client_len..], stream_id, trailers);
}

/// The h11 peer's requests, which `peer_h11_read` counts.
pub var peer_requests: usize = 0;

/// The h11 peer reads every request head and body the client sent.
pub fn peer_h11_read() !void {
    var consumed: usize = 0;
    for (0..to_peer_len + 1) |_| {
        const received = try peer_h11.receive(to_peer[consumed..to_peer_len], &.{});
        consumed += received.consumed;
        const peer_event = received.event orelse break;
        if (peer_event == .request) peer_requests += 1;
    }
    @memmove(to_peer[0 .. to_peer_len - consumed], to_peer[consumed..to_peer_len]);
    to_peer_len -= consumed;
}

/// The h11 peer answers the request it read with `status`, `fields` and `content`.
pub fn peer_h11_answer(status: u16, fields: []const Header, content: []const u8) !void {
    to_client_len += try peer_h11.write_response(to_client[to_client_len..], status, "", fields);
    if (peer_h11.writer.open()) {
        if (content.len > 0) to_client_len += try peer_h11.write_body(to_client[to_client_len..], content);
        to_client_len += try peer_h11.write_end(to_client[to_client_len..], &.{});
    }
}

/// The type of a context's random source, `stdx.crypto.Context.random`.
pub const RandomSource = @FieldType(stdx.crypto.Context, "random");

/// The source the sessions of the tests draw from.
pub var stream: Stream align(@alignOf(Stream)) = .{ .state = seed };

/// The seed the tests use.
pub const seed: u64 = 0x636c_6965_6e74_2121;

pub const Stream = struct {
    state: u64,

    /// The source a session draws from, which points at this stream: the stream outlives the
    /// session.
    pub fn random(self: *Stream) RandomSource {
        return RandomSource.init(self, fill);
    }

    fn fill(self: *Stream, buffer: []u8) void {
        for (buffer) |*octet| {
            self.state +%= increment;
            var mixed = self.state;
            mixed = (mixed ^ (mixed >> shift_first)) *% multiplier_first;
            mixed = (mixed ^ (mixed >> shift_second)) *% multiplier_second;
            octet.* = @truncate(mixed ^ (mixed >> shift_third));
        }
    }
};

/// SplitMix64's increment, multipliers and shifts.
const increment: u64 = 0x9e37_79b9_7f4a_7c15;
const multiplier_first: u64 = 0xbf58_476d_1ce4_e5b9;
const multiplier_second: u64 = 0x94d0_49bb_1331_11eb;
const shift_first: u6 = 30;
const shift_second: u6 = 27;
const shift_third: u6 = 31;
