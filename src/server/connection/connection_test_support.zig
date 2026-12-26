//! What the server's tests share: the connection they drive, the buffers it reads and writes, and
//! for the TLS tests a colibri client over the test identity of `src/testing/testdata/`. The
//! session sources are SplitMix64 from a seed, so every run draws the same bytes. Test-only.
const std = @import("std");
const tls = @import("tls");
const tls_provider = @import("tls_provider");
const testdata = @import("testdata");
const connection_module = @import("connection.zig");

const http = @import("http");
const event = @import("../event.zig");
const alt_svc = @import("../alt_svc.zig");
const coding_pool = @import("../coding/coding_pool.zig");
const stdx = @import("stdx");
const gzip = stdx.compress.gzip;
const zlib = stdx.compress.zlib;

const Connection = connection_module.Connection;
const Config = connection_module.Config;
const TlsSession = @import("tls_session.zig").TlsSession;
pub const ConnectionResult = connection_module.ConnectionResult;
pub const Field = connection_module.Field;
pub const server_constants = @import("../constants.zig");
pub const Request = event.Request;
pub const Trailers = event.Trailers;
pub const ResponseBody = event.ResponseBody;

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

pub const chain = [_][]const u8{ leaf, root };
/// The test identity as a server holds it: the chain and its key.
pub const identities = [_]tls.Identity{.{ .chain = &chain, .key = &key }};
pub const anchors = [_]tls.Anchor{.{ .subject = root_name, .spki = root_spki }};
pub const cookie_key: [tls.constants.protocol.server_key_len]u8 = @splat(cookie_key_octet);
const cookie_key_octet: u8 = 0x07;

/// The ALPN lists: the server's preference, h2 first (decision 88), and each a client offers.
pub const protocols_both = [_][]const u8{ "h2", "http/1.1" };
pub const protocols_h11 = [_][]const u8{"http/1.1"};
pub const protocols_h2 = [_][]const u8{"h2"};

/// The h3 endpoint the next `start_cleartext` or `start_tls` has the connection advertise, or
/// null. A test that sets it clears it when it ends.
pub var alternative: ?alt_svc.Alternative align(@alignOf(?alt_svc.Alternative)) = null;
pub const Alternative = alt_svc.Alternative;

/// The limits the next `start_cleartext` gives its connection. A test that sets them sets them
/// back to `.{}` when it ends.
pub var limits: Limits align(@alignOf(Limits)) = .{};
pub const Limits = @FieldType(Config, "limits");

/// The connection the tests drive, its configuration, and what it sends, outside any stack frame.
pub var connection: Connection align(@alignOf(Connection)) = undefined;
pub var config: Config align(@alignOf(Config)) = .{ .cpu_features = .none() };
/// The TLS session a connection of the tests over TLS runs in (decision 167).
pub var tls_session: TlsSession align(@alignOf(TlsSession)) = undefined;
pub var output: [output_len]u8 = undefined;
pub var input: [input_len]u8 = undefined;

/// Space for everything one test's connection sends, and for what its peer sends.
pub const output_len: usize = 65_536;
pub const input_len: usize = 65_536;

/// A cleartext connection speaking `protocol`, with nothing read or written: its configuration
/// allows that version alone, so the connection speaks it from the start (decision 117).
pub fn start_cleartext(protocol: connection_module.Protocol) !void {
    config = .{ .cpu_features = .none(), .protocols = only(protocol), .h3_alternative = alternative, .limits = limits };
    try connection.init(&config, null, 0, 0);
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

pub const Protocols = @import("../protocols.zig").Protocols;

/// The encoder pool the coding tests give a connection, and the codings it applies, gzip first
/// (decision 101).
pub const Pool = coding_pool.EncoderPool(.{ .count = pool_encoders, .level = pool_level });
pub var pool: Pool align(@alignOf(Pool)) = undefined;
pub const codings = [_]http.content_coding.Coding{ .gzip, .deflate };
const pool_encoders: usize = 2;
const pool_level: u4 = 1;

/// A cleartext connection speaking `protocol` that codes content with `pool`, every encoder free.
pub fn start_coding(protocol: connection_module.Protocol) !void {
    try start_coding_on(protocol, .none());
}

/// As `start_coding`, with a configuration that states `cpu_features` (decision 169).
pub fn start_coding_on(protocol: connection_module.Protocol, cpu_features: coding_pool.CpuFeatures) !void {
    pool.init();
    config = .{ .cpu_features = cpu_features, .protocols = only(protocol), .codings = &codings, .encoders = pool.encoders() };
    try connection.init(&config, null, 0, 0);
}

/// The gzip encoder of the pool's slot `index`, whose checksum path shows the CPU features it
/// started with.
pub fn pool_gzip(index: usize) *gzip.Encoder(.{ .level = pool_level }) {
    return @ptrCast(@alignCast(&pool.slots[index].encoder));
}

/// The decoders the coding tests read coded content back with, and where they decode it.
pub var gzip_decoder: gzip.Decoder align(@alignOf(gzip.Decoder)) = undefined;
pub var zlib_decoder: zlib.Decoder align(@alignOf(zlib.Decoder)) = undefined;
pub var decoded: [coded_len_max]u8 = undefined;

/// Content deflate cannot shrink, several rings long, so its coded bytes pass the ring's end.
pub var incompressible: [incompressible_len]u8 = undefined;
pub const incompressible_len: usize = incompressible_rings * server_constants.limits.encoder_ring_len;
/// The most bytes a coding test sends or decodes: the content and a ring more.
pub const coded_len_max: usize = (incompressible_rings + 1) * server_constants.limits.encoder_ring_len;
const incompressible_rings: usize = 3;

/// `coded` decoded as `coding`, whole.
pub fn decode(coding: http.content_coding.Coding, coded: []const u8) ![]const u8 {
    const whole = switch (coding) {
        .gzip => blk: {
            gzip_decoder.init(.none());
            break :blk try gzip_decoder.decode_all(coded, &decoded);
        },
        .deflate => blk: {
            zlib_decoder.init(.none());
            break :blk try zlib_decoder.decode_all(coded, &decoded);
        },
        // The server encodes `gzip` and `deflate` alone (decision 101 as amended).
        .zstd, .br => unreachable,
    };
    return decoded[0..whole.written];
}

/// Fills `incompressible` from the tests' source.
pub fn fill_incompressible() void {
    var source: Stream = .{ .state = seed };
    source.random().bytes(&incompressible);
}

/// Copies `octets` into the test input and reads one event from it.
pub fn receive_copy(octets: []const u8) !ConnectionResult {
    @memcpy(input[0..octets.len], octets);
    return connection.receive(input[0..octets.len], now_ns);
}

/// Reads the `done` event of request `id`, which comes before anything more is read (decision
/// 103).
pub fn expect_done(id: u64) !void {
    const received = try connection.receive(&.{}, now_ns);
    try std.testing.expectEqual(0, received.consumed);
    try std.testing.expectEqual(id, received.event.?.done.id.number);
}

/// The connection's unsent bytes, sent in one call.
pub fn drain() []const u8 {
    const written = connection.send(&output, now_ns);
    std.debug.assert(connection.output_len == 0);
    return output[0..written];
}

/// The type of a context's random source, `stdx.crypto.Context.random`.
pub const RandomSource = @FieldType(stdx.crypto.Context, "random");

/// The source the sessions of the tests draw from.
pub var stream: Stream align(@alignOf(Stream)) = .{ .state = seed };

/// The seed the tests use.
pub const seed: u64 = 0x7365_7276_6572_2121;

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

/// The TLS configurations and the client the TLS tests run against the connection.
pub var server_config: tls.record.ServerConfig align(@alignOf(tls.record.ServerConfig)) = undefined;
pub var client_config: tls.record.ClientConfig align(@alignOf(tls.record.ClientConfig)) = undefined;
pub var client: tls.record.Client align(@alignOf(tls.record.Client)) = undefined;

/// What the client has not read yet, and the plaintext it opened.
pub var to_client: [output_len]u8 = undefined;
pub var to_client_len: usize = 0;
pub var opened: [output_len]u8 = undefined;

/// Calls each side makes before a handshake in memory must have completed.
const handshake_rounds_max: usize = 8;

/// A TLS connection whose server offers `server_protocols` and whose client offers
/// `client_protocols`, with the handshake run until both sides complete it.
pub fn start_tls(server_protocols: []const []const u8, client_protocols: []const []const u8) !void {
    try begin_tls(server_protocols, client_protocols);
    try run_handshake();
}

/// The connection and the client of `start_tls`, before either has sent anything.
pub fn begin_tls(server_protocols: []const []const u8, client_protocols: []const []const u8) !void {
    set_timing();
    try server_config.init(.{
        .identities = &identities,
        .cookie_key = &cookie_key,
        .alpn = server_protocols,
        .crypto = crypto,
    });
    try client_config.init(.{
        .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = "localhost" } },
        .alpn = client_protocols,
        .crypto = crypto,
    });
    config = .{ .cpu_features = .none(), .tls = &server_config, .h3_alternative = alternative };
    try connection.init(&config, &tls_session, now_seconds, 0);
    try client.start(&client_config, now_seconds, null);
    to_client_len = 0;
    client_saw_alert = false;
}

/// Moves the flights between the client and the connection until the client completes.
pub fn run_handshake() !void {
    var to_server_len: usize = 0;
    for (0..handshake_rounds_max) |_| {
        if (!client.state.completed) {
            const progress = try client.handshake(to_client[0..to_client_len], input[to_server_len..]);
            take_to_client(progress.consumed);
            to_server_len += progress.written;
        }
        const received = connection.receive(input[0..to_server_len], now_ns) catch return error.TestUnexpectedResult;
        @memmove(input[0 .. to_server_len - received.consumed], input[received.consumed..to_server_len]);
        to_server_len -= received.consumed;
        to_client_len += connection.send(to_client[to_client_len..], now_ns);
        if (client.state.completed and connection.protocol() != null) return;
    }
    return error.TestUnexpectedResult;
}

/// Drops the first `consumed` bytes of what the client has not read.
pub fn take_to_client(consumed: usize) void {
    @memmove(to_client[0 .. to_client_len - consumed], to_client[consumed..to_client_len]);
    to_client_len -= consumed;
}

/// Seals `plaintext` into the test input from `offset` as the client's records, starting a
/// record, and returns the offset after them.
pub fn seal_all(offset: usize, plaintext: []const u8) !usize {
    const provider = client.provider();
    var sealed_len: usize = offset;
    var taken: usize = 0;
    // Bounded: each record takes at least one byte of plaintext.
    for (0..plaintext.len) |_| {
        if (taken == plaintext.len) break;
        // The provider seals the plaintext where it lies, after a record's header (decision 182).
        const space = input[sealed_len..];
        const chunk = @min(plaintext.len - taken, provider.writable_len(space.len));
        if (chunk == 0) return error.NoSpaceLeft;
        @memcpy(space[tls_provider.constants.protocol.record_header_len..][0..chunk], plaintext[taken..][0..chunk]);
        sealed_len += try provider.encrypt_record(space, chunk);
        taken += chunk;
    }
    return sealed_len;
}

/// Seals `plaintext` as the client's records and reads one event from them.
pub fn receive_sealed(plaintext: []const u8) !ConnectionResult {
    const sealed_len = try seal_all(0, plaintext);
    return connection.receive(input[0..sealed_len], now_ns);
}

/// Sends the connection's unsent bytes to the client, and opens every whole record of them.
pub fn open_sent() ![]const u8 {
    to_client_len += connection.send(to_client[to_client_len..], now_ns);
    const provider = client.provider();
    var gathered: usize = 0;
    for (0..output_len) |_| {
        const record = provider.decrypt_record(to_client[0..to_client_len], opened[gathered..]) catch |failure| {
            // The client reads a close_notify as the end of the data, and nothing after it.
            if (failure == error.TlsFailed) break;
            return failure;
        };
        if (record.content == .incomplete) break;
        take_to_client(record.consumed);
        gathered += record.plaintext_len;
        // RFC 9846 §6.1: the close_notify is the last record the connection sends.
        if (record.content == .alert) {
            client_saw_alert = true;
            break;
        }
    }
    return opened[0..gathered];
}

/// Whether the client opened an alert, such as the connection's close_notify.
pub var client_saw_alert: bool = false;

/// The content type of an alert record (RFC 9846 §5.1).
pub const content_alert: u8 = 21;
/// A TLS record's header: its content type, version and length (RFC 9846 §5.1).
pub const record_header_len: usize = tls_provider.constants.protocol.record_header_len;
