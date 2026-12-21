//! Runs a colibri QUIC client and a colibri QUIC server against each other over chapulin, in one
//! process, until the client's stream has arrived. Part of design §8 step 9e, piece 11.
//!
//! What it proves, which the simulator's check cannot: colibri's connection completes a real
//! TLS 1.3 handshake through `tls.quic`'s `tls_provider.QuicProvider` and protects real packets
//! through its `crypto.Suite`, with every key inside chapulin (decision 48). The client verifies
//! the server's certificate chain, both select "hq-interop" by ALPN (RFC 9001 §8.1), and the
//! server reads every byte of the client's stream.
//!
//! What it does not prove is interoperability: both ends are colibri and both are chapulin, so a
//! shared misreading of an RFC passes. `tools/interop.sh` is that check.
//!
//! Datagrams move in memory, in the order each endpoint sends them, and the instant is the
//! check's own, advanced by `quic_round_ns` each round. Nothing is lost or reordered.
const std = @import("std");
const tls = @import("tls");
const quic = @import("quic");
const constants = @import("../constants.zig");
const check_file = @import("../tls/check_file.zig");
const entropy = @import("../entropy.zig");
const cpu = @import("../cpu.zig");
const keylog_module = @import("keylog.zig");
const loopback_endpoint = @import("loopback_endpoint.zig");
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Endpoint = loopback_endpoint.Endpoint;
const exit_usage = check_file.exit_usage;
const exit_failed = check_file.exit_failed;

/// The protocol the QUIC Interop Runner's transfer cases speak, which both ends select.
const alpn = "hq-interop";

/// The two endpoints and their configurations, outside any stack frame: each endpoint carries a
/// session, a pool and buffers.
var client: Endpoint align(@alignOf(Endpoint)) = undefined;
var server: Endpoint align(@alignOf(Endpoint)) = undefined;
var client_config: tls.quic.ClientConfig align(@alignOf(tls.quic.ClientConfig)) = undefined;
var server_config: tls.quic.ServerConfig align(@alignOf(tls.quic.ServerConfig)) = undefined;
var keylog: keylog_module.Keylog align(@alignOf(keylog_module.Keylog)) = .{};

var leaf_storage: [constants.tls_der_len_max]u8 = undefined;
var issuer_storage: [constants.tls_der_len_max]u8 = undefined;
/// The end-entity certificate and the root that signed it, which is what the Go tool mints.
const go_chain_len: usize = 2;
var chain: [go_chain_len][]const u8 = undefined;
var name_storage: [constants.tls_der_len_max]u8 = undefined;
var spki_storage: [constants.tls_der_len_max]u8 = undefined;
/// The server's P-256 key, read from the Go tool's raw files.
var key: tls.Key align(@alignOf(tls.Key)) = .{ .scheme = .ecdsa_secp256r1_sha256 };
var cookie_storage: [tls.constants.protocol.server_key_len]u8 = undefined;

const Arguments = struct {
    /// The prefix of the files `tools/h2_interop/tls_identity.go` wrote.
    identity_prefix: []const u8,
    hostname: []const u8,
    now_seconds: u64,
    /// Where the NSS key log goes, or null for nowhere.
    keylog_path: ?[]const u8,
};

fn parse(init: std.process.Init.Minimal) Arguments {
    var arguments = std.process.Args.Iterator.init(init.args);
    _ = arguments.next();
    const identity_prefix = arguments.next() orelse usage();
    const hostname = arguments.next() orelse usage();
    const now_text = arguments.next() orelse usage();
    return .{
        .identity_prefix = identity_prefix,
        .hostname = hostname,
        .now_seconds = std.fmt.parseUnsigned(u64, now_text, decimal) catch usage(),
        .keylog_path = arguments.next(),
    };
}

/// Draws the cookie key. The check may read the operating system's entropy; the library may not,
/// and does not.
fn seed_chapulin() void {
    entropy.fill(&cookie_storage);
}

pub fn main(init: std.process.Init.Minimal) !void {
    const asked = parse(init);
    seed_chapulin();
    try configure(asked);
    server.init(.{ .server = .{ .config = &server_config, .now_seconds = 0 } }, &keylog, 0) catch |failure|
        fail("the server did not start: {t}", .{failure});
    client.init(.{ .client = .{ .config = &client_config, .now_seconds = asked.now_seconds } }, &keylog, 0) catch |failure|
        fail("the client did not start: {t}", .{failure});
    const run = exchange();
    report(run);
    check_keylog();
    if (asked.keylog_path) |path| write_keylog(path);
}

/// Reads the identity `tls_identity.go` minted and converts both ends' values. The client trusts
/// the one root that signed the server's certificate, its Subject Name and SubjectPublicKeyInfo.
fn configure(asked: Arguments) !void {
    const prefix = asked.identity_prefix;
    const anchors = [_]tls.Anchor{.{
        .subject = try check_file.read_part(prefix, ".name", &name_storage),
        .spki = try check_file.read_part(prefix, ".spki", &spki_storage),
    }};
    chain[0] = try check_file.read_part(prefix, ".leaf.der", &leaf_storage);
    chain[1] = try check_file.read_part(prefix, ".ca.der", &issuer_storage);
    try read_key(prefix, ".priv", key.private_key[0..tls.constants.protocol.p256_private_key_len]);
    try read_key(prefix, ".pub", key.public_key[0..tls.constants.protocol.p256_public_key_len]);
    try server_config.init(.{
        .identities = &.{.{ .chain = &chain, .key = &key }},
        .cookie_key = &cookie_storage,
        .alpn = &.{alpn},
        .crypto = cpu.crypto(),
    });
    server_config.check() catch fail("chapulin refused the server's identity", .{});
    try client_config.init(.{
        .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = asked.hostname } },
        .alpn = &.{alpn},
        .crypto = cpu.crypto(),
    });
}

/// Reads a key file, which must fill `into` exactly: one byte more is read to tell a longer file.
fn read_key(prefix: []const u8, suffix: []const u8, into: []u8) !void {
    var read_storage: [tls.constants.protocol.p256_public_key_len + 1]u8 = undefined;
    const read = try check_file.read_part(prefix, suffix, &read_storage);
    if (read.len != into.len) fail("{s}{s} is {d} octets, not {d}", .{ prefix, suffix, read.len, into.len });
    @memcpy(into, read);
}

/// Each endpoint derives four traffic secrets, and `keylog.h` names one line for each: both
/// handshake secrets and both first application secrets (RFC 9846 §7.1).
const keylog_lines_per_endpoint: usize = 4;
const endpoints: usize = 2;

/// The key log is what makes a capture of a run readable, so a hook that wrote nothing fails.
fn check_keylog() void {
    if (keylog.overflowed) fail("the key log did not fit", .{});
    const lines = std.mem.count(u8, keylog.written(), "\n");
    if (lines != keylog_lines_per_endpoint * endpoints) fail("the key log holds {d} lines", .{lines});
}

/// What a run counted.
const Run = struct {
    rounds: u32 = 0,
    /// The round each milestone was reached in, or null when it was not.
    handshake_round: ?u32 = null,
    confirmed_round: ?u32 = null,
    client: Sent = .{},
    server: Sent = .{},
};

/// What one endpoint sent.
const Sent = struct {
    datagrams: u64 = 0,
    octets: u64 = 0,
};

/// Moves datagrams until the server has read the whole stream and the client has had it
/// acknowledged, or the rounds run out.
fn exchange() Run {
    var run: Run = .{};
    // Bounded by `quic_rounds_max`.
    for (0..constants.quic_rounds_max) |round| {
        const now_ns = @as(u64, @intCast(round)) * constants.quic_round_ns;
        run.rounds = @intCast(round);
        fire(&client, now_ns, "client");
        fire(&server, now_ns, "server");
        deliver(&client, &server, now_ns, &run.client, "client");
        deliver(&server, &client, now_ns, &run.server, "server");
        note(&run);
        if (client.transfer_done and server.transfer_read) return run;
    }
    fail("stuck after {d} rounds: handshake {?d}, read {d} of {d}", .{
        constants.quic_rounds_max,
        run.handshake_round,
        server.transfer_read_len,
        loopback_endpoint.transfer_len,
    });
}

fn note(run: *Run) void {
    if (run.handshake_round == null and client.connection.handshake_complete and server.connection.handshake_complete)
        run.handshake_round = run.rounds;
    if (run.confirmed_round == null and client.connection.handshake_confirmed)
        run.confirmed_round = run.rounds;
}

fn fire(endpoint: *Endpoint, now_ns: u64, name: []const u8) void {
    endpoint.on_instant(now_ns) catch |failure| fail("{s}: a timer failed: {t}", .{ name, failure });
}

/// Sends every datagram `from` has to send now and hands each to `to`, counting them in `sent`.
fn deliver(from: *Endpoint, to: *Endpoint, now_ns: u64, sent: *Sent, name: []const u8) void {
    // Bounded: a round sends at most what the congestion window allows.
    for (0..constants.quic_rounds_max) |_| {
        const datagram = from.send(now_ns) catch |failure| fail("{s}: send failed: {t}", .{ name, failure }) orelse
            return;
        to.receive(datagram, now_ns) catch |failure| fail("{s}'s datagram was refused: {t}", .{ name, failure });
        sent.datagrams += 1;
        sent.octets += datagram.len;
    }
}

fn report(run: Run) void {
    const provider = client.session.provider();
    const selected = provider.negotiated_alpn() orelse fail("the client selected no protocol", .{});
    if (!std.mem.eql(u8, selected, alpn)) fail("the client selected {s}", .{selected});
    // Decision 111: the client starts in version 1 and lists version 2, and the server switches it.
    const negotiated = client.connection.versions.negotiated;
    if (negotiated != .v2 or server.connection.versions.negotiated != .v2) {
        fail("the connection ran version 0x{x:0>8}, not version 2", .{@intFromEnum(negotiated)});
    }
    std.debug.print(
        "quic-loopback: complete alpn={s} version=0x{x:0>8} handshake_round={?d} confirmed_round={?d} rounds={d} " ++
            "round_ns={d} client_datagrams={d} client_octets={d} server_datagrams={d} server_octets={d} " ++
            "stream_octets={d}\n",
        .{
            selected,
            @intFromEnum(negotiated),
            run.handshake_round,
            run.confirmed_round,
            run.rounds,
            constants.quic_round_ns,
            run.client.datagrams,
            run.client.octets,
            run.server.datagrams,
            run.server.octets,
            server.transfer_read_len,
        },
    );
}

/// Writes the key log, appending as the format's readers expect of SSLKEYLOGFILE.
fn write_keylog(path: []const u8) void {
    if (!keylog.append_to_file(path)) fail("cannot write the key log to {s}", .{path});
}

fn fail(comptime format: []const u8, arguments: anytype) noreturn {
    std.debug.print("quic-loopback: " ++ format ++ "\n", arguments);
    std.process.exit(exit_failed);
}

fn usage() noreturn {
    std.debug.print("usage: quic-loopback <identity-prefix> <hostname> <unix-seconds> [keylog-path]\n", .{});
    std.process.exit(exit_usage);
}

/// The radix every number on the command line is written in.
const decimal: u8 = 10;
