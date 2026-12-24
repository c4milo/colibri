//! Example: two hosts of one operator identify each other by the pins of their keys, over
//! `tls.record` by itself (decision 202).
//!
//! The client presents a certificate, and the server asks for one with `require_client`. Each side
//! knows the other's key by its pin, the SHA-256 of the key's SubjectPublicKeyInfo. So neither one
//! needs a CA, a name or a clock. `client_pin_index` tells the server which of the clients it knows
//! is on the connection.
//!
//! The bytes move between the two in memory: nothing allocates or does I/O. The program checks that
//! the server names the right client, that data arrives, and that the server refuses a client whose
//! key it does not know. Anything else exits with an error, which is how `zig build examples` and CI
//! know the example still works.
//!
//! Run it with `zig build example-client_certificate`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const tls = colibri.tls;
const record_header_len = colibri.tls_provider.constants.protocol.record_header_len;
const stdx = @import("stdx");
const platform = stdx.platform;
const identity = @import("tls/identity.zig");

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The keys of the clients that this server knows. The first belongs to a host that the program
/// does not run.
const known_clients = [_]tls.Pin{ @splat(0x11), identity.client.pin };
/// The index in `known_clients` of the client that the program runs.
const client_index = 1;
const known_servers = [_]tls.Pin{identity.server.pin};

/// Room for all the bytes of one side's flight.
const wire_len = 16 * 1024;
/// Turns the handshake takes at most.
const turns_max = 8;
/// The instant each session starts at, in Unix seconds. A pin has no date, so no check reads it.
const now_seconds: u64 = 1_790_553_600;
/// The key of the server's HelloRetryRequest cookies. A program draws its own.
const cookie_key: [tls.constants.protocol.server_key_len]u8 = @splat(0x22);
const message = "hello from a host you know";

/// Bytes that one side wrote and the other has not read.
const Wire = struct {
    bytes: [wire_len]u8 = undefined,
    len: usize = 0,

    fn held(wire: *Wire) []u8 {
        return wire.bytes[0..wire.len];
    }

    fn free(wire: *Wire) []u8 {
        return wire.bytes[wire.len..];
    }

    fn take(wire: *Wire, consumed: usize) void {
        @memmove(wire.bytes[0 .. wire.len - consumed], wire.bytes[consumed..wire.len]);
        wire.len -= consumed;
    }
};

/// One side's chain and key, in the room that its sessions read them from.
const Held = struct {
    der: [2048]u8 = undefined,
    room: [tls.constants.limits.certificate_chain_len_max][]const u8 = undefined,
    chain: []const []const u8 = &.{},
    key: tls.Key = .{},

    fn load(held: *Held, crypto: stdx.crypto.Context, side: identity.Side) !tls.Identity {
        held.chain = try tls.pem.chain(side.chain_pem, &held.der, &held.room);
        try tls.pem.key(crypto, side.key_pem, held.chain[0], &held.key);
        return .{ .chain = held.chain, .key = &held.key };
    }
};

var client_held: Held align(@alignOf(Held)) = .{};
var server_held: Held align(@alignOf(Held)) = .{};
var server_identities: [1]tls.Identity align(@alignOf(tls.Identity)) = undefined;
var client_config: tls.record.ClientConfig align(@alignOf(tls.record.ClientConfig)) = undefined;
var server_config: tls.record.ServerConfig align(@alignOf(tls.record.ServerConfig)) = undefined;
var client: tls.record.Client align(@alignOf(tls.record.Client)) = undefined;
var server: tls.record.Server align(@alignOf(tls.record.Server)) = undefined;
var to_server: Wire align(@alignOf(Wire)) = .{};
var to_client: Wire align(@alignOf(Wire)) = .{};

/// A random source over the operating system's entropy, which every TLS session of the program
/// draws from (decision 175). A draw that fails halts the program.
const SecureRandom = struct {
    io: std.Io,

    fn fill(pointer: *anyopaque, bytes: []u8) void {
        const self: *SecureRandom = @ptrCast(@alignCast(pointer));
        self.io.randomSecure(bytes) catch |err| std.debug.panic("no entropy: {t}", .{err});
    }

    fn random(self: *SecureRandom) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

pub fn main(init: std.process.Init) !void {
    var secure: SecureRandom = .{ .io = init.io };
    const cpu_features: platform.CpuFeatures = .detect();
    _ = platform.set_data_independent_timing(cpu_features, true);
    const crypto = stdx.crypto.init(cpu_features, secure.random());
    defer client_held.key.wipe();
    defer server_held.key.wipe();

    // The client trusts the server's pin alone, and presents its own certificate.
    try client_config.init(.{ .trust = .{ .pins = .{ .pins = &known_servers } }, .crypto = crypto });
    try tls.record.present(&client_config, try client_held.load(crypto, identity.client));

    // The server admits only a client whose key a pin names.
    server_identities[0] = try server_held.load(crypto, identity.server);
    try server_config.init(.{ .identities = &server_identities, .cookie_key = &cookie_key, .crypto = crypto });
    try tls.record.require_client(&server_config, &known_clients);

    try handshake();
    // Which host is on this connection, by the key that it proved it holds.
    const host = server.client_pin_index() orelse return error.ClientUnknown;
    if (host != client_index) return error.ClientWrong;
    try send_message();
    std.debug.print("client_certificate: the server knows its client as host {d}\n", .{host});

    // A server that does not know the key refuses the client, which completes its handshake first
    // and then reads the alert.
    try tls.record.require_client(&server_config, known_clients[0..client_index]);
    if (handshake()) |_| return error.UnknownClientAdmitted else |failure| {
        if (failure != error.HandshakeFailed) return failure;
    }
    to_client.len += server.failure_written();
    try read_refusal();
    std.debug.print("client_certificate: the server refused a client that it does not know\n", .{});
}

/// Moves the bytes of one handshake between the two until each side completes.
fn handshake() !void {
    to_server.len = 0;
    to_client.len = 0;
    try client.start(&client_config, now_seconds, null);
    try server.start(&server_config, now_seconds);
    var client_complete = false;
    var server_complete = false;
    for (0..turns_max) |_| {
        if (!client_complete) {
            const progress = try client.handshake(to_client.held(), to_server.free());
            to_client.take(progress.consumed);
            to_server.len += progress.written;
            client_complete = progress.complete;
        }
        if (!server_complete) {
            const progress = try server.handshake(to_server.held(), to_client.free());
            to_server.take(progress.consumed);
            to_client.len += progress.written;
            server_complete = progress.complete;
        }
        if (client_complete and server_complete) return;
    }
    return error.HandshakeUnfinished;
}

/// Seals `message` on the client, and opens it on the server.
fn send_message() !void {
    const output = to_server.free();
    @memcpy(output[record_header_len..][0..message.len], message);
    to_server.len += try client.provider().encrypt_record(output, message.len);
    var plaintext: [wire_len]u8 = undefined;
    const opened = try server.provider().decrypt_record(to_server.held(), &plaintext);
    if (!std.mem.eql(u8, plaintext[0..opened.plaintext_len], message)) return error.MessageWrong;
}

/// Reads the server's alert on the client, whose handshake completed before the server judged its
/// certificate (RFC 9846 §2).
fn read_refusal() !void {
    var plaintext: [wire_len]u8 = undefined;
    if (client.provider().decrypt_record(to_client.held(), &plaintext)) |_| return error.RefusalMissing else |failure| {
        if (failure != error.TlsFailed) return failure;
    }
    const alert = client.provider().take_alert() orelse return error.AlertMissing;
    if (alert.description != .bad_certificate) return error.AlertWrong;
}
