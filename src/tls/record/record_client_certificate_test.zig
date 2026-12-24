//! The tests of client certificates over TCP (decision 202): a server that asks for one admits only
//! a key that its pins name, says which pin it was, and refuses every other client. A client
//! presents its identity whole or fails. Split out of `record_test.zig` for length.
const std = @import("std");
const testdata = @import("testdata");
const record = @import("record.zig");
const values = @import("../values.zig");
const pem = @import("../pem.zig");
const constants = @import("../constants.zig");
const support = @import("record_test_support.zig");

const testing = std.testing;
const client = &support.client;
const server = &support.server;
const to_server = &support.to_server;
const to_client = &support.to_client;
const Alert = @import("tls_provider").Alert;

/// The pins of the test identity's P-256 key and of the test RSA key, which this command prints for
/// `identity.chain.pem` and for `identity.rsa.chain.pem` in src/testing/testdata/:
/// `openssl x509 -in <file> -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum`.
const identity_pin = pin_of("213e062d9fb9a36a134f1fd2a578ed459f26655b7f3bde4ca2524f4c2d21c65c");
const rsa_pin = pin_of("55036f1e51b6bbac384c6b1fc3cf0f0e2d351b2b4252590ca256ebafcbcfe970");
/// A pin that names no key of the tests.
const other_pin: values.Pin = @splat(1);
/// The client's identity: the test identity, which the server presents too.
const client_identity: values.Identity = .{ .chain = &support.chain, .key = &support.key };

fn pin_of(comptime hex: []const u8) values.Pin {
    var pin: values.Pin = undefined;
    _ = std.fmt.hexToBytes(&pin, hex) catch unreachable;
    return pin;
}

/// Configures both sides, with a server that asks for a key of `pins`.
fn configure(pins: []const values.Pin, identity: ?values.Identity) !void {
    try support.configure(support.web_pki, .{ .tickets = true });
    try record.require_client(&support.server_config, pins);
    if (identity) |presented| try record.present(&support.client_config, presented);
}

/// Expects the server to refuse the client with `alert`, and the client to read it. The client
/// completes first: a server judges the certificate after the client's Finished (RFC 9846 §2).
fn expect_refused(alert: Alert) !void {
    try testing.expectError(error.HandshakeFailed, support.handshake_both(null));
    try testing.expectEqual(alert, server.alert().?);
    try testing.expectEqual(null, server.client_pin_index());
    try testing.expect(client.state.completed);
    to_client.len += server.failure_written();
    try testing.expectError(error.TlsFailed, support.open_all(client.provider(), to_client, &support.scratch));
    try testing.expectEqual(alert, client.provider().take_alert().?.description);
}

test "decision 202: a server names the pin of the key that its client proved" {
    try configure(&.{ other_pin, identity_pin }, client_identity);
    try support.handshake_both(null);
    try testing.expectEqual(1, server.client_pin_index());
    // Data moves both ways after it.
    to_server.len += (try support.seal(client.provider(), "ping", to_server.free())).written;
    try testing.expectEqual(4, try support.open_all(server.provider(), to_server, &support.scratch));
    to_client.len += (try support.seal(server.provider(), "pong", to_client.free())).written;
    try testing.expectEqual(4, try support.open_all(client.provider(), to_client, &support.scratch));
    // A server that asks issues no ticket, though its configuration holds a ticket key.
    try testing.expectEqual(null, client.take_ticket());
}

test "decision 202: the pin is not known before the handshake completes" {
    try configure(&.{identity_pin}, client_identity);
    to_server.* = .{};
    to_client.* = .{};
    try client.start(&support.client_config, support.now_seconds, null);
    try server.start(&support.server_config, support.now_seconds);
    to_server.len += (try client.handshake(&.{}, to_server.free())).written;
    const progress = try server.handshake(to_server.held(), to_client.free());
    try testing.expect(!progress.complete);
    try testing.expectEqual(null, server.client_pin_index());
}

test "decision 202: a server that asks refuses a client with another key" {
    try configure(&.{other_pin}, client_identity);
    try expect_refused(.bad_certificate);
}

test "RFC 9846 §4.5.1.3: a server that asks refuses a client with no certificate" {
    try configure(&.{identity_pin}, null);
    try expect_refused(.certificate_required);
}

test "decision 202: a server that asks nothing takes a client with an identity, and names no pin" {
    try support.configure(support.web_pki, .{});
    try record.present(&support.client_config, client_identity);
    try support.handshake_both(null);
    try testing.expectEqual(null, server.client_pin_index());
}

test "decision 202: a client presents an RSA key" {
    var der: [testdata.rsa_chain_pem.len]u8 = undefined;
    var room: [constants.limits.certificate_chain_len_max][]const u8 = undefined;
    const chain = try pem.chain(testdata.rsa_chain_pem, &der, &room);
    var key: values.Key = .{};
    defer key.wipe();
    try pem.key(support.crypto, testdata.rsa_key_pem, chain[0], &key);
    try testing.expectEqual(values.SignatureScheme.rsa_pss_rsae_sha256, key.scheme.?);
    try configure(&.{ other_pin, rsa_pin }, .{ .chain = chain, .key = &key });
    try support.handshake_both(null);
    try testing.expectEqual(1, server.client_pin_index());
    // The same client under the P-256 key's pin alone is refused.
    try configure(&.{identity_pin}, .{ .chain = chain, .key = &key });
    try expect_refused(.bad_certificate);
}

/// Bytes between two lengths of output that the next test gives a client.
const output_step = 64;

test "RFC 9846 §4.5.1: a client whose certificate does not fit the output fails, and sends whole records alone" {
    // A chain long enough that the client's flight takes several records.
    var chain: [constants.limits.certificate_chain_len_max][]const u8 = @splat(support.root);
    chain[0] = support.leaf;
    var output: [support.wire_len]u8 = undefined;
    var partial_flights: usize = 0;
    var len: usize = record.alert_record_len;
    const flight = while (len <= output.len) : (len += output_step) {
        try configure(&.{identity_pin}, .{ .chain = &chain, .key = &support.key });
        to_server.* = .{};
        to_client.* = .{};
        try client.start(&support.client_config, support.now_seconds, null);
        try server.start(&support.server_config, support.now_seconds);
        to_server.len += (try client.handshake(&.{}, to_server.free())).written;
        to_client.len += (try server.handshake(to_server.held(), to_client.free())).written;
        const progress = client.handshake(to_client.held(), output[0..len]) catch |failure| {
            try testing.expectEqual(error.OutputTooSmall, failure);
            // The server opens each record that went out, and reads no alert.
            const sent = output[0..client.failure_written()];
            const read = try server.handshake(sent, to_client.free());
            try testing.expectEqual(sent.len, read.consumed);
            try testing.expect(!read.complete);
            if (sent.len > 0) partial_flights += 1;
            continue;
        };
        break progress;
    } else return error.TestUnexpectedResult;
    try testing.expect(partial_flights > 0);
    // The last record may take one more call.
    const rest = if (flight.complete) 0 else (try client.handshake(&.{}, output[flight.written..])).written;
    try testing.expect(client.state.completed);
    try testing.expect((try server.handshake(output[0 .. flight.written + rest], to_client.free())).complete);
}

test "decision 202: a client that presents, and refuses its server, sends the alert" {
    const impostor = [_]values.Anchor{.{ .subject = support.root_name, .spki = support.public_key }};
    var untrusting = support.web_pki;
    untrusting.trust = .{ .web_pki = .{ .anchors = &impostor, .server_name = "localhost" } };
    try support.configure(untrusting, .{});
    try record.present(&support.client_config, client_identity);
    try testing.expectError(error.HandshakeFailed, support.handshake_both(null));
    to_server.len += client.failure_written();
    try testing.expectError(error.HandshakeFailed, server.handshake(to_server.held(), to_client.free()));
    try testing.expectEqual(client.alert().?, server.provider().take_alert().?.description);
}

test "decision 202: present and require_client refuse what no session could use" {
    try support.configure(support.web_pki, .{});
    try testing.expectError(error.NoPins, record.require_client(&support.server_config, &.{}));
    try record.present(&support.client_config, client_identity);
    try testing.expectError(error.IdentityRepeated, record.present(&support.client_config, client_identity));
    const unfilled: values.Key = .{};
    try testing.expectError(error.IdentityUnfilled, record.present(&support.client_config, .{ .chain = &support.chain, .key = &unfilled }));
    const mldsa87: values.Key = .{ .scheme = .mldsa87 };
    try testing.expectError(error.IdentityUnavailable, record.present(&support.client_config, .{ .chain = &support.chain, .key = &mldsa87 }));
    const long = [_][]const u8{support.leaf} ** (constants.limits.certificate_chain_len_max + 1);
    try testing.expectError(error.TooManyCertificates, record.present(&support.client_config, .{ .chain = &long, .key = &support.key }));
}
