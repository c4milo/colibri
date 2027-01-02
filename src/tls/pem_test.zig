//! The tests of the PEM reader (`pem.zig`): the test identity of `src/testing/testdata/` as an
//! operator holds it, read into the values a server and a client take, and the files refused.
const std = @import("std");
const testdata = @import("testdata");
const pem = @import("pem.zig");
const values = @import("values.zig");
const constants = @import("constants.zig");
const support = @import("record/record_test_support.zig");
const tls_provider = @import("tls_provider");

const testing = std.testing;

/// The spaces the reads fill, outside any stack frame: each holds the test identity's files with
/// space to spare. Test-only.
var der: [der_len]u8 = undefined;
var certificates: [constants.limits.certificate_chain_len_max][]const u8 = undefined;
var anchors: [anchors_len]values.Anchor align(@alignOf(values.Anchor)) = undefined;
const der_len: usize = 4096;
const anchors_len: usize = 4;
/// The certificates of the test chain: the leaf and the CA. Test-only.
const chain_len: usize = 2;

test "issue 97: a chain reads into the DER a server's identity takes, the end-entity first" {
    const chain = try pem.chain(testdata.chain_pem, &der, &certificates);
    try testing.expectEqual(chain_len, chain.len);
    try testing.expectEqualSlices(u8, testdata.leaf, chain[0]);
    try testing.expectEqualSlices(u8, testdata.root, chain[1]);
}

test "issue 97: a chain that passes either space, or a file of another label, is refused" {
    try testing.expectError(error.Invalid, pem.chain(testdata.chain_pem, &der, certificates[0 .. chain_len - 1]));
    try testing.expectError(error.Invalid, pem.chain(testdata.chain_pem, der[0 .. testdata.leaf.len + testdata.root.len - 1], &certificates));
    try testing.expectError(error.Invalid, pem.chain(testdata.key_pem, &der, &certificates));
}

/// A chain longer than colibri's limit, the test chain nine times, and a DER space that holds it.
/// Test-only.
const long_chain = testdata.chain_pem ** long_repeats;
const long_repeats: usize = 9;
var long_der: [long_der_len]u8 = undefined;
var long_space: [long_space_len][]const u8 = undefined;
const long_der_len: usize = 16384;
const long_space_len: usize = 20;

test "issue 97: a chain past certificate_chain_len_max is refused, whatever space it is given" {
    comptime std.debug.assert(chain_len * long_repeats > constants.limits.certificate_chain_len_max);
    comptime std.debug.assert(long_space_len >= chain_len * long_repeats);
    try testing.expectError(error.Invalid, pem.chain(long_chain, &long_der, &long_space));
}

/// The test identity's files with the text a tool writes around a block (RFC 7468 §5.2), and a
/// key file with a certificate after its key. Test-only.
const explained_chain = "Subject: CN=localhost\nIssuer: CN=colibri test CA\n" ++ testdata.chain_pem ++ "end of chain\n";
const explained_key = "the leaf's key\n" ++ testdata.key_pem;
const explained_sec1 = "the leaf's key, SEC 1\n" ++ testdata.key_sec1_pem ++ "\n";
const key_and_certificate = testdata.key_pem ++ testdata.chain_pem;

test "RFC 7468 §2: the text lines around a chain's or a key's blocks are skipped" {
    const chain = try pem.chain(explained_chain, &der, &certificates);
    try testing.expectEqual(chain_len, chain.len);
    try testing.expectEqualSlices(u8, testdata.leaf, chain[0]);
    for ([_][]const u8{ explained_key, explained_sec1 }) |file| {
        var key: values.Key = .{};
        defer key.wipe();
        try pem.key(support.crypto, file, testdata.leaf, &key);
        try testing.expectEqualSlices(u8, testdata.public_key, key.public_key[0..testdata.public_key.len]);
        try testing.expectEqual(.ecdsa_secp256r1_sha256, key.scheme.?);
    }
    // A block of another label still refuses a key file.
    var refused: values.Key = .{};
    try testing.expectError(error.Invalid, pem.key(support.crypto, key_and_certificate, testdata.leaf, &refused));
}

test "RFC 5958 and RFC 5915: a key under either label reads into the test identity's key pair" {
    for ([_][]const u8{ testdata.key_pem, testdata.key_sec1_pem }) |file| {
        var key: values.Key = .{};
        defer key.wipe();
        try pem.key(support.crypto, file, testdata.leaf, &key);
        try testing.expectEqualSlices(u8, testdata.private_key, key.private_key[0..testdata.private_key.len]);
        try testing.expectEqualSlices(u8, testdata.public_key, key.public_key[0..testdata.public_key.len]);
        try testing.expectEqual(.ecdsa_secp256r1_sha256, key.scheme.?);
        key.wipe();
        try testing.expectEqualSlices(u8, &@as([constants.protocol.mldsa87_private_key_len]u8, @splat(0)), &key.private_key);
    }
}

test "RFC 9846 §4.5.2: a key the leaf does not carry, or a file that holds none, is refused" {
    var key: values.Key = .{};
    try testing.expectError(error.Invalid, pem.key(support.crypto, testdata.key_pem, testdata.root, &key));
    try testing.expectError(error.Invalid, pem.key(support.crypto, testdata.chain_pem, testdata.leaf, &key));
    // A refused key leaves nothing of itself in the caller's key, and no scheme.
    try testing.expectEqualSlices(u8, &@as([constants.protocol.mldsa87_private_key_len]u8, @splat(0)), &key.private_key);
    try testing.expectEqual(null, key.scheme);
}

test "RFC 9846 §4.5.1.3: a CA bundle reads into anchors, past the title lines around its blocks" {
    const read = try pem.anchors(testdata.bundle_pem, &der, &anchors);
    try testing.expectEqual(1, read.len);
    try testing.expectEqualSlices(u8, testdata.root_name, read[0].subject);
    try testing.expectEqualSlices(u8, testdata.root_spki, read[0].spki);
    try testing.expectEqualSlices(u8, testdata.root, read[0].certificate.?);
    // A chain is a bundle too: each certificate gives its anchor, in order.
    const both = try pem.anchors(testdata.chain_pem, &der, &anchors);
    try testing.expectEqual(chain_len, both.len);
    try testing.expect(!std.mem.eql(u8, testdata.root_spki, both[0].spki));
    try testing.expectEqualSlices(u8, testdata.root_name, both[1].subject);
    try testing.expectEqualSlices(u8, testdata.root_spki, both[1].spki);
    // A space of one anchor holds no bundle of two, and a key's label refuses the file.
    try testing.expectError(error.Invalid, pem.anchors(testdata.chain_pem, &der, anchors[0 .. chain_len - 1]));
    try testing.expectError(error.Invalid, pem.anchors(testdata.key_pem, &der, &anchors));
}

/// The DER space of the client's anchors, apart from the server's chain, which both stay in use
/// for the handshake. Test-only.
var anchor_der: [der_len]u8 = undefined;

test "issue 97: a server read from its PEM files and a client read from its bundle complete a handshake" {
    try handshake_of(testdata.chain_pem, testdata.bundle_pem);
}

test "RFC 9846 §4.5.1.3: a client that trusts two CAs completes a handshake with a chain to the second" {
    try handshake_of(testdata.chain_pem, testdata.chain_pem);
}

test "decision 216: a client refuses a root that has expired, that is not a CA, or that has no keyUsage" {
    try handshake_of(testdata.anchor_leaf_pem, testdata.anchor_pem);
    // A bundle can hold a root and its renewed copy, which have one name and one key.
    try handshake_of(testdata.anchor_leaf_pem, testdata.anchor_expired_pem ++ testdata.anchor_pem);
    for ([_]struct { []const u8, tls_provider.Alert }{
        .{ testdata.anchor_expired_pem, .certificate_expired },
        .{ testdata.anchor_not_ca_pem, .unsupported_certificate },
        .{ testdata.anchor_no_key_usage_pem, .unsupported_certificate },
    }) |case| {
        try testing.expectError(error.HandshakeFailed, handshake_of(testdata.anchor_leaf_pem, case[0]));
        try testing.expectEqual(case[1], support.client.alert().?);
    }
}

/// Completes a handshake of a server with `chain_pem` and the test identity's key, and a client that
/// trusts the CAs of `bundle`.
fn handshake_of(chain_pem: []const u8, bundle: []const u8) !void {
    const chain = try pem.chain(chain_pem, &der, &certificates);
    var key: values.Key = .{};
    defer key.wipe();
    try pem.key(support.crypto, testdata.key_pem, chain[0], &key);
    const trusted = try pem.anchors(bundle, &anchor_der, &anchors);
    var client_values = support.web_pki;
    client_values.trust = .{ .web_pki = .{ .anchors = trusted, .server_name = "localhost" } };
    try support.client_config.init(client_values);
    try support.server_config.init(.{
        .identities = &.{.{ .chain = chain, .key = &key }},
        .cookie_key = &support.cookie_key,
        .alpn = &support.protocols,
        .crypto = support.crypto,
    });
    try support.server_config.check();
    try support.handshake_both(null);
    try testing.expect(support.client.provider().handshake_complete());
}

/// The DER space of the ML-DSA-87 chain: two certificates of about 7,500 bytes each. Test-only.
const mldsa87_der_len: usize = constants.limits.certificate_chain_len_max * der_len;
var mldsa87_der: [mldsa87_der_len]u8 = undefined;
var mldsa87_certificates: [chain_len][]const u8 = undefined;

test "decision 147: an ML-DSA-87 key reads with its scheme, and a leaf that does not carry it refuses" {
    const chain = try pem.chain(testdata.mldsa87_chain_pem, &mldsa87_der, &mldsa87_certificates);
    var key: values.Key = .{};
    defer key.wipe();
    try pem.key(support.crypto, testdata.mldsa87_key_pem, chain[0], &key);
    try testing.expectEqual(.mldsa87, key.scheme.?);
    // RFC 9881 §4: the leaf's subjectPublicKey is the ML-DSA-87 public key itself.
    try testing.expect(std.mem.indexOf(u8, chain[0], &key.public_key) != null);
    // RFC 9846 §4.5.2: the P-256 leaf carries another key, so the file is refused.
    var refused: values.Key = .{};
    try testing.expectError(error.Invalid, pem.key(support.crypto, testdata.mldsa87_key_pem, testdata.leaf, &refused));
    try testing.expectEqual(null, refused.scheme);
}

test "decision 147: a server holds one identity for each scheme, and chapulin's check signs with both" {
    const chain = try pem.chain(testdata.mldsa87_chain_pem, &mldsa87_der, &mldsa87_certificates);
    var key: values.Key = .{};
    defer key.wipe();
    try pem.key(support.crypto, testdata.mldsa87_key_pem, chain[0], &key);
    try support.configure(support.web_pki, .{});
    const both = [_]values.Identity{ support.identities[0], .{ .chain = chain, .key = &key } };
    try support.server_config.init(.{ .identities = &both, .cookie_key = &support.cookie_key, .alpn = &support.protocols, .crypto = support.crypto });
    // Each identity fills chapulin's slot of its scheme, which a program never reads.
    try testing.expect(support.server_config.values.ecdsa_p256 != null);
    try testing.expectEqual(&key.private_key, support.server_config.values.mldsa87.?.private_key);
    try support.server_config.check();
    // colibri's client offers no ML-DSA-87, so the handshake signs with the P-256 key.
    try support.handshake_both(null);
    try testing.expect(support.client.provider().handshake_complete());
    // Two of one scheme, and a key no call filled, are each refused.
    const twice = [_]values.Identity{ support.identities[0], support.identities[0] };
    try testing.expectError(error.IdentityRepeated, support.server_config.init(.{ .identities = &twice, .cookie_key = &support.cookie_key, .crypto = support.crypto }));
    const twice_mldsa87 = [_]values.Identity{ both[1], both[1] };
    try testing.expectError(error.IdentityRepeated, support.server_config.init(.{ .identities = &twice_mldsa87, .cookie_key = &support.cookie_key, .crypto = support.crypto }));
    const unfilled: values.Key = .{};
    try testing.expectError(error.IdentityUnfilled, support.server_config.init(.{ .identities = &.{.{ .chain = chain, .key = &unfilled }}, .cookie_key = &support.cookie_key, .crypto = support.crypto }));
}

/// The DER space of the RSA chain: two certificates of about 1,000 bytes each. Test-only.
var rsa_der: [der_len]u8 = undefined;
var rsa_certificates: [chain_len][]const u8 = undefined;

test "decision 147: an RSA key reads with its scheme and its modulus, and a leaf that does not carry it refuses" {
    const chain = try pem.chain(testdata.rsa_chain_pem, &rsa_der, &rsa_certificates);
    var key: values.Key = .{};
    defer key.wipe();
    try pem.key(support.crypto, testdata.rsa_key_pem, chain[0], &key);
    try testing.expectEqual(.rsa_pss_rsae_sha256, key.scheme.?);
    // RFC 8017 §A.1.1: the leaf's RSAPublicKey holds the modulus, 384 bytes for RSA-3072.
    try testing.expect(std.mem.indexOf(u8, chain[0], key.public_key[0..rsa_modulus_len]) != null);
    // RFC 9846 §4.5.2: the P-256 leaf carries another key, so the file is refused.
    var refused: values.Key = .{};
    try testing.expectError(error.Invalid, pem.key(support.crypto, testdata.rsa_key_pem, testdata.leaf, &refused));
    try testing.expectEqual(null, refused.scheme);
}

/// Bytes of the test RSA key's modulus: RSA-3072. Test-only.
const rsa_modulus_len: usize = 384;

test "decision 147: a server holds a P-256, an RSA and an ML-DSA-87 identity, and chapulin's check signs with each" {
    const rsa_chain = try pem.chain(testdata.rsa_chain_pem, &rsa_der, &rsa_certificates);
    const mldsa87_chain = try pem.chain(testdata.mldsa87_chain_pem, &mldsa87_der, &mldsa87_certificates);
    var rsa_key: values.Key = .{};
    defer rsa_key.wipe();
    var mldsa87_key: values.Key = .{};
    defer mldsa87_key.wipe();
    try pem.key(support.crypto, testdata.rsa_key_pem, rsa_chain[0], &rsa_key);
    try pem.key(support.crypto, testdata.mldsa87_key_pem, mldsa87_chain[0], &mldsa87_key);
    try support.configure(support.web_pki, .{});
    const all = [_]values.Identity{
        support.identities[0],
        .{ .chain = rsa_chain, .key = &rsa_key },
        .{ .chain = mldsa87_chain, .key = &mldsa87_key },
    };
    try support.server_config.init(.{ .identities = &all, .cookie_key = &support.cookie_key, .alpn = &support.protocols, .crypto = support.crypto });
    const rsa_pss = support.server_config.values.rsa_pss.?;
    try testing.expectEqual(@intFromPtr(&rsa_key.private_key), @intFromPtr(rsa_pss.private_key));
    try testing.expectEqualSlices(u8, rsa_key.public_key[0..rsa_modulus_len], rsa_pss.public_key);
    try support.server_config.check();
    try support.handshake_both(null);
    try testing.expect(support.client.provider().handshake_complete());
    // RFC 9846 §4.5.1.2: two RSA identities are refused.
    const twice_rsa = [_]values.Identity{ all[1], all[1] };
    try testing.expectError(error.IdentityRepeated, support.server_config.init(.{ .identities = &twice_rsa, .cookie_key = &support.cookie_key, .crypto = support.crypto }));
}
