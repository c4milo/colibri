//! This example's own TLS identities, test-only (decision 181): one for its server and one for its
//! client. Each is a CA, a leaf that the CA signed, and the leaf's key. A program brings its own
//! identities, and no other example holds these.
//!
//! `go run tools/h2_interop/tls_identity.go examples/client_certificate/tls/<side>`, from colibri's
//! tree, minted each one on 2026-12-24. The example keeps the PEM files alone. Each pin is the
//! SHA-256 of the leaf's SubjectPublicKeyInfo, which this command prints:
//!
//!     openssl x509 -in <side>.chain.pem -noout -pubkey |
//!       openssl pkey -pubin -outform DER | sha256sum
const std = @import("std");

/// One side: its leaf and CA as PEM, its key as PEM, and the pin of its key.
pub const Side = struct {
    chain_pem: []const u8,
    key_pem: []const u8,
    pin: [std.crypto.hash.sha2.Sha256.digest_length]u8,
};

pub const server: Side = .{
    .chain_pem = @embedFile("server.chain.pem"),
    .key_pem = @embedFile("server.key.pem"),
    .pin = pin_of("490cdf905740104616bd3408c4cbe9830e5b915232750d831dbcc03a1b4caf6b"),
};

pub const client: Side = .{
    .chain_pem = @embedFile("client.chain.pem"),
    .key_pem = @embedFile("client.key.pem"),
    .pin = pin_of("2f336d51226893d3d8aea0c07a4b8959a72e73de7a949b487b2b27bc9ea205c8"),
};

fn pin_of(comptime hex: []const u8) [std.crypto.hash.sha2.Sha256.digest_length]u8 {
    var pin: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    _ = std.fmt.hexToBytes(&pin, hex) catch unreachable;
    return pin;
}
