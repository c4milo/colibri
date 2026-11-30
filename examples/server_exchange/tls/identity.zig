//! This example's own TLS identity, test-only (decision 181): a CA, a leaf for `localhost` and
//! 127.0.0.1 that the CA signed, and the leaf's key. A program brings its own identity, and no
//! other example holds this one.
//!
//! `go run tools/h2_interop/tls_identity.go examples/server_exchange/tls/identity`, from colibri's
//! tree, minted it on 2026-11-30, with the profile that chapulin's Web PKI mode accepts. Both
//! certificates are valid from 2026-01-01T00:00:00Z to 2126-01-01T00:00:00Z. `identity.bundle.pem`
//! is the CA's certificate as PEM, which `openssl x509 -inform DER` wrote from `identity.ca.der`.

/// The leaf's and the CA's certificates, as DER.
pub const leaf = @embedFile("identity.leaf.der");
pub const root = @embedFile("identity.ca.der");
/// The CA's Subject Name and SubjectPublicKeyInfo, as DER: what a client's anchor holds.
pub const root_name = @embedFile("identity.name");
pub const root_spki = @embedFile("identity.spki");
/// The leaf's and then the CA's certificate, the leaf's key, and the CA alone, as PEM.
pub const chain_pem = @embedFile("identity.chain.pem");
pub const key_pem = @embedFile("identity.key.pem");
pub const bundle_pem = @embedFile("identity.bundle.pem");

/// The instant the example judges the chain at, in Unix seconds: 2026-09-28T00:00:00Z, inside the
/// validity. So a run gives the same verdict on any day.
pub const now_seconds: u64 = 1_790_553_600;
