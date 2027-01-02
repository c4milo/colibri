//! Step 16c's values converted, once, into one chapulin object's values (decision 97 as amended).
//! chapulin takes the chains and the ALPN names as the caller's slices
//! (https://github.com/c4milo/chapulin/issues/213). Its anchors are C values of each object, so
//! a configuration holds them, at colibri's limit, and every session of the object borrows them. The
//! caller places a configuration and does not move it after `init`: its values point into it. The
//! caller also does not call `init` again while a session uses the configuration.
//!
//! Each object's module is a type of its own, so each configuration is a function of the module:
//! `record` takes the TCP object's, `stdx.crypto.tls`, and `quic` the QUIC object's,
//! `stdx.crypto.quic`. Their options are stdx's, which hold no description of the CPU and no
//! random source. A configuration keeps the program's `stdx.crypto.Context` beside them, and each
//! session's `init` takes it, so stdx fills both from it and colibri maps no CPU of its own
//! (decision 175).
//!
//! A conversion refuses only a list longer than the one it copies into. Every other rule is
//! chapulin's, which a session's `start` or the server's `check` reports (design §8 step 16c).
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("constants.zig");
const values = @import("values.zig");

/// The program's one `stdx.crypto.init(features, random)`, which `values.Client.crypto` holds.
const Context = @import("stdx").crypto.Context;

pub const Error = error{
    /// More anchors than `constants.limits.anchors_max`.
    TooManyAnchors,
    /// More protocols than chapulin's `CH_ALPN_MAX`.
    TooManyProtocols,
    /// An identity's chain is longer than `certificate_chain_len_max`.
    TooManyCertificates,
    /// More suites than `cipher_suites_max`.
    TooManySuites,
    /// A suite order for an object that holds TLS_CHACHA20_POLY1305_SHA256 alone, which one built
    /// for a target without the AES instructions does (decision 97).
    SuitesUnavailable,
};

/// What a server's conversion refuses beside `Error`: its identities (decision 147).
pub const ServerError = Error || IdentityError;

/// What a conversion refuses of an identity, a server's or a client's.
pub const IdentityError = error{
    /// The identity's chain is longer than `certificate_chain_len_max`.
    TooManyCertificates,
    /// Two identities of one scheme.
    IdentityRepeated,
    /// An identity whose key has no scheme, which no `pem.key` filled.
    IdentityUnfilled,
    /// An ML-DSA-87 identity for a role without chapulin's ML-DSA-87 slot: any client, and a server
    /// of an object built for a target without chapulin's host object.
    IdentityUnavailable,
};

/// A client's values, converted for the object whose module is `chapulin`.
pub fn ClientConfig(comptime chapulin: type) type {
    const c = chapulin.c;
    return struct {
        const Config = @This();

        /// The most anchors and ALPN protocols the values may name, `constants.limits.anchors_max` and
        /// chapulin's `CH_ALPN_MAX`: `init` refuses more.
        pub const anchors_max: usize = constants.limits.anchors_max;
        pub const protocols_max: usize = c.CH_ALPN_MAX;

        /// The anchors as chapulin's C array in `anchor_entries`. Each session points at them, so a pool
        /// of sessions holds one array (chapulin's decision 324).
        anchors: chapulin.Anchors,
        anchor_entries: [anchors_max]chapulin.Anchors.Entry,
        suites: [constants.limits.cipher_suites_max]chapulin.Suite,
        /// The program's context, which each session's `init` takes (decision 175): stdx maps its
        /// features to chapulin's description of the CPU, and the session draws from its source.
        crypto: Context,
        /// What each session starts from; `start` sets the clock and the ticket.
        values: chapulin.ClientOptions,

        pub fn init(config: *Config, client: values.Client) Error!void {
            // chapulin's `build.h`: the object and the declarations colibri reads were built from
            // one define list, which the package guarantees and this checks once per configuration.
            assert(chapulin.build_matches());
            const alpn = try protocols(chapulin, client.alpn);
            const trust = try config.trust_of(client.trust);
            // Decision 175: each session's `init` takes the context, and stdx fills chapulin's
            // `cpu` and `random` from it, so every session of this configuration draws from its
            // source.
            config.crypto = client.crypto;
            config.values = .{ .trust = trust, .alpn = alpn, .require_pq = client.require_pq, .takes_tickets = client.takes_tickets };
            if (has_suite_order) {
                config.values.cipher_suites = try suite_order(chapulin, &config.suites, client.cipher_suites);
            } else if (client.cipher_suites.len > 0) {
                // RFC 9846 §9.1: an object without AES-GCM has one suite, and no order to set.
                return error.SuitesUnavailable;
            }
        }

        /// Whether the object offers more than one suite, and so takes a client's order.
        const has_suite_order = @TypeOf(@as(chapulin.ClientOptions, undefined).cipher_suites) != void;

        fn trust_of(config: *Config, trust: values.Trust) Error!chapulin.Trust {
            switch (trust) {
                .web_pki => |judged| {
                    // RFC 9846 §4.5.1.3: the trusted CAs a chain must reach, copied into a list of
                    // `constants.limits.anchors_max`.
                    if (judged.anchors.len > config.anchor_entries.len) return error.TooManyAnchors;
                    for (judged.anchors, config.anchor_entries[0..judged.anchors.len]) |anchor, *entry| {
                        _ = chapulin.Anchors.init(&.{.{ .name = anchor.subject, .spki = anchor.spki, .certificate = anchor.certificate }}, entry[0..1]) catch unreachable;
                    }
                    config.anchors = .{ .entries = config.anchor_entries[0..judged.anchors.len] };
                    return .{ .web_pki = .{ .anchors = &config.anchors, .server_name = judged.server_name, .clock = no_clock(chapulin), .pins = judged.pins } };
                },
                .pins => |pinned| return .{ .pins = .{ .pins = pinned.pins, .server_name = pinned.server_name } },
            }
        }
    };
}

/// A server's values, converted for the object whose module is `chapulin`.
pub fn ServerConfig(comptime chapulin: type) type {
    const c = chapulin.c;
    comptime {
        assert(constants.protocol.server_key_len == c.CH_SRV_COOKIE_KEY_LEN);
        assert(constants.protocol.server_key_len == c.CH_SRV_TICKET_KEY_LEN);
        assert(constants.protocol.sha256_len == c.SHA256_LEN);
        assert(constants.limits.ticket_identity_len_max == c.CH_TICKET_ID_MAX);
    }
    return struct {
        const Config = @This();

        /// The most ALPN protocols the values may name, chapulin's `CH_ALPN_MAX`: `init` refuses
        /// more.
        pub const protocols_max: usize = c.CH_ALPN_MAX;

        suites: [constants.limits.cipher_suites_max]chapulin.Suite,
        /// The program's context, which each session's `init` and `check` take (decision 175).
        crypto: Context,
        /// What each session starts from; `start` sets the clock.
        values: chapulin.ServerOptions,

        pub fn init(config: *Config, server: values.Server) ServerError!void {
            assert(chapulin.build_matches());
            // Decision 175: each session's `init` takes the context, as a client's does.
            config.crypto = server.crypto;
            config.values = .{
                .cookie_key = server.cookie_key,
                .ticket_key = server.ticket_key,
                .ticket_key_previous = server.ticket_key_previous,
                .alpn = try protocols(chapulin, server.alpn),
                .require_server_name = server.require_server_name,
            };
            if (has_suite_order) {
                config.values.cipher_suites = try suite_order(chapulin, &config.suites, server.cipher_suites);
            } else if (server.cipher_suites.len > 0) {
                // RFC 9846 §9.1: an object without AES-GCM has one suite, and no order to set.
                return error.SuitesUnavailable;
            }
            for (server.identities) |identity| try identity_into(chapulin, &config.values, identity);
        }

        /// Whether the object holds the AES-GCM suites beside ChaCha20, and so an order among them.
        const has_suite_order = @TypeOf(@as(chapulin.ServerOptions, undefined).cipher_suites) != void;

        /// chapulin's `ch_srv_check`: each provisioned key signs, and the signature verifies. It
        /// draws from the random source of the values' context, for an RSA-PSS salt, and runs no
        /// I/O, so a program runs it once, before it serves.
        pub fn check(config: *const Config) error{IdentityRefused}!void {
            // RFC 9846 §4.5.2: a server's key signs its CertificateVerify, which its public key
            // must verify; a server with no identity has none.
            config.values.check(config.crypto) catch return error.IdentityRefused;
        }
    };
}

/// chapulin's clock (its `cfg.h`): a C function that each session's `init` calls once, with
/// `clock_io`. colibri reads no clock (non-negotiable 3), so the function answers the instant the
/// caller read, which a session keeps in its `instant` until chapulin's `init` has read it.
pub fn clock_at(comptime chapulin: type, instant: *const u64) chapulin.Clock {
    return .{ .now_seconds = &answer_instant, .clock_io = @constCast(instant) };
}

fn answer_instant(clock_io: ?*anyopaque) callconv(.c) u64 {
    const instant: *const u64 = @ptrCast(@alignCast(clock_io.?));
    return instant.*;
}

/// The clock a client's values hold until `start` gives the session its own. It answers 0, which
/// chapulin reads as no clock, so a Web PKI session started without one fails closed.
fn no_clock(comptime chapulin: type) chapulin.Clock {
    return .{ .now_seconds = &answer_none };
}

fn answer_none(clock_io: ?*anyopaque) callconv(.c) u64 {
    assert(clock_io == null);
    return 0;
}

/// Copies a role's suite order into chapulin's list; an empty order keeps chapulin's own.
/// chapulin's `init` refuses a suite the object does not hold and a suite named twice.
fn suite_order(comptime chapulin: type, storage: *[constants.limits.cipher_suites_max]chapulin.Suite, codes: []const u16) Error![]const chapulin.Suite {
    // RFC 9846 §9.1: the suites in the role's order, copied into a list as long as the three
    // colibri admits (decision 45).
    if (codes.len > storage.len) return error.TooManySuites;
    for (codes, storage[0..codes.len]) |code, *suite| suite.* = @enumFromInt(code);
    return storage[0..codes.len];
}

/// The protocol names, most preferred first, which chapulin takes as they are: an empty list
/// sends no ALPN extension (RFC 7301 §3.1).
fn protocols(comptime chapulin: type, names: []const []const u8) Error![]const []const u8 {
    // RFC 7301 §3.1: chapulin's list holds `CH_ALPN_MAX` protocols.
    if (names.len > chapulin.c.CH_ALPN_MAX) return error.TooManyProtocols;
    return names;
}

/// Sets the slot of a role's `options` that `identity`'s scheme names (decision 147). chapulin
/// signs with the key whose scheme the peer offers, and colibri chooses none.
pub fn identity_into(comptime chapulin: type, options: anytype, identity: values.Identity) IdentityError!void {
    const key = identity.key;
    const chain = try certificates(identity.chain);
    // RFC 9846 §4.5.2: the side signs its CertificateVerify with the key, so a key that names
    // no scheme has nothing to sign with.
    const scheme = key.scheme orelse return error.IdentityUnfilled;
    switch (scheme) {
        .ecdsa_secp256r1_sha256 => {
            // RFC 9846 §4.5.1.2: a side picks its certificate by the peer's signature schemes,
            // so two of one scheme leave the choice to no rule.
            if (options.ecdsa_p256 != null) return error.IdentityRepeated;
            options.ecdsa_p256 = .{
                .chain = chain,
                .public_key = key.public_key[0..constants.protocol.p256_public_key_len],
                .private_key = key.private_key[0..constants.protocol.p256_private_key_len],
            };
        },
        .rsa_pss_rsae_sha256 => {
            // RFC 9846 §4.5.1.2, as for P-256 above.
            if (options.rsa_pss != null) return error.IdentityRepeated;
            // `pem.key` wrote chapulin's `RsaKey` at the start of the private space, which is
            // aligned and large enough for it in every object colibri builds.
            comptime assert(@sizeOf(chapulin.RsaKey) <= @sizeOf(@FieldType(values.Key, "private_key")));
            comptime assert(@alignOf(chapulin.RsaKey) <= @alignOf(values.Key) and
                @offsetOf(values.Key, "private_key") % @alignOf(chapulin.RsaKey) == 0);
            const private_key: *const chapulin.RsaKey = @ptrCast(&key.private_key);
            options.rsa_pss = .{
                .chain = chain,
                .public_key = key.public_key[0..private_key.public_key().len],
                .private_key = private_key,
            };
        },
        .mldsa87 => {
            // An object without the slot holds `void` there, so its branch names no field.
            if (comptime !has_mldsa87(@TypeOf(options.*))) {
                // RFC 9846 §4.5.1.2: a side presents a key only for a scheme it can sign with.
                return error.IdentityUnavailable;
            } else {
                // RFC 9846 §4.5.1.2, as for P-256 above.
                if (options.mldsa87 != null) return error.IdentityRepeated;
                options.mldsa87 = .{ .chain = chain, .public_key = &key.public_key, .private_key = &key.private_key };
            }
        },
    }
}

/// Whether a role's options hold chapulin's ML-DSA-87 slot, which a host object's server does.
fn has_mldsa87(comptime Options: type) bool {
    return @FieldType(Options, "mldsa87") != void;
}

/// A chain, the end-entity first (RFC 9846 §4.5.1), which chapulin takes as it is.
fn certificates(chain: []const []const u8) IdentityError![]const []const u8 {
    // RFC 9846 §4.5.1: the certificate_list, at most `certificate_chain_len_max` certificates.
    if (chain.len > constants.limits.certificate_chain_len_max) return error.TooManyCertificates;
    return chain;
}

/// The lengths a session of the object takes, colibri's: the longest chain, and no revocation lists,
/// which only a server that judges a client's chain fills (chapulin's `Limits`, design §8 step 115).
/// chapulin leaves out the space of a client's certificate, and `tls.record.Server` adds it.
pub fn limits_of(comptime chapulin: type) chapulin.Limits {
    return .{
        .chain_max = constants.limits.certificate_chain_len_max,
        .crls_max = constants.limits.crls_max,
    };
}
