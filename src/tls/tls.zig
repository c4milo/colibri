//! colibri's TLS (decisions 94 and 97, design §8 step 16): chapulin's sessions behind colibri's two
//! vtables. A program converts its values (`values.zig`) once for each object, starts a session per
//! connection, and hands the session's provider to the connection. The HTTP modules import none of
//! this: a cleartext program never links chapulin.
//!
//! Record mode serves h2 and h11 over the TCP object (`record/`), and QUIC mode serves h3 over the
//! QUIC object (`quic/`), filling `tls_provider.QuicProvider` and `crypto.Suite`. chapulin holds
//! every key, and colibri passes it pointers to the caller's keys and never reads one
//! (non-negotiable 2). Each session draws from the random source of the `stdx.crypto.Context` its
//! configuration holds (decision 175). chapulin's module defines its one hook, `ch_assert_fail`,
//! and a program may replace it (decision 172).
//!
//! This root is the module's API file (decision 115). It exports the names code outside the
//! module uses: a type under its own name, a function or a constant under the namespace of its
//! file, and no file but `constants`.
const std = @import("std");

pub const constants = @import("constants.zig");

/// Every file of the module. None of these is exported: the names below are.
const files = struct {
    pub const values = @import("values.zig");
    pub const record = @import("record/record.zig");
    pub const quic = @import("quic/quic.zig");
    pub const pem = @import("pem.zig");
};

pub const Anchor = files.values.Anchor;
pub const Pin = files.values.Pin;
pub const Trust = files.values.Trust;
pub const Client = files.values.Client;
pub const Server = files.values.Server;
pub const Ticket = files.values.Ticket;
pub const Resumption = files.values.Resumption;
pub const SignatureScheme = files.values.SignatureScheme;
pub const Key = files.values.Key;
pub const Identity = files.values.Identity;

pub const record = struct {
    pub const Client = files.record.Client;
    pub const ClientConfig = files.record.ClientConfig;
    pub const Server = files.record.Server;
    pub const ServerConfig = files.record.ServerConfig;
    pub const alert_record_len = files.record.alert_record_len;
    pub const FailError = files.record.FailError;
    pub const Error = files.record.Error;
    pub const Progress = files.record.Progress;
    pub const ConfigError = files.record.ConfigError;
    pub const IdentityError = files.record.IdentityError;
    pub const present = files.record.present;
    pub const require_client = files.record.require_client;
};

pub const quic = struct {
    pub const Client = files.quic.Client;
    pub const ClientConfig = files.quic.ClientConfig;
    pub const Error = files.quic.Error;
    pub const Retry = files.quic.Retry;
    pub const Server = files.quic.Server;
    pub const ServerConfig = files.quic.ServerConfig;
    pub const State = files.quic.State;
    pub const token_key_len = files.quic.token_key_len;
};

pub const pem = struct {
    pub const Error = files.pem.Error;
    pub const chain = files.pem.chain;
    pub const key = files.pem.key;
    pub const anchors = files.pem.anchors;
};

comptime {
    // chapulin's module exports `ch_assert_fail` from a comptime block, and Zig runs that block
    // only when something references the module. The library links chapulin's objects whenever a
    // program imports this module, so this reference keeps the export beside them (decisions 172
    // and 174).
    _ = @import("stdx").crypto;
}

test "decision 115: the root exports the names code outside the module uses" {
    // Decision 175 takes out `Random`, `Cpu` and `Timing`: the values hold the program's
    // `stdx.crypto.Context` in their place.
    try @import("crypto").core.public_names.expect(@This(), &.{
        "constants",       "Anchor", "Pin",      "Trust",
        "Client",          "Server", "Ticket",   "Resumption",
        "SignatureScheme", "Key",    "Identity", "record",
        "quic",            "pem",
    });
    try @import("crypto").core.public_names.expect(pem, &.{ "Error", "chain", "key", "anchors" });
    try @import("crypto").core.public_names.expect(record, &.{
        "Client",    "ClientConfig",   "Server",   "ServerConfig", "alert_record_len",
        "FailError", "Error",          "Progress", "ConfigError",  "IdentityError",
        "present",   "require_client",
    });
}

test {
    // Every file's tests run, whether or not the root exports a name of it.
    std.testing.refAllDecls(files);
    // Every name the root exports resolves, in each namespace it declares.
    _ = @import("crypto").core.public_names.reference(@This(), &.{});
}
