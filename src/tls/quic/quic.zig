//! QUIC sessions for h3 (decisions 94 and 97, design §8 step 16b): chapulin's
//! `TRANSPORT=quic-nonblocking` client and server behind colibri's `tls_provider.QuicProvider`
//! (`quic_provider.zig`) and `crypto.Suite` (`quic_suite.zig`).
//!
//! A program converts its values once into a `ClientConfig` or `ServerConfig`, then for each
//! connection places a session, calls `start` with the connection's clock, and hands `provider()`
//! and `suite()` to its `quic.Connection`. chapulin's session starts when colibri gives the
//! provider its transport parameters (RFC 9001 §8.2), and the caller then installs the Initial
//! keys through the suite (§5.2). The caller does not move a session after `start`: chapulin keeps
//! pointers into it.
const std = @import("std");
const tls_provider = @import("tls_provider");
const crypto = @import("crypto");
const chapulin = @import("stdx").crypto.quic;
const constants = @import("../constants.zig");
const values = @import("../values.zig");
const config_module = @import("../config.zig");
const ticket = @import("../ticket.zig");
const quic_provider = @import("quic_provider.zig");
const quic_suite = @import("quic_suite.zig");

/// The program's one `stdx.crypto.init(features, random)`, which `values.Client.crypto` holds.
const Context = @import("stdx").crypto.Context;

pub const ClientConfig = config_module.ClientConfig(chapulin);
pub const ServerConfig = config_module.ServerConfig(chapulin);
pub const ConfigError = config_module.Error;
pub const State = quic_provider.State;
pub const Retry = quic_suite.Retry;
pub const token_key_len = quic_suite.token_key_len;

/// The version a client's session starts in when neither its configuration nor the ticket it
/// offers names one (decision 111): version 1 (RFC 9000 §15). It is the oldest version colibri's
/// `quic` speaks, which RFC 9368 §2.5 suggests as a client's original version.
const original_version_default: chapulin.Version = .v1;

/// The version a ticket's connection negotiated, which RFC 9369 §5 binds it to, or null for no
/// ticket, a ticket a TCP connection issued, or a version colibri does not run.
fn ticket_version(resumption: ?values.Resumption) ?chapulin.Version {
    const offer = resumption orelse return null;
    const named = std.enums.fromInt(crypto.suite.Version, offer.ticket.quic_version) orelse return null;
    return @enumFromInt(@intFromEnum(named));
}

pub const Error = error{
    /// The ticket's fields are not ones chapulin can offer (RFC 9846 §4.7.1), or it was issued by
    /// a TCP connection or in another QUIC version (RFC 9369 §5). Nothing was sent, and a caller
    /// may start again without it.
    Refused,
};

pub const Client = struct {
    session: chapulin.Client(constants.limits.receive_len, config_module.limits_of(chapulin)),
    /// The ticket this connection offers, in chapulin's form; the session points at its PSK.
    offered: chapulin.Ticket,
    /// The values this connection starts from, which chapulin reads when its session starts.
    chosen: chapulin.ClientOptions,
    /// The configuration's context, which the session's `init` takes (decision 175).
    crypto: Context,
    /// The instant `start` was given, which `chosen`'s clock answers (`config.clock_at`).
    instant: u64,
    state: State,

    pub const is_client = true;
    const Provider = quic_provider.Provider(Client);
    const Suite = quic_suite.Suite(Client);

    /// Prepares the connection's values. Every draw the session makes comes from the random
    /// source of the configuration's context (decision 175). `now_seconds` is the clock a Web PKI
    /// chain is judged at, which the caller read (non-negotiable 3). chapulin judges a ticket's
    /// age when its session starts, and refuses a stale one then.
    pub fn start(client: *Client, config: *const ClientConfig, now_seconds: u64, resumption: ?values.Resumption) Error!void {
        client.state = .{};
        client.chosen = config.values;
        client.crypto = config.crypto;
        // RFC 9368 §2.5: the version of the client's first Initial packet, its original one: the
        // version its configuration names, else its ticket's (decision 111), else version 1.
        client.chosen.quic_version = config.values.quic_version orelse ticket_version(resumption) orelse original_version_default;
        client.instant = now_seconds;
        switch (client.chosen.trust) {
            .web_pki => |*judged| judged.clock = config_module.clock_at(chapulin, &client.instant),
            .pins => {},
        }
        const offer = resumption orelse return;
        // RFC 9369 §5: a client MUST NOT start a connection with a ticket another version issued.
        if (!ticket.fits(offer.ticket, @intFromEnum(client.chosen.quic_version.?))) return error.Refused;
        // RFC 9846 §4.7.1: a ticket's PSK is a hash length, which chapulin checks here.
        client.offered = ticket.offered(chapulin, offer) catch return error.Refused;
        client.chosen.ticket = &client.offered;
        client.chosen.ticket_age_ms = offer.age_ms;
    }

    pub fn provider(client: *Client) tls_provider.QuicProvider {
        return .{ .context = @ptrCast(client), .vtable = &Provider.vtable };
    }

    pub fn suite(client: *Client) crypto.Suite {
        return .{ .context = @ptrCast(client), .vtable = &Suite.vtable };
    }

    /// What a `KEYLOG=on` object's `ch_keylog` reads from the provider's state, which
    /// `chapulin.hook_context` answers. Set after `start` and before the transport parameters.
    pub fn set_keylog_context(client: *Client, context: ?*anyopaque) void {
        client.state.keylog_context = context;
    }

    /// The version the client's first Initial packet carries (RFC 9368 §2), which `start` chose
    /// and the connection starts in too.
    pub fn original_version(client: *const Client) crypto.suite.Version {
        return @enumFromInt(@intFromEnum(client.chosen.quic_version.?));
    }

    /// The latest ticket the server sent, which the call hands over and clears (RFC 9846 §4.7.1).
    pub fn take_ticket(client: *Client) ?values.Ticket {
        if (!client.state.started) return null;
        var taken = client.session.take_ticket() orelse return null;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&taken));
        return ticket.value_of(chapulin, &taken);
    }

    /// Whether a ticket this client offered authenticated the handshake (RFC 9846 §2.2).
    pub fn resumed(client: *const Client) bool {
        return client.state.started and client.session.psk_selected();
    }

    /// What the handshake selected, as a record session's provider reports it: TLS 1.3, the
    /// cipher suite and the key-exchange group (RFC 9846 §4.3.8), or null before the handshake
    /// completed (RFC 9001 §4.1.1).
    pub fn negotiated(client: *const Client) ?tls_provider.Negotiated {
        if (!client.state.started or client.session.state() != .connected) return null;
        const suite_chosen = client.session.suite() orelse return null;
        const group = client.session.group() orelse return null;
        return .{
            // RFC 9001 §4.2: QUIC runs TLS 1.3 alone.
            .version = tls_provider.constants.protocol.version_tls_1_3,
            .cipher_suite = @intFromEnum(suite_chosen),
            .group = @intFromEnum(group),
        };
    }

    /// Wipes every key the session holds, the offered ticket's copy included, and ends it.
    pub fn close(client: *Client) void {
        if (client.state.started) client.session.close();
        std.crypto.secureZero(u8, std.mem.asBytes(&client.offered));
    }
};

pub const Server = struct {
    session: chapulin.Server(constants.limits.receive_len, config_module.server_limits_of(chapulin)),
    /// The server_name the client sent, which chapulin copies here (RFC 9846 §9.2).
    server_name: [constants.limits.server_name_len_max]u8,
    /// The values this connection starts from, which chapulin reads when its session starts.
    chosen: chapulin.ServerOptions,
    /// The configuration's context, which the session's `init` takes (decision 175).
    crypto: Context,
    /// The instant `start` was given, which `chosen`'s clock answers (`config.clock_at`).
    instant: u64,
    state: State,

    pub const is_client = false;
    const Provider = quic_provider.Provider(Server);
    const Suite = quic_suite.Suite(Server);

    /// Prepares the connection's values. Every draw the session makes comes from the random
    /// source of the configuration's context (decision 175). `now_seconds` is the clock its
    /// tickets are issued and judged at, or 0 for none. `original` is the version of the client's
    /// first Initial packet.
    pub fn start(server: *Server, config: *const ServerConfig, now_seconds: u64, original: crypto.suite.Version) void {
        server.state = .{};
        server.chosen = config.values;
        server.crypto = config.crypto;
        server.instant = now_seconds;
        server.chosen.clock = config_module.clock_at(chapulin, &server.instant);
        // RFC 9368 §2: the session starts in the version of the client's first Initial packet.
        server.chosen.quic_version = @enumFromInt(@intFromEnum(original));
    }

    pub fn provider(server: *Server) tls_provider.QuicProvider {
        return .{ .context = @ptrCast(server), .vtable = &Provider.vtable };
    }

    pub fn suite(server: *Server) crypto.Suite {
        return .{ .context = @ptrCast(server), .vtable = &Suite.vtable };
    }

    pub fn set_keylog_context(server: *Server, context: ?*anyopaque) void {
        server.state.keylog_context = context;
    }

    /// The version of the client's first Initial packet, which `start` was given (RFC 9368 §2).
    pub fn original_version(server: *const Server) crypto.suite.Version {
        return @enumFromInt(@intFromEnum(server.chosen.quic_version.?));
    }

    /// The chooser chapulin asks for the negotiated version (decision 111), set after `start` and
    /// before the transport parameters. Without one the server keeps the client's original version.
    pub fn set_version_chooser(server: *Server, chooser: tls_provider.VersionChooser) void {
        server.state.chooser = chooser;
        server.chosen.choose_version = choose_version;
    }

    /// chapulin's `choose_version` (its decision 79), once the client's transport parameters are
    /// here and before anything is sent. The hook's context is the provider's state, this server's.
    fn choose_version(context: ?*anyopaque) chapulin.Version {
        const state: *State = @ptrCast(@alignCast(context.?));
        const server: *Server = @fieldParentPtr("state", state);
        const chooser = state.chooser.?;
        // RFC 9001 §8.2: chapulin holds the client's parameters by now, so none is a refusal.
        const client_parameters = (server.session.peer_transport_params() catch null) orelse &.{};
        return @enumFromInt(chooser.choose(chooser.context, client_parameters, state.local_parameters[0..state.local_len]));
    }

    /// The server_name the client sent, or null when it sent none or a longer one.
    pub fn sni(server: *const Server) ?[]const u8 {
        if (!server.state.started) return null;
        return server.session.sni();
    }

    /// Whether a ticket this server issued authenticated the handshake, which then carried no
    /// Certificate (RFC 9846 §2.2).
    pub fn resumed(server: *const Server) bool {
        return server.state.started and server.session.psk_selected();
    }

    /// Wipes every key the session holds and ends it.
    pub fn close(server: *Server) void {
        if (server.state.started) server.session.close();
    }
};

test "design §8 step 63: a server session takes the server's limits, and a client the client's" {
    // A server's limits hold no trust anchors, which only a client fills.
    const server_limits = comptime config_module.server_limits_of(chapulin);
    try std.testing.expectEqual(0, server_limits.anchors_max);
    try std.testing.expect(@FieldType(Server, "session") == chapulin.Server(constants.limits.receive_len, server_limits));
    try std.testing.expect(@FieldType(Client, "session") == chapulin.Client(constants.limits.receive_len, config_module.limits_of(chapulin)));
}

test "design §8 step 115: no session holds a certificate revocation list" {
    // chapulin's default is 16 lists. Only a server that requests a client certificate reads one.
    try std.testing.expectEqual(0, comptime config_module.limits_of(chapulin).crls_max);
    try std.testing.expectEqual(0, comptime config_module.server_limits_of(chapulin).crls_max);
}

test "decision 115: a client's and a server's public calls are these" {
    const public_names = @import("crypto").core.public_names;
    // `is_client` is what the module's files read to tell the two roles apart.
    try public_names.expect(Client, &.{
        "is_client",        "start",       "provider", "suite",      "set_keylog_context",
        "original_version", "take_ticket", "resumed",  "negotiated", "close",
    });
    try public_names.expect(Server, &.{
        "is_client",           "start", "provider", "suite", "set_keylog_context", "original_version",
        "set_version_chooser", "sni",   "resumed",  "close",
    });
}

test {
    _ = @import("quic_test.zig");
    _ = @import("quic_vectors_test.zig");
    _ = @import("quic_version_test.zig");
    _ = @import("quic_aes_test.zig");
    _ = @import("quic_packet_number_test.zig");
}
