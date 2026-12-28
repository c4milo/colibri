//! What each kind of `colibri.Server` does at `init` and at `deinit` (decision 159). `private`
//! binds through colibri's own Rotor host. `attached` binds the same way, and joins the program's
//! reactor (decision 205). `hosted` takes the sockets that the program's host
//! opened, and starts the engine. `server.zig` picks one by the kind's name, so the type function
//! holds no branch for the kind.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const tls = @import("tls");
const stdx = @import("stdx");
const identity_module = @import("identity.zig");
const server_module = @import("server.zig");
const server_loop = @import("server_loop.zig");
const server_udp = @import("server_udp.zig");
const server_bind = @import("server_bind.zig");
const host = @import("host.zig");
const rotor_host = @import("rotor_host.zig");
const rotor_host_attached = @import("rotor_host_attached.zig");
const errors = @import("errors.zig");
const entropy = @import("rotor_host_entropy.zig");

const Identity = identity_module.Identity;

/// A server on colibri's own Rotor loop.
pub const private = struct {
    pub const Config = server_module.ServerConfig;
    pub const InitError = server_module.InitError;

    pub fn Host(comptime sockets_max: u16, comptime operations_max: u32, comptime _: u32, comptime datagrams: bool) type {
        return rotor_host.Host(sockets_max, operations_max, datagrams);
    }

    /// Reads the identity, binds the listener, and opens the UDP socket on the listener's port
    /// when the server serves h3. `config` points to the `Config` of `private` or of `attached`.
    pub fn init(state: anytype, config: anytype, quic_slots: bool) InitError!void {
        const listener = @TypeOf(state.*).listener;
        state.host.prepare();
        // Decision 150 ruling 9: a program that passes no context gets one of its engine's
        // features and the operating system's entropy.
        state.crypto = config.crypto orelse stdx.crypto.init(config.engine.cpu_features, entropy.random());
        // Decision 68: the server's own host reads each datagram's codepoint and sets the one the
        // engine names, so the engine reads ECN whatever the program set.
        state.engine_config.ecn = true;
        // An `.attached` server with no TCP connection serves h3 alone (decision 205).
        const address: ?[]const u8 = config.host;
        state.listening = state.sockets.len > 0 and address != null;
        state.datagram_segments = true;
        // Decision 161: `run` starts the engine at these Unix seconds, which its tickets carry.
        state.unix_seconds = config.unix_seconds;
        // A server that `init` does not return keeps no private key, cookie key or ticket key.
        errdefer server_module.wipe_keys(state);
        try load(state, config.identity, .{ .current = config.ticket_key, .previous = config.ticket_key_previous });
        const text = address orelse return;
        const h3 = server_udp.served(quic_slots, config.identity != null);
        const datagram = @TypeOf(state.*).datagram;
        if (state.listening) {
            try server_bind.bind(&state.host, listener, datagram, text, config.port, h3);
        } else {
            try state.host.bind_datagram(datagram, text, config.port);
        }
        errdefer state.host.close_open();
        if (h3) server_udp.opened(state, state.host.bound_port);
    }

    /// Closes the listener and the UDP socket when `run` did not close them.
    pub fn deinit(state: anytype) void {
        state.host.close_open();
    }
};

/// A server on a Rotor reactor that the program owns and ticks (decision 205).
pub const attached = struct {
    /// What an `.attached` server binds, how it answers, and where it runs: `ServerConfig`, with the
    /// reactor and the group. A program writes it as a literal, so it has no public name (decision
    /// 156 ruling 2).
    pub const Config = struct {
        /// The program's reactor, from its `shared()`. The program ticked it once before `init`,
        /// with a wait of 0, so its clock has a reading. It holds `operations_max` operations for
        /// this server, beside those of the program's other parts.
        loop: *rotor_host_attached.SharedLoop,
        /// The scheduling group that the server's turns run in. Its shares decide how often they run
        /// while other groups of the reactor have work.
        group: rotor_host_attached.SchedulingGroup,
        /// The address bound, as `ServerConfig.host`. Null binds nothing, and the server serves only
        /// what `add_connection` gives it (decision 209).
        host: ?[]const u8 = "127.0.0.1",
        port: u16 = 0,
        identity: ?Identity = null,
        /// The seconds since 1970 at `init`, when the server starts (decision 161).
        unix_seconds: u64,
        crypto: ?stdx.crypto.Context = null,
        ticket_key: ?[tls.constants.protocol.server_key_len]u8 = null,
        ticket_key_previous: ?[tls.constants.protocol.server_key_len]u8 = null,
        engine: server.Config,
    };

    /// What `.private` returns at `init` and at the start of `run`, and a refusal of the reactor.
    pub const InitError = server_module.InitError || server.StartError || errors.JoinError;

    pub fn Host(comptime sockets_max: u16, comptime operations_max: u32, comptime slots: u32, comptime datagrams: bool) type {
        return rotor_host_attached.Host(sockets_max, operations_max, slots, datagrams);
    }

    /// Binds as `.private` does, starts the engine at the reactor's instant, and joins the reactor.
    pub fn init(state: anytype, config: *const Config, quic_slots: bool) InitError!void {
        const now_ns = config.loop.now_ns();
        if (now_ns == 0) return error.LoopNotTicked;
        // RFC 9114 §3.1: h3 runs over QUIC, which needs TLS, so a server for h3 alone needs an identity.
        if (state.sockets.len == 0 and config.identity == null) @panic("colibri: an .attached server for h3 alone needs Config.identity (decision 205)");
        if (state.sockets.len == 0 and config.host == null) @panic("colibri: an .attached server for h3 alone needs Config.host (decision 209)");
        try private.init(state, config, quic_slots);
        errdefer {
            state.host.close_open();
            server_module.wipe_keys(state);
        }
        try server_loop.start(state, .{ .unix_seconds = config.unix_seconds, .monotonic_ns = now_ns });
        try state.host.join(config.loop, config.group, state, server_loop, state.udp.served);
    }

    /// Leaves the reactor and closes the UDP socket. The listener closed after `shutdown`. Before `stopped()` holds, an operation may still
    /// name the server's memory, so the server halts (decision 159, rule 2).
    pub fn deinit(state: anytype) void {
        if (!state.stopped()) std.debug.panic("colibri: deinit of an .attached object before stopped() (decision 159, rule 2)", .{});
        state.host.leave();
    }
};

/// A server on the program's loop.
pub const hosted = struct {
    /// What a `.hosted` server serves (decision 159). It is `ServerConfig` with the fields of the
    /// bind removed, plus the sockets that the host opened before `init`. A program writes it as
    /// a literal, so it has no public name (decision 156 ruling 2).
    pub const Config = struct {
        identity: ?Identity = null,
        /// The program's one `stdx.crypto.init(features, random)` (decision 175). A hosted server
        /// has no default, since it draws from no system source (decision 150 ruling 9 as
        /// amended).
        crypto: stdx.crypto.Context,
        /// Two readings of the instant of `init`, which the program reads from its clocks. The
        /// engine starts at it: its deadlines count on the host's monotonic clock, which every
        /// later call passes, and with a ticket key its tickets carry the Unix seconds (decision
        /// 159 as amended on 2026-11-10). It has no default, because no instant is right to
        /// assume.
        now: server.Timestamp,
        /// The key the server seals its session tickets under, which it copies, or null to draw
        /// one from the context's source (decision 161). The server wipes its copy at `deinit`.
        ticket_key: ?[tls.constants.protocol.server_key_len]u8 = null,
        /// The key the server sealed its tickets under before `ticket_key`, as
        /// `ServerConfig.ticket_key_previous` is (decision 161 as amended).
        ticket_key_previous: ?[tls.constants.protocol.server_key_len]u8 = null,
        /// What the engine starts from, its `tls_buffer` too (decision 167). `colibri` fills its
        /// `tls` from `identity`, and sets its `ecn` from the UDP socket's `Features`. The host
        /// knows its port, so the program names the h3 alternative in `h3_alternative` itself
        /// (RFC 7838 §3). It has no default, since its `cpu_features` has none (decision 169).
        engine: server.Config,
        sockets: struct {
            /// The host opened the TCP listener `listener`.
            listener: bool = true,
            /// The host opened the UDP socket `datagram`, and what it does on it.
            datagram: ?host.Features = null,
        } = .{},
    };

    /// The identity's PEM text refused, or the engine's start refused.
    pub const InitError = identity_module.LoadError || server.StartError;

    /// A hosted server has no host of colibri's.
    pub fn Host(comptime _: u16, comptime _: u32, comptime _: u32, comptime _: bool) type {
        return void;
    }

    /// Reads the identity and starts the engine at `config.now` (non-negotiable 3).
    pub fn init(state: anytype, config: *const Config, quic_slots: bool) InitError!void {
        state.crypto = config.crypto;
        state.listening = config.sockets.listener;
        const features = config.sockets.datagram;
        // Decision 159: a host that cannot read the codepoint leaves the engine's ECN off, so it
        // never halts on ECT(0) (decision 68 as amended).
        state.engine_config.ecn = if (features) |held| held.ecn else false;
        state.datagram_segments = if (features) |held| held.segments else false;
        errdefer server_module.wipe_keys(state);
        state.unix_seconds = config.now.unix_seconds;
        try load(state, config.identity, .{ .current = config.ticket_key, .previous = config.ticket_key_previous });
        if (server_udp.served(quic_slots and features != null, config.identity != null)) state.udp.open(0, @TypeOf(state.*).datagram);
        try server_loop.start(state, config.now);
    }

    /// A host calls `deinit` once `stopped()` holds (decision 159, rule 2). Before it, an
    /// operation may still name the server's memory, so the server halts.
    pub fn deinit(state: anytype) void {
        if (!server_loop.finished(state)) std.debug.panic("colibri: deinit of a .hosted object before stopped() (decision 159, rule 2)", .{});
    }
};

/// Reads `identity`, when the program gave one, into the engine's TLS values, with the ticket keys.
fn load(state: anytype, identity: ?Identity, keys: identity_module.TicketKeys) identity_module.LoadError!void {
    assert(state.engine_config.tls == null);
    const held = identity orelse return;
    state.engine_config.tls = try identity_module.load(held, &state.identity, state.crypto, keys);
}
