//! What each kind of `colibri.Client` does at `init` and at `deinit` (decision 159). `private`
//! opens a UDP socket of each family through colibri's own Rotor host. `attached` joins the
//! program's reactor (decision 205). `hosted` takes each UDP
//! socket that the program's host opened. `client.zig` picks one by the kind's name,
//! so the type function holds no branch for the kind.
const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const server = @import("server");
const tls = @import("tls");
const client_module = @import("client.zig");
const client_loop = @import("client_loop.zig");
const errors = @import("errors.zig");
const host = @import("host.zig");
const rotor_host = @import("rotor_host.zig");
const rotor_host_attached = @import("rotor_host_attached.zig");

const Family = client_loop.Family;

/// The destination of a configuration that names none, which only one with a `unix_path` may be.
pub const no_destination: client.Destination = .{ .addresses = &.{}, .port = 0 };

/// What the pool of a client on a Unix socket gets for an address: 0.0.0.0, which names no peer (RFC
/// 1122 §3.2.1.3).
const unix_destination: client.Destination = .{ .addresses = &.{.init(&@as([ipv4_len]u8, @splat(0)), 0)}, .port = unix_port };
const ipv4_len = 4;
const unix_port: u16 = 80;

/// A client on colibri's own Rotor loop.
pub const private = struct {
    pub const Config = client_module.ClientConfig;
    pub const InitError = errors.ClientInitError;
    pub const RunError = errors.LoopError;
    pub const FetchError = errors.LoopError || client.RequestError || error{ShutDown};

    pub fn Host(comptime sockets_max: u16, comptime operations_max: u32, comptime _: u32, comptime datagrams: bool) type {
        return rotor_host.Host(sockets_max, operations_max, datagrams);
    }

    /// Starts the pool, and opens a UDP socket of each family when the pool offers QUIC
    /// (decision 156 ruling 13). The bind of the first address's family must succeed. A family
    /// that the system refuses for the other one stays closed, and an open of QUIC to it ends
    /// (`client_loop.zig`).
    pub fn init(state: anytype, config: *const Config) InitError!void {
        state.host.prepare();
        state.unix_seconds = config.unix_seconds;
        // Decision 68: the client's host reads each datagram's codepoint and sets the one the
        // pool names, so the pool reads ECN whatever the program set. A pool that does not read
        // it halts on a datagram marked ECT(0), as a `colibri.Server` marks them.
        state.pool_config.ecn = true;
        state.datagram_segments = true;
        if (config.unix_path) |path| return start_unix(state, path);
        try start_pool(state, config.destination);
        if (state.pool.offered.quic) try bind_families(state, &config.destination.addresses[0]);
    }

    /// Starts the pool of a client whose connections go to the Unix socket at `path` (decision 209).
    /// The pool chooses among addresses, so it gets one that the host never dials.
    fn start_unix(state: anytype, path: []const u8) InitError!void {
        state.host.unix_address = rotor_host.unix_address_of(path) catch return error.UnixPathInvalid;
        state.pool_config.protocols.h3 = false;
        try start_pool(state, unix_destination);
    }

    /// Opens a UDP socket of the family of `first`, and one of the other family where the system
    /// allows it.
    fn bind_families(state: anytype, first: *const client.Address) errors.DatagramBindError!void {
        const family = client_loop.family_of(first.*);
        try bind(state, family);
        const other: Family = if (family == .ipv4) .ipv6 else .ipv4;
        bind(state, other) catch {};
    }

    /// Opens the UDP socket of `family` on every interface, on a port the system chooses.
    fn bind(state: anytype, family: Family) errors.DatagramBindError!void {
        const id = client_loop.datagram_id(state.sockets.len, family);
        try state.host.bind_datagram_any(id, family);
        state.udp.open(@intFromEnum(family), id);
    }

    /// Stops the loop that a `fetch` started, and closes the UDP socket when `run` did not
    /// close it.
    pub fn deinit(state: anytype) void {
        client_loop.stop(state);
        state.host.close_open();
    }
};

/// A client on a Rotor reactor that the program owns and ticks (decision 205).
pub const attached = struct {
    /// What an `.attached` client connects to, and where it runs: `ClientConfig`, with the reactor and
    /// the group. A program writes it as a literal, so it has no public name (decision 156 ruling
    /// 2).
    pub const Config = struct {
        /// The program's reactor, from its `shared()`. The program ticked it once before `init`,
        /// with a wait of 0, so its clock has a reading. It holds `operations_max` operations for
        /// this client, beside those of the program's other parts.
        loop: *rotor_host_attached.SharedLoop,
        /// The scheduling group that the client's turns run in. Its shares decide how often they run
        /// while other groups of the reactor have work.
        group: rotor_host_attached.SchedulingGroup,
        destination: client.Destination = no_destination,
        /// `ClientConfig.unix_path`.
        unix_path: ?[]const u8 = null,
        pool: client.Config,
        /// The seconds since 1970 at `init`, when the client starts.
        unix_seconds: u64,
    };

    /// The pool's refusals, a UDP socket that did not open, and a refusal of the reactor.
    pub const InitError = errors.ClientInitError || errors.JoinError;
    /// An attached client has no run and no fetch, so each set is empty.
    pub const RunError = error{};
    pub const FetchError = error{};

    pub fn Host(comptime sockets_max: u16, comptime operations_max: u32, comptime slots: u32, comptime datagrams: bool) type {
        return rotor_host_attached.Host(sockets_max, operations_max, slots, datagrams);
    }

    /// Starts the pool at the reactor's instant, and joins the reactor. The pool opens no
    /// connection before a request.
    pub fn init(state: anytype, config: *const Config) InitError!void {
        const now_ns = config.loop.now_ns();
        if (now_ns == 0) return error.LoopNotTicked;
        state.latest_ns = now_ns;
        errdefer state.host.close_open();
        try private.init(state, &.{ .destination = config.destination, .unix_path = config.unix_path, .pool = config.pool, .unix_seconds = config.unix_seconds });
        client_loop.start(state, now_ns);
        try state.host.join(config.loop, config.group, state, client_loop, state.udp.served);
    }

    /// Leaves the reactor. Before `stopped()` holds, an operation may still name the client's
    /// memory, so the client halts (decision 159, rule 2).
    pub fn deinit(state: anytype) void {
        if (!state.stopped()) std.debug.panic("colibri: deinit of an .attached object before stopped() (decision 159, rule 2)", .{});
        state.host.leave();
    }
};

/// A client on the program's loop.
pub const hosted = struct {
    /// What a `.hosted` client connects to (decision 159). It is `ClientConfig` plus the UDP
    /// sockets that the host opened before `init`. A program writes it as a literal, so it has no
    /// public name (decision 156 ruling 2).
    pub const Config = struct {
        /// The server's addresses and the origin's port, as `ClientConfig.destination` holds
        /// them.
        destination: client.Destination,
        /// The pool's configuration. `init` sets its `ecn` from the UDP sockets' `Features`.
        pool: client.Config,
        /// Two readings of the instant of `init`, which the program reads from its clocks: the
        /// seconds since 1970, at which a web PKI trust judges each chain's dates, and the host's
        /// monotonic nanoseconds, which every later call passes (decision 159 as amended on
        /// 2026-11-10). It has no default, because no instant is right to assume.
        now: server.Timestamp,
        /// One UDP socket for each family. A family that the host could not open stays null, and
        /// the pool falls back to TCP for it (decision 156 ruling 13).
        datagram: struct { ipv4: ?host.Features = null, ipv6: ?host.Features = null } = .{},
    };

    /// The pool's refusals. A hosted client binds nothing and parses no text.
    pub const InitError = client.StartError;
    /// A hosted client has no run and no fetch, so each set is empty.
    pub const RunError = error{};
    pub const FetchError = error{};

    /// A hosted client has no host of colibri's.
    pub fn Host(comptime _: u16, comptime _: u32, comptime _: u32, comptime _: bool) type {
        return void;
    }

    /// Takes the UDP socket of each family that the host opened. With no socket at all the pool
    /// offers no QUIC. An open of QUIC to a family with no socket ends, and the pool opens TCP
    /// (decision 156 ruling 13, `client_loop.zig`). A destination can change family at
    /// `set_destination`, so the pool's ECN and the segments hold only when each socket has them.
    /// The run starts at `config.now`, which `unix_seconds` counts from (non-negotiable 3).
    pub fn init(state: anytype, config: *const Config) InitError!void {
        state.unix_seconds = config.now.unix_seconds;
        state.latest_ns = config.now.monotonic_ns;
        const opened = config.datagram.ipv4 != null or config.datagram.ipv6 != null;
        if (!opened) state.pool_config.protocols.h3 = false;
        const features = shared_features(config.datagram.ipv4, config.datagram.ipv6);
        // Decision 159: a host that cannot read the codepoint leaves the pool's ECN off, so it
        // never halts on ECT(0) (decision 68 as amended).
        state.pool_config.ecn = features.ecn;
        state.datagram_segments = features.segments;
        try start_pool(state, config.destination);
        if (state.pool.offered.quic) {
            assert(opened);
            if (config.datagram.ipv4 != null) state.udp.open(@intFromEnum(Family.ipv4), client_loop.datagram_id(state.sockets.len, .ipv4));
            if (config.datagram.ipv6 != null) state.udp.open(@intFromEnum(Family.ipv6), client_loop.datagram_id(state.sockets.len, .ipv6));
        }
        client_loop.start(state, config.now.monotonic_ns);
    }

    /// A host calls `deinit` once `stopped()` holds (decision 159, rule 2). Before it, an
    /// operation may still name the client's memory, so the client halts.
    pub fn deinit(state: anytype) void {
        if (!client_loop.finished(state)) std.debug.panic("colibri: deinit of a .hosted object before stopped() (decision 159, rule 2)", .{});
    }
};

/// What a host does on each UDP socket that it opened: a feature holds only when it holds on each
/// one. With no socket, none holds.
fn shared_features(ipv4: ?host.Features, ipv6: ?host.Features) host.Features {
    if (ipv4 == null and ipv6 == null) return .{};
    const first = ipv4 orelse ipv6.?;
    const second = ipv6 orelse first;
    return .{ .segments = first.segments and second.segments, .ecn = first.ecn and second.ecn };
}

/// Starts the pool on `destination`, with the receive pool its QUIC connections use, or none for a
/// client with no QUIC.
fn start_pool(state: anytype, destination: client.Destination) client.StartError!void {
    const storage: ?client.ReceiveStorage = if (@TypeOf(state.receive_pool) == void) null else state.receive_pool.storage();
    try state.pool.init(&state.pool_memory, &state.pool_config, &destination, storage);
}
