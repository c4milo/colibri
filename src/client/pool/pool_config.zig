//! A pool's configuration (decision 120, design §8 step 21c): one TLS value, the protocols the
//! client speaks, and what its TCP or QUIC connections alone take. `ConnectionPool.init` builds from it,
//! in the pool's own storage, the TLS configuration of each transport the pool offers and
//! the configuration each connection borrows. `client.zig` exports `Config` and `StartError`
//! under their own names.
const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");
const tls_provider = @import("tls_provider");
const h11 = @import("h11");
const http = @import("http");
const constants = @import("../constants.zig");
const coding = @import("../coding.zig");
const coding_pool = @import("../coding_pool.zig");
const protocols_module = @import("../protocols.zig");
const connection_module = @import("../connection/connection.zig");
const quic_module = @import("quic");
const quic_connection = @import("../quic/quic_connection.zig");

/// What a pool to one origin starts from. Each pool copies it at `init` (decision 158 ruling 2),
/// so the program may change or free it once `init` returns.
pub const Config = struct {
    /// How the client judges the server, given once for TCP and QUIC, or null for cleartext. Its
    /// `alpn` stays empty: the pool names the protocols `protocols` allows (decision 117).
    tls: ?tls.Client = null,
    /// The HTTP protocols the client speaks (decision 117). A TCP connection speaks h11 or h2, and
    /// a QUIC connection h3 alone (RFC 9114 §3.1).
    protocols: protocols_module.Protocols = .{},
    /// TCP connections the pool holds at most: from 1 to `constants.limits.pool_tcp_connections_max`
    /// (decision 125). `memory_bytes` sizes the memory they take.
    tcp_connections: u16 = 1,
    /// Requests the pool holds at once, each until its `finished` event: from 1 to
    /// `constants.limits.pool_requests_max`.
    requests: u16 = constants.limits.requests_max,
    /// Requests one connection holds at once, each a stream over h2 and h3: from 1 to
    /// `constants.limits.connection_requests_max` (decision 186). `memory_bytes` sizes the memory
    /// they take. Over h11 a connection sends at most `h11.constants.limits.pipeline_depth_max`
    /// of them before a response, and the rest wait in their slots.
    connection_requests: u16 = constants.limits.requests_max,
    /// The authority every request names: `:authority` in h2 and h3 (RFC 9113 §8.3.1, RFC 9114
    /// §4.3.1) and Host in h11 (RFC 9112 §3.2).
    authority: []const u8,
    /// The content codings the client offers in each request's Accept-Encoding, in its order of
    /// preference, and the decoder pools it removes them with, which several pools may share
    /// (decision 101 as amended): `decoders` for `gzip` and `deflate`, `zstd_decoders` and
    /// `br_decoders`. Each coding is named once at most and has its decoder pool, and each decoder
    /// pool given serves a coding named.
    codings: []const http.content_coding.Coding = &.{},
    decoders: ?h11.coding.Storage = null,
    zstd_decoders: ?coding_pool.ZstdDecoders = null,
    br_decoders: ?coding_pool.BrotliDecoders = null,
    /// The CPU features each decoder of the pools above runs on (decision 169): the program's,
    /// from `CpuFeatures.detect()`, which it calls once. colibri never asks the CPU itself, and
    /// the field has no default, so no program keeps the build target's features by mistake.
    cpu_features: coding_pool.CpuFeatures,
    /// Whether the pool may open QUIC when neither an HTTPS record nor Alt-Svc says whether the
    /// origin speaks h3 (RFC 9114 §3.1). When false, QUIC waits for a TCP response's Alt-Svc.
    /// `protocols.prefer` says which transport opens first.
    quic_unadvertised: bool = true,
    /// How long QUIC's handshake runs before TCP opens beside it, in nanoseconds, under
    /// `protocols.prefer = .quic`.
    fallback_delay_ns: u64 = constants.policy.fallback_delay_ns_default,
    /// QUIC connections alone. Decision 68: whether the caller reads each datagram's ECN codepoint
    /// and sets the one `send_datagram` names.
    ecn: bool = false,
    /// QUIC connections alone: the congestion controller each one runs (decisions 133, 136 and
    /// 143), BBRv3 by default, CUBIC, or RFC 9002's NewReno. Under BBRv3 each connection draws its
    /// probe waits from the source of the context in `tls` (decision 175).
    congestion_controller: quic_module.CongestionController = .bbr,
    /// QUIC connections alone: where the program keeps RFC 9959's saved sets, so a connection to a
    /// server starts near an earlier one's rate (decision 149), or null for none, and the bounds on
    /// a connection that resumes.
    resumes: ?quic_module.ResumeProvider = null,
    resume_bounds: quic_module.ResumeBounds = .{},
    /// QUIC connections alone: the idle timeout the client advertises (RFC 9000 §10.1), in
    /// milliseconds.
    idle_timeout_ms: u64 = constants.policy.quic_idle_timeout_ms_default,
    /// How long the client waits for what it no longer needs (decision 146).
    timeouts: Timeouts = .{},
};

/// Each limit on the time the client waits, or null to turn it off.
pub const Timeouts = struct {
    /// h11 connections alone: how long a connection reads and drops a response the caller
    /// cancelled, or whose content did not fit, from the cancel or the call that found it did not
    /// fit (decision 146). When it runs out, the connection fails. 0 fails it at once.
    drop_ns: ?u64 = constants.policy.drop_timeout_ns,
    /// How long a TCP connect may take before the attempt ends as a refused connect does
    /// (decision 153 ruling 9). The pool opens no socket, so the program's loop bounds the
    /// connect: `colibri.Client` passes it to Rotor. 0 ends the connect at once.
    connect_ns: ?u64 = constants.policy.connect_timeout_ns,
    /// How long the TLS handshake of a TCP connection may take before the pool closes the
    /// connection, or null for no limit (decision 204). QUIC's idle timeout bounds its handshake.
    handshake_ns: ?u64 = constants.policy.handshake_timeout_ns,
    /// The read timeout: how long the server of a TCP connection may send no byte, and the connection hand over no
    /// content, while it waits for the server. Null for no limit (decisions 206 and 214). The pool then
    /// closes the connection. A server that sends events when it has some, or answers late, needs
    /// null or a limit above its longest pause. QUIC's idle timeout bounds its server's silence.
    read_ns: ?u64 = constants.policy.read_timeout_ns,
};

/// Why `ConnectionPool.init`, `start_tcp` or `start_quic` refused. `init` returns every member but
/// `TlsRefused`, before the program opens a socket, and the two starts return `TlsRefused` alone.
pub const StartError = connection_module.StartError || quic_connection.StartError || error{
    /// The TLS value names more anchors than `tls.record.ClientConfig.anchors_max`.
    TooManyAnchors,
    /// The TLS value names more suites than `tls.constants.limits.cipher_suites_max`.
    TooManySuites,
    /// The TLS value orders suites for an object that holds one suite alone (decision 97).
    SuitesUnavailable,
    /// `versions` allows h3, and the pool holds no QUIC connection to speak it: its
    /// `Capacity.quic` is false (decision 124).
    VersionUnavailable,
};

/// Which transports a pool offers: those `versions` allows a version on.
pub const Offered = struct { tcp: bool, quic: bool };

/// Checks `config`, and returns the transports a pool offers from it. `quic_held` says whether
/// the pool holds a QUIC connection (decision 124), and `pool_given` whether the program placed
/// a receive pool, which QUIC's connections need (decision 61). The pool then builds what each
/// transport it offers needs with `build_quic` and `build_tcp`, in that order.
pub fn offer(config: *const Config, quic_held: bool, pool_given: bool) StartError!Offered {
    assert(config.authority.len > 0);
    assert(coding.codings_valid(config.codings, .init(config)));
    // Decision 117: `versions` names the protocols, so the TLS value names none.
    if (config.tls) |values| assert(values.alpn.len == 0);
    // RFC 9114 §3.1: h3 runs over QUIC alone, so a pool that holds no QUIC connection cannot
    // speak it (decision 124).
    if (!quic_held and config.protocols.h3) return error.VersionUnavailable;
    const offers = offered(config, quic_held and pool_given);
    // RFC 9114 §3.1: a client speaks h3 over QUIC and h11 or h2 over TCP, so a pool that
    // offers neither transport has no version to speak (decision 117).
    if (!offers.tcp and !offers.quic) return error.NoVersion;
    return offers;
}

fn offered(config: *const Config, pool_given: bool) Offered {
    return .{
        // RFC 9114 §3.1: a TCP connection speaks h11 or h2, never h3.
        .tcp = protocols_module.cleartext(config.protocols) != null,
        // RFC 9114 §3.1.2: h3 serves "https" origins alone, so QUIC needs the TLS value, and
        // `versions` may turn h3 off (decision 117).
        .quic = pool_given and config.tls != null and config.protocols.h3,
    };
}

/// The protocol a QUIC connection's handshake offers (RFC 9114 §3.1).
const alpn_h3 = [_][]const u8{&tls_provider.constants.protocol.alpn_h3};

/// Builds QUIC's TLS configuration into `quic_tls`, and what each QUIC connection borrows into
/// `quic`.
pub fn build_quic(config: *const Config, quic_tls: *tls.quic.ClientConfig, quic: *quic_connection.Config) StartError!void {
    var values = config.tls.?;
    values.alpn = &alpn_h3;
    try convert(quic_tls, values);
    // The pool names each connection's `server_address` as it starts it.
    quic.* = .{
        .tls = quic_tls,
        .authority = config.authority,
        .ecn = config.ecn,
        .congestion_controller = config.congestion_controller,
        .resumes = config.resumes,
        .resume_bounds = config.resume_bounds,
        .idle_timeout_ms = config.idle_timeout_ms,
        .codings = config.codings,
        .decoders = config.decoders,
        .zstd_decoders = config.zstd_decoders,
        .br_decoders = config.br_decoders,
        .cpu_features = config.cpu_features,
    };
}

/// The protocols a TCP connection's handshake offers, most preferred first (RFC 7301 §3.1): h2
/// (RFC 9113 §3.2), then h11 (decision 88), as `versions` allows them.
const alpn_both = [_][]const u8{ &tls_provider.constants.protocol.alpn_h2, tls_provider.constants.protocol.alpn_http_1_1 };
const alpn_h2 = [_][]const u8{&tls_provider.constants.protocol.alpn_h2};
const alpn_h11 = [_][]const u8{tls_provider.constants.protocol.alpn_http_1_1};

/// Builds TCP's TLS configuration into `tcp_tls` when the pool runs over TLS, and what each TCP
/// connection borrows into `tcp`.
pub fn build_tcp(config: *const Config, tcp_tls: *tls.record.ClientConfig, tcp: *connection_module.Config) StartError!void {
    tcp.* = .{
        .tls = null,
        .protocols = config.protocols,
        .authority = config.authority,
        .codings = config.codings,
        .decoders = config.decoders,
        .zstd_decoders = config.zstd_decoders,
        .br_decoders = config.br_decoders,
        .cpu_features = config.cpu_features,
        .drop_ns = config.timeouts.drop_ns,
        .handshake_ns = config.timeouts.handshake_ns,
        .read_ns = config.timeouts.read_ns,
    };
    var values = config.tls orelse return;
    const versions = config.protocols;
    values.alpn = if (versions.h11 and versions.h2) &alpn_both else if (versions.h2) &alpn_h2 else &alpn_h11;
    try convert(tcp_tls, values);
    tcp.tls = tcp_tls;
}

/// Converts `values` into `tls_config`, the TCP object's configuration or the QUIC object's.
fn convert(tls_config: anytype, values: tls.Client) StartError!void {
    tls_config.init(values) catch |failure| switch (failure) {
        // The pool names two protocols at most, and a client's values name no chain.
        error.TooManyProtocols, error.TooManyCertificates => unreachable,
        else => |refused| return refused,
    };
}
