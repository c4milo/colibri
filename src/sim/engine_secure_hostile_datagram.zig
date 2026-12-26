//! A QUIC peer of the engine secure hostile check (`engine_secure_hostile_check.zig`): a client
//! on `quic`, `tls.quic.Client` and h3, over the test identity of `src/testing/testdata/`. It
//! writes the datagrams the program passes the engine, and reads those the program took from
//! the engine for its address.
//!
//! A peer's QUIC keeps RFC 9000, and its h3 keeps RFC 9114. What makes a peer hostile is what
//! it does with them: the credit it gives (RFC 9000 §4.1), the streams it resets and stops
//! (§3.5), the bytes of no h3 frame it writes on a request stream, the close it sends at any
//! step (§10.2), and what `engine_secure_hostile_packet.zig` does to its datagrams.
const std = @import("std");
const assert = std.debug.assert;
const quic = @import("quic");
const h3 = @import("h3");
const tls = @import("tls");
const sim = @import("sim");
const identity = @import("client_trace_identity.zig");

const limits = sim.constants.engine_secure_hostile;

pub const Error = error{
    /// The peer's own QUIC or h3 failed, or chapulin refused its handshake.
    PeerFailed,
};

pub const Stage = enum(u8) {
    /// The peer holds no connection.
    none,
    running,
    /// The peer's connection closed or failed. Its QUIC answers nothing more.
    over,
};

/// How a peer treats the engine, which a seed that is not honest draws.
pub const Traits = struct {
    /// The peer gives each stream and the connection a credit of few bytes (RFC 9000 §4.1).
    small_window: bool = false,
    /// The peer reads no stream, so its credit never grows.
    reads: bool = true,
    /// The peer's datagrams are lost, so the engine reads no acknowledgment.
    mute: bool = false,
    /// The engine's datagrams are lost.
    deaf: bool = false,
};

/// One request stream of a peer: the bytes it carries, and how many QUIC was told of.
pub const Fetch = struct {
    id: u64,
    bytes: [limits.fetch_len]u8,
    len: usize,
    supplied: usize,
    finished: bool,
    /// Whether the peer's h3 wrote the stream's bytes. It knows no stream of bytes the driver
    /// wrote.
    framed: bool,
};

/// The server's CONNECTION_CLOSE as the peer read it (RFC 9000 §19.19).
pub const Close = struct { application: bool, error_code: u64 };

const alpn_h3 = [_][]const u8{"h3"};
const Line = struct { name: []const u8, value: []const u8 };
const request_lines: usize = 4;
const content: [limits.fetch_content_max]u8 = @splat('q');

pub const Endpoint = struct {
    stage: Stage,
    traits: Traits,
    config: tls.quic.ClientConfig,
    connection: quic.Connection,
    session: tls.quic.Client,
    send_scratch: quic.Connection.SendScratch(.{}),
    scratch: quic.Connection.ReceiveScratch,
    pool: quic.ReceivePool(.{}),
    h3: h3.Connection,
    section: h3.http.FieldSection,
    h3_started: bool,
    /// The peer's h3 failed: the peer reads no more, and its QUIC goes on.
    h3_failed: bool,
    /// The connection IDs the connection started from, which it reads while it runs.
    client_id: [limits.id_len]u8,
    original_id: [limits.id_len]u8,
    /// The peer's index, which its ports follow from.
    index: u16,
    fetches: [limits.fetches_max]Fetch,
    fetches_len: usize,
    body: [limits.body_len]u8,
    /// The server's CONNECTION_CLOSE, when the peer read one (RFC 9000 §19.19).
    close: ?Close,
    completed: bool,
    /// The responses the peer's h3 refused as malformed (RFC 9114 §4.1.2).
    refused: u32,
    /// The name of the error that failed the peer, or nothing.
    cause: []const u8,

    pub fn init(endpoint: *Endpoint, index: usize) void {
        endpoint.stage = .none;
        endpoint.traits = .{};
        endpoint.index = @intCast(index);
        endpoint.fetches_len = 0;
        endpoint.h3_started = false;
        endpoint.h3_failed = false;
        endpoint.client_id = @splat(0);
        endpoint.original_id = @splat(0);
        endpoint.body = @splat(0);
        endpoint.close = null;
        endpoint.completed = false;
        endpoint.refused = 0;
        endpoint.cause = "";
    }

    /// The address the peer sends from: its first port, or its second (RFC 9000 §9).
    pub fn address(endpoint: *const Endpoint, second: bool) quic.PeerAddress {
        const offset: u16 = if (second) limits.datagram_peers else 0;
        return address_of(endpoint.index + offset);
    }

    /// Starts a connection at `now_ns`, number `serial` of the run, which its connection IDs
    /// carry: two peers of one engine each need their own (RFC 9000 §5.2).
    pub fn start(endpoint: *Endpoint, traits: Traits, random: identity.RandomSource, serial: u64, now_ns: u64, now_seconds: u64) Error!void {
        endpoint.init(endpoint.index);
        endpoint.traits = traits;
        std.mem.writeInt(u64, &endpoint.client_id, serial, .big);
        std.mem.writeInt(u64, &endpoint.original_id, ~serial, .big);
        endpoint.config.init(.{
            .trust = .{ .web_pki = .{ .anchors = &identity.anchors, .server_name = identity.authority } },
            .alpn = &alpn_h3,
            .crypto = identity.crypto(random),
        }) catch |cause| return endpoint.note(cause);
        endpoint.connection.init(.{
            .role = .client,
            .version = .v1,
            .local_parameters = parameters(traits),
            .now_ns = now_ns,
            .identity = .{ .local_initial_source = &endpoint.client_id, .original_destination = &endpoint.original_id },
            .receive = endpoint.pool.storage(),
        });
        endpoint.send_scratch = .{};
        endpoint.h3.init(.{ .role = .client, .grease = limits.grease });
        endpoint.config.values.quic_version = .v1;
        endpoint.session.start(&endpoint.config, now_seconds, null) catch |cause| return endpoint.note(cause);
        var encoded: [limits.parameters_len_max]u8 = undefined;
        var writer = quic.core.Writer.init(&encoded);
        quic.transport_parameters.write(&writer, &endpoint.connection.local_parameters, .client) catch |cause| return endpoint.note(cause);
        endpoint.session.provider().set_transport_params(writer.written()) catch |cause| return endpoint.note(cause);
        const suite = endpoint.session.suite();
        suite.vtable.install_initial_keys(suite.context, .client, &endpoint.original_id) catch |cause| return endpoint.note(cause);
        endpoint.stage = .running;
    }

    /// Forgets the peer's connection: the engine it spoke to is no more.
    pub fn abandon(endpoint: *Endpoint) void {
        endpoint.init(endpoint.index);
    }

    /// Keeps the name of what failed, for a person who reads a trace.
    fn note(endpoint: *Endpoint, cause: anyerror) Error {
        endpoint.cause = @errorName(cause);
        return error.PeerFailed;
    }

    pub fn active(endpoint: *const Endpoint) bool {
        return endpoint.stage == .running and endpoint.connection.termination.state == .active;
    }

    /// Writes the next datagram the peer has to send into `output`, or returns null.
    pub fn send(endpoint: *Endpoint, output: []u8, now_ns: u64) Error!?[]u8 {
        assert(endpoint.stage == .running);
        const provider = endpoint.h3.provider(.{ .context = endpoint, .vtable = &vtable });
        const sent = quic.Connection.send(&endpoint.connection, endpoint.session.suite(), endpoint.session.provider(), provider, .{}, &endpoint.send_scratch, output, now_ns) catch |cause| return endpoint.note(cause);
        const held = sent orelse return null;
        return output[0..held.len];
    }

    /// Takes one datagram the engine sent, and keeps its CONNECTION_CLOSE when it carries one.
    /// Returns whether the datagram was a Retry the peer took (RFC 9000 §17.2.5).
    pub fn receive(endpoint: *Endpoint, bytes: []u8, now_ns: u64) Error!bool {
        assert(endpoint.stage == .running);
        const received = quic.Connection.receive(&endpoint.connection, endpoint.session.suite(), endpoint.session.provider(), .{ .octets = bytes, .now_ns = now_ns, .ecn = .not_ect }, &endpoint.scratch) catch |cause| return endpoint.note(cause);
        if (received.close) |close| endpoint.close = endpoint.close orelse .{ .application = close.layer == .application, .error_code = close.error_code };
        if (received.handshake_completed) endpoint.completed = true;
        return received.retry != null;
    }

    /// Fires the peer's QUIC timers that `now_ns` reached.
    pub fn on_instant(endpoint: *Endpoint, now_ns: u64) void {
        assert(endpoint.stage == .running);
        const timer = quic.Connection.deadline(&endpoint.connection) orelse return;
        if (timer.at_ns > now_ns) return;
        _ = quic.Connection.on_instant(&endpoint.connection, endpoint.session.suite(), &endpoint.scratch.recovery, now_ns) catch {};
    }

    /// Starts h3 once the handshake completed (RFC 9114 §6.2.1), and returns whether it runs.
    pub fn ready(endpoint: *Endpoint, now_ns: u64) Error!bool {
        if (endpoint.h3_failed or !endpoint.active()) return false;
        if (endpoint.h3_started) return true;
        if (!endpoint.connection.handshake_complete) return false;
        endpoint.h3.start(&endpoint.connection, now_ns) catch |cause| return endpoint.note(cause);
        endpoint.h3_started = true;
        return true;
    }

    /// Reads h3's events, and returns the bytes of content they carried.
    pub fn read(endpoint: *Endpoint, now_ns: u64) Error!usize {
        if (!endpoint.traits.reads or !try endpoint.ready(now_ns)) return 0;
        var len: usize = 0;
        // Bounded: each event reads a byte the pool holds, or ends a stream.
        for (0..limits.events_per_read_max) |_| {
            const event = endpoint.h3.receive(&endpoint.connection, &endpoint.body, now_ns) catch |cause| {
                endpoint.h3_failed = true;
                return endpoint.note(cause);
            };
            const reported = event orelse return len;
            switch (reported) {
                .refused => endpoint.refused += 1,
                .data => |data| len += data.octets.len,
                else => {},
            }
        }
        return len;
    }

    /// Opens a request stream with a request of `content_len` bytes of content, and returns it.
    /// Null when the server's limit on streams leaves no space (RFC 9000 §4.6), or the peer
    /// holds as many requests as it can.
    pub fn request(endpoint: *Endpoint, content_len: usize, now_ns: u64) Error!?*Fetch {
        assert(endpoint.h3_started and content_len <= content.len);
        if (endpoint.fetches_len == endpoint.fetches.len or !endpoint.active()) return null;
        const fetch = &endpoint.fetches[endpoint.fetches_len];
        fetch.* = .{ .id = 0, .bytes = undefined, .len = 0, .supplied = 0, .finished = false, .framed = true };
        endpoint.section.init();
        const lines = [request_lines]Line{
            .{ .name = ":method", .value = if (content_len > 0) "POST" else "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = identity.authority },
            .{ .name = ":path", .value = "/" },
        };
        for (lines) |line| endpoint.section.append(line.name, line.value) catch |cause| return endpoint.note(cause);
        const indexing: [request_lines]h3.qpack.Encoder.Indexing = @splat(.no_insert);
        var writer = quic.core.Writer.init(&fetch.bytes);
        fetch.id = endpoint.h3.write_request(&endpoint.connection, &.{ .section = &endpoint.section, .indexing = &indexing }, &writer, now_ns) catch |failure| {
            // RFC 9000 §4.6: the server's limit on streams is no failure of the peer's.
            // RFC 9114 §5.2: after the server's GOAWAY the peer makes no request, which is none
            // either.
            if (failure == error.StreamsExhausted or failure == error.GoawayReceived) return null;
            return endpoint.note(failure);
        };
        if (content_len > 0) endpoint.h3.write_data_header(fetch.id, content_len, &writer, now_ns) catch |cause| return endpoint.note(cause);
        const prefix_len = writer.written().len;
        assert(prefix_len + content_len <= fetch.bytes.len);
        @memcpy(fetch.bytes[prefix_len..][0..content_len], content[0..content_len]);
        fetch.len = prefix_len + content_len;
        endpoint.fetches_len += 1;
        return fetch;
    }

    /// Opens a request stream that carries `bytes` as they are, and returns it, or null when the
    /// peer may open no stream. The peer's h3 knows nothing of the stream.
    pub fn request_raw(endpoint: *Endpoint, bytes: []const u8) ?*Fetch {
        assert(bytes.len <= limits.fetch_len);
        if (endpoint.fetches_len == endpoint.fetches.len or !endpoint.active()) return null;
        const id = quic.Connection.open_stream(&endpoint.connection, .bidirectional) catch return null;
        const fetch = &endpoint.fetches[endpoint.fetches_len];
        fetch.* = .{ .id = id.value, .bytes = undefined, .len = bytes.len, .supplied = 0, .finished = false, .framed = false };
        @memcpy(fetch.bytes[0..bytes.len], bytes);
        endpoint.fetches_len += 1;
        return fetch;
    }

    /// Tells QUIC of the stream of `fetch` up to `len` bytes, and ends it there with `fin`. A
    /// stream the server asked the peer to stop takes no more (RFC 9000 §3.5).
    pub fn supply(endpoint: *Endpoint, fetch: *Fetch, len: usize, fin: bool) void {
        assert(len >= fetch.supplied and len <= fetch.len);
        if (fetch.finished or !endpoint.active()) return;
        quic.Connection.supply(&endpoint.connection, .{ .value = fetch.id }, len, fin) catch return;
        fetch.supplied = len;
        fetch.finished = fin;
    }

    /// A request the peer made, or null before any.
    pub fn fetch_at(endpoint: *Endpoint, drawn: u64) ?*Fetch {
        if (endpoint.fetches_len == 0) return null;
        return &endpoint.fetches[@intCast(drawn % endpoint.fetches_len)];
    }

    fn fetch_of(endpoint: *Endpoint, stream_id: u64) ?*Fetch {
        for (endpoint.fetches[0..endpoint.fetches_len]) |*fetch| {
            if (fetch.id == stream_id) return fetch;
        }
        return null;
    }
};

/// The address of the port `offset` after the first.
pub fn address_of(offset: u16) quic.PeerAddress {
    return quic.PeerAddress.init(&loopback, limits.port_first + offset);
}

/// The index of the peer that sends from `address`, or null for the address of no peer.
pub fn peer_of(address: *const quic.PeerAddress) ?usize {
    if (!std.mem.eql(u8, address.octets[0..address.len], &loopback)) return null;
    if (address.port < limits.port_first) return null;
    const offset: usize = address.port - limits.port_first;
    if (offset >= ports) return null;
    return offset % limits.datagram_peers;
}

/// Whether bytes of no peer came from `address`.
pub fn is_junk(address: *const quic.PeerAddress) bool {
    return address.eql(&junk_address());
}

pub fn junk_address() quic.PeerAddress {
    return address_of(ports);
}

const loopback = limits.peer_host;
const ports: u16 = limits.datagram_peers + limits.datagram_peers;

/// What the peer grants the server (RFC 9000 §18.2).
fn parameters(traits: Traits) quic.transport_parameters.Parameters {
    var held = quic.transport_parameters.Parameters.initial();
    const window: u64 = if (traits.small_window) limits.window_small else limits.window;
    held.initial_max_data = window;
    held.initial_max_stream_data_bidi_local = window;
    held.initial_max_stream_data_uni = limits.uni_window;
    held.initial_max_streams_uni = h3.constants.limits.uni_streams_max;
    held.max_idle_timeout_ms = limits.peer_idle_timeout_ms;
    return held;
}

const vtable: quic.StreamProvider.VTable = .{ .read = read_fetch };

/// The stream provider QUIC reads the peer's request streams through (decision 57).
fn read_fetch(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
    const endpoint: *Endpoint = @ptrCast(@alignCast(context));
    const fetch = endpoint.fetch_of(stream_id) orelse return 0;
    const from: usize = @intCast(offset);
    if (from >= fetch.len) return 0;
    const len = @min(output.len, fetch.len - from);
    @memcpy(output[0..len], fetch.bytes[from..][0..len]);
    return len;
}
