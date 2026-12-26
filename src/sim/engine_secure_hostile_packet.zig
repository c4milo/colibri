//! The QUIC peers of the engine secure hostile check (`engine_secure_hostile_check.zig`): one
//! step of one peer (`engine_secure_hostile_datagram.zig`). The program passes the engine each
//! datagram a peer writes, at once.
//!
//! A peer in a seed that is not honest loses a datagram, cuts it at any byte, changes one bit
//! of it, sends it twice, or sends it from its second port (RFC 9000 §9). It also sends
//! datagrams no QUIC wrote: random bytes, a long header of a version the engine does not
//! speak (§6), and the header of an Initial before random bytes, shorter than §14.1's 1200 or
//! not. A peer may drop its connection with no close, and start another while the engine holds
//! the one before.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const server = @import("server");
const h3 = @import("h3");
const identity = @import("client_trace_identity.zig");
const h3_hostile_wire = @import("h3_hostile_wire.zig");
const engine_secure_hostile_world = @import("engine_secure_hostile_world.zig");
const engine_secure_hostile_datagram = @import("engine_secure_hostile_datagram.zig");

const base = sim.constants.engine_hostile;
const limits = sim.constants.engine_secure_hostile;
const protocol = h3.constants.protocol;
const Secure = engine_secure_hostile_world.Secure;
const trace = engine_secure_hostile_world.trace;
const Violation = engine_secure_hostile_world.Violation;
const Endpoint = engine_secure_hostile_datagram.Endpoint;
/// The ECN codepoint the program reads from a datagram's IP header (RFC 9000 §13.4).
const Ecn = @FieldType(@FieldType(server.Input, "datagram"), "ecn");

/// What a peer does at one step.
pub const Kind = enum(u8) {
    /// A peer with no connection waits.
    idle,
    connect,
    /// The peer fires its timers and writes the datagrams it has to send.
    flush,
    request,
    /// More of a request's stream, or its end.
    body,
    /// A request stream of bytes that the peer's h3 did not write.
    raw,
    /// RESET_STREAM of a request (RFC 9000 §19.4).
    reset,
    /// STOP_SENDING of a request (RFC 9000 §19.5).
    stop,
    /// CONNECTION_CLOSE (RFC 9000 §19.19).
    close,
    /// A datagram that no QUIC wrote.
    junk,
    /// The peer drops its connection and sends no close.
    abandon,
};

/// The kinds a peer with a connection draws from, each as often as it is listed.
const running_kinds = [_]Kind{
    .flush, .flush, .flush, .flush, .flush, .flush, .request, .request,
    .body,  .body,  .raw,   .reset, .stop,  .close, .junk,    .abandon,
};

/// What a peer does to one datagram it wrote.
const Fault = enum { lose, cut, change, twice };

/// What a datagram of no peer holds.
const Junk = enum { random, version, initial_short, initial };

/// The codes a hostile peer closes with: h3's and one that is none (RFC 9114 §8.1).
const close_codes = [_]u64{ protocol.error_no_error, protocol.error_internal, protocol.error_request_cancelled, std.math.maxInt(u32) };

/// A long header's first byte for an Initial (RFC 9000 §17.2.2), and a version no one speaks.
const initial_first: u8 = 0xc3;
const version_unknown: u32 = 0x1a2a_3a4a;
const version_one: u32 = 1;

/// Takes one step of one peer and returns its kind.
pub fn step(secure: *Secure) Violation!Kind {
    const world = &secure.world;
    const endpoint = &secure.endpoints[world.random.below(limits.datagram_peers)];
    const kind = draw_kind(secure, endpoint);
    switch (kind) {
        .idle => {},
        .connect => connect(secure, endpoint),
        .flush => try flush(secure, endpoint),
        .request => request(secure, endpoint),
        .body => body(secure, endpoint),
        .raw => raw(secure, endpoint),
        .reset, .stop => cut(secure, endpoint, kind),
        .close => close(secure, endpoint),
        .junk => try junk(secure),
        .abandon => endpoint.abandon(),
    }
    world.fold(tag_peer, @intFromEnum(kind));
    try secure.check();
    return kind;
}

fn draw_kind(secure: *Secure, endpoint: *const Endpoint) Kind {
    const world = &secure.world;
    const honest = world.honest();
    const drawn = world.pick(Kind, &running_kinds);
    const fault = !honest and world.one_in(limits.record_fault_one_in);
    if (endpoint.stage != .running) return draw_idle(secure, endpoint, fault);
    // A connection that closes writes its close, and then is over.
    if (!endpoint.active()) return .flush;
    return switch (drawn) {
        // An honest peer cuts no stream and closes no connection, as an honest TCP peer closes
        // none early.
        .raw, .reset, .stop, .junk, .abandon => if (fault) drawn else .flush,
        .close => if (world.one_in(base.close_one_in) and !honest) .close else .flush,
        else => drawn,
    };
}

/// What a peer with no connection that runs does.
fn draw_idle(secure: *Secure, endpoint: *const Endpoint, fault: bool) Kind {
    const world = &secure.world;
    // A connection that is over makes space for the peer's next one.
    if (endpoint.stage == .over) return if (world.one_in(base.close_one_in)) .abandon else .idle;
    if (world.coin()) return .connect;
    return if (fault) .junk else .idle;
}

/// Notes that a peer's connection failed. In an honest seed the engine made it fail.
pub fn fail(secure: *Secure, endpoint: *Endpoint) void {
    if (trace) std.debug.print("  peer {d} failed: {s}\n", .{ endpoint.index, endpoint.cause });
    endpoint.stage = .over;
    secure.counts.connections_closed += 1;
    if (secure.world.honest()) secure.violation = secure.violation orelse error.PeerSessionFailed;
}

fn connect(secure: *Secure, endpoint: *Endpoint) void {
    const world = &secure.world;
    var traits: engine_secure_hostile_datagram.Traits = .{};
    const one_in: u64 = limits.peer_trait_one_in;
    const honest = world.honest();
    // An honest seed draws as often as another.
    traits.small_window = world.one_in(one_in) and !honest;
    traits.reads = !(world.one_in(one_in) and !honest);
    traits.mute = world.one_in(one_in) and !honest;
    traits.deaf = world.one_in(one_in) and !honest;
    secure.datagram_serial += 1;
    const elapsed_seconds = (world.now_ns - base.start_ns) / base.second_ns;
    endpoint.start(traits, .init(&secure.client_random, engine_secure_hostile_world.fill), secure.datagram_serial, world.now_ns, identity.now_seconds + elapsed_seconds) catch return fail(secure, endpoint);
    secure.counts.connections += 1;
}

/// Fires the peer's timers, and passes the engine each datagram the peer has to send.
fn flush(secure: *Secure, endpoint: *Endpoint) Violation!void {
    const world = &secure.world;
    assert(endpoint.stage == .running);
    endpoint.on_instant(world.now_ns);
    _ = endpoint.ready(world.now_ns) catch return fail(secure, endpoint);
    for (0..limits.datagrams_per_step_max) |_| {
        const written = endpoint.send(&secure.packet, world.now_ns) catch return fail(secure, endpoint);
        const bytes = written orelse break;
        if (endpoint.traits.mute) continue;
        try deliver(secure, endpoint, bytes);
    }
    // RFC 9000 §10.2: a connection that closed or drained sends nothing more.
    if (endpoint.connection.termination.state != .active) over(secure, endpoint);
}

fn over(secure: *Secure, endpoint: *Endpoint) void {
    if (endpoint.stage != .running) return;
    endpoint.stage = .over;
    secure.counts.connections_closed += 1;
}

/// Passes the engine one datagram of a peer, or what a fault leaves of it.
fn deliver(secure: *Secure, endpoint: *Endpoint, bytes: []u8) Violation!void {
    const world = &secure.world;
    const honest = world.honest();
    const second = world.one_in(limits.rebind_one_in) and !honest;
    const from = endpoint.address(second);
    if (!world.one_in(limits.datagram_fault_one_in) or honest) return pass(secure, bytes, from, false);
    switch (world.pick(Fault, std.enums.values(Fault))) {
        .lose => {},
        .cut => try pass(secure, bytes[0..world.random.below(bytes.len)], from, true),
        .change => {
            const bit: u3 = @intCast(world.random.below(@bitSizeOf(u8)));
            bytes[world.random.below(bytes.len)] ^= @as(u8, 1) << bit;
            try pass(secure, bytes, from, true);
        },
        .twice => {
            // The engine opens a packet in place, so the second copy is made first.
            const copy = secure.replay[0..bytes.len];
            @memcpy(copy, bytes);
            try pass(secure, bytes, from, false);
            try pass(secure, copy, from, true);
        },
    }
}

/// Makes the program's `receive` of one datagram.
fn pass(secure: *Secure, bytes: []u8, from: quic.PeerAddress, false_bytes: bool) Violation!void {
    const world = &secure.world;
    secure.counts.datagrams_in += 1;
    secure.counts.datagrams_false += @intFromBool(false_bytes);
    world.fold(tag_datagram, bytes.len);
    const drawn = world.pick(Ecn, std.enums.values(Ecn));
    // Decision 68: a program that reads no codepoint (`Config.ecn`) passes Not-ECT.
    const ecn: Ecn = if (world.config.ecn) drawn else .not_ect;
    const taken = try world.receive(.{ .datagram = .{ .bytes = bytes, .ecn = ecn, .from = from } });
    if (taken != bytes.len) return error.DatagramNotTaken;
}

fn request(secure: *Secure, endpoint: *Endpoint) void {
    const world = &secure.world;
    const content_len = world.pick(usize, &limits.fetch_contents);
    const part = world.hostile();
    const len_drawn = world.random.next();
    if (!(endpoint.ready(world.now_ns) catch return fail(secure, endpoint))) return;
    const made = endpoint.request(content_len, world.now_ns) catch return fail(secure, endpoint);
    const fetch = made orelse return;
    secure.counts.streams += 1;
    // A peer that is not honest may hold the rest of a request back.
    const len: usize = if (part) @intCast(len_drawn % (fetch.len + 1)) else fetch.len;
    if (trace) std.debug.print("  peer {d} stream {d}: request of {d} bytes, {d} supplied, fin={}\n", .{ endpoint.index, fetch.id, fetch.len, len, !part });
    endpoint.supply(fetch, len, !part);
}

/// Sends more of a request's stream. A hostile peer may end it before its content is whole
/// (RFC 9114 §4.1.2).
fn body(secure: *Secure, endpoint: *Endpoint) void {
    const world = &secure.world;
    const drawn = world.random.next();
    const early = world.hostile();
    const fetch = endpoint.fetch_at(drawn) orelse return;
    if (fetch.finished) return;
    const rest = fetch.len - fetch.supplied;
    const len = if (early) fetch.supplied + @as(usize, @intCast(world.random.below(rest + 1))) else fetch.len;
    if (trace) std.debug.print("  peer {d} stream {d}: {d} of {d} bytes supplied, fin=true\n", .{ endpoint.index, fetch.id, len, fetch.len });
    endpoint.supply(fetch, len, true);
}

/// Opens a request stream of bytes that the peer's h3 did not write: a request RFC 9114 calls
/// malformed, a DATA frame before any HEADERS (§4.1), a frame cut short, or random bytes.
fn raw(secure: *Secure, endpoint: *Endpoint) void {
    const world = &secure.world;
    var bytes: [limits.fetch_len]u8 = undefined;
    var writer = h3.core.Writer.init(&bytes);
    const variant = world.random.below(raw_variants);
    const section = world.pick([]const u8, &h3_hostile_wire.requests_hostile);
    const fin = world.coin();
    var len: usize = @intCast(world.random.between(1, limits.raw_len_max));
    switch (variant) {
        0 => h3_hostile_wire.frame(&writer, protocol.frame_headers, section),
        1 => h3_hostile_wire.frame(&writer, protocol.frame_data, &h3_hostile_wire.content),
        raw_variant_cut => h3_hostile_wire.header(&writer, protocol.frame_headers, limits.fetch_len),
        else => for (bytes[0..len]) |*byte| {
            byte.* = @truncate(world.random.next());
        },
    }
    if (variant < raw_variant_random) len = writer.written().len;
    const fetch = endpoint.request_raw(bytes[0..len]) orelse return;
    secure.counts.streams += 1;
    if (trace) std.debug.print("  peer {d} stream {d}: raw variant {d}, {d} bytes, fin={}\n", .{ endpoint.index, fetch.id, variant, fetch.len, fin });
    endpoint.supply(fetch, fetch.len, fin);
}

const raw_variant_cut: u64 = 2;
const raw_variant_random: u64 = 3;
const raw_variants: u64 = 4;

/// Resets or stops a request's stream (RFC 9000 §3.5).
fn cut(secure: *Secure, endpoint: *Endpoint, kind: Kind) void {
    const world = &secure.world;
    const fetch = endpoint.fetch_at(world.random.next()) orelse return;
    const code = world.pick(u64, &close_codes);
    const id: quic.StreamId = .{ .value = fetch.id };
    if (kind == .reset) {
        quic.Connection.reset_stream(&endpoint.connection, id, code) catch return;
        fetch.finished = true;
    } else {
        quic.Connection.stop_sending(&endpoint.connection, id, code) catch return;
    }
    if (trace) std.debug.print("  peer {d} stream {d}: {t} code=0x{x}\n", .{ endpoint.index, fetch.id, kind, code });
    secure.counts.streams_cut += 1;
}

/// Queues a CONNECTION_CLOSE, which the peer's next `flush` writes.
fn close(secure: *Secure, endpoint: *Endpoint) void {
    const world = &secure.world;
    const code = world.pick(u64, &close_codes);
    const transport = world.coin();
    if (!transport) return quic.Connection.initiate_close(&endpoint.connection, .{ .layer = .application, .error_code = code, .frame_type = null, .reason = "" });
    quic.Connection.initiate_close(&endpoint.connection, quic.ConnectionClose.transport(quic.error_code.internal_error, null));
}

/// Passes the engine a datagram that no QUIC wrote, from the address of no peer.
fn junk(secure: *Secure) Violation!void {
    const world = &secure.world;
    const bytes = &secure.packet;
    var len: usize = @intCast(world.random.between(1, limits.junk_len_max));
    for (bytes[0..len]) |*byte| byte.* = @truncate(world.random.next());
    const variant = world.pick(Junk, std.enums.values(Junk));
    if (variant != .random) {
        // RFC 9000 §17.2: the first byte, the version, and the two connection IDs with their
        // lengths. The bytes after them stay random.
        const version: u32 = if (variant == .version) version_unknown else version_one;
        bytes[0] = initial_first;
        std.mem.writeInt(u32, bytes[1..][0..@sizeOf(u32)], version, .big);
        bytes[long_dcid_len_at] = limits.id_len;
        bytes[long_scid_len_at] = limits.id_len;
        len = if (variant == .initial_short) limits.junk_initial_short else limits.datagram_space_path;
    }
    try pass(secure, bytes[0..len], engine_secure_hostile_datagram.junk_address(), true);
}

const long_dcid_len_at: usize = 1 + @sizeOf(u32);
const long_scid_len_at: usize = long_dcid_len_at + 1 + limits.id_len;

const tag_peer: u8 = 0xc0;
const tag_datagram: u8 = 0xc1;
