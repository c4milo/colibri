//! The state of one run of the h3 hostile check (`h3_hostile_check.zig`): one colibri endpoint, a
//! QUIC connection with an h3 connection over it, and the driver that is both its peer and its
//! program (decision 187 ruling 1).
//!
//! The peer is a second QUIC endpoint over the null suite. Its QUIC is honest, and the driver
//! writes h3 bytes of its own making on its streams (`h3_hostile_peer.zig`). `carry` moves each
//! datagram one endpoint owes to the other at once and in order. The driver holds the few request
//! streams it aims at, the bytes each side wrote on each stream (`h3_hostile_streams.zig`), and
//! the instant it passes to each call.
//!
//! Every field of the driver is set at the start of each run or of each connection: a field that
//! kept a value from the connection before made two runs of one seed differ in the h2 check.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const h3 = @import("h3");
const quic_endpoint = @import("quic_endpoint.zig");
const h3_hostile_streams = @import("h3_hostile_streams.zig");
const h3_hostile_world_counts = @import("h3_hostile_world_counts.zig");
const h3_hostile_world_slots = @import("h3_hostile_world_slots.zig");

const Random = sim.Random;
const limits = sim.constants.h3_hostile;
const protocol = h3.constants.protocol;
const StreamId = quic.StreamId;
const Endpoint = quic_endpoint.Endpoint;
pub const Entry = h3_hostile_streams.Entry;

pub const Violation = error{
    /// A QUIC endpoint returned an error. Both run colibri's QUIC, which gives its peer none.
    TransportFailed,
    /// The two QUIC endpoints did not complete their handshake.
    HandshakeIncomplete,
    /// A call returned `error.ConnectionFailed` and the connection names no code.
    FailureNotRecorded,
    /// `receive` read from a connection that had failed (RFC 9114 §8).
    ReadAfterFailure,
    /// A call wrote past the room it was given, or returned content outside it.
    WrittenPastRoom,
};

/// Which end of the connection colibri is.
pub const Role = enum(u8) { client, server };

/// What the program and the peer of a seed do with the bytes colibri owes.
pub const Shape = enum(u8) {
    /// The program sends colibri's datagrams at some of its steps, and the peer reads.
    busy,
    /// The program sends no datagram once the handshake is complete.
    stalled,
    /// The peer reads no stream, so colibri gets no credit past the first (RFC 9000 §4.1).
    deaf,
};

/// What one seed runs.
pub const Plan = struct {
    role: Role,
    shape: Shape,
};

pub const Counts = h3_hostile_world_counts.Counts;
pub const failure_codes_len = h3_hostile_world_counts.failure_codes_len;

/// The stream of a hostile call or frame: one of colibri's own three, one of the peer's first
/// three, the next request stream, a small identifier of any type, or any 64 bits.
const Aim = enum { colibri_critical, peer_critical, next, small, any };

pub const World = struct {
    colibri: Endpoint,
    peer: Endpoint,
    h3: h3.Connection,
    table: h3_hostile_streams.Table,
    random: Random,
    plan: Plan,
    now_ns: u64,
    /// The room `receive` and `peek_data` write content into, and one for a frame on a stream
    /// the driver keeps no bytes for.
    body: [limits.body_len + h3_hostile_streams.guard_len]u8,
    output: [limits.stream_len + h3_hostile_streams.guard_len]u8,
    /// The field section the program's writes carry.
    section: h3.http.FieldSection,
    /// The request streams the driver aims at, the latest first to be replaced.
    known: [limits.known_streams_max]u64,
    known_next: u32,
    /// Whether the program called `start`.
    started: bool,
    /// The streams the peer opened, of each directionality (RFC 9000 §2.1).
    peer_opened: [quic.constants.protocol.stream_directionalities]u64,
    /// The peer's control stream and QPACK streams, once it opened each with its right type.
    peer_control: ?u64,
    peer_encoder: ?u64,
    peer_decoder: ?u64,
    /// The entries the peer's QPACK encoder inserted (RFC 9204 §3.2).
    peer_inserts: u64,
    /// The capacity the peer's QPACK encoder set last (RFC 9204 §4.3.1).
    peer_capacity: u64,
    /// The request stream whose last DATA frame the peer cut short, which it ends next.
    peer_cut: ?u64,
    /// The identifier of the peer's last GOAWAY (RFC 9114 §5.2), and its last MAX_PUSH_ID.
    peer_goaway: u64,
    peer_max_push_id: ?u64,
    /// Whether the peer sent its SETTINGS frame (RFC 9114 §7.2.4), which it sends once.
    peer_settings_sent: bool,
    /// The state of colibri's QPACK encoder that the peer's decoder answered last (RFC 9204
    /// §4.4): its Known Received Count and its outstanding sections.
    peer_decoder_known: u64,
    peer_decoder_outstanding: u64,
    /// One value in this many of the peer of this connection is hostile.
    hostile_rate: u64,
    /// Whether the peer of this connection cuts DATA frames short.
    cutter: bool,
    /// The steps the connection took.
    life_steps: u32,
    /// Whether the program of this connection calls `receive` at few of its steps.
    receive_rare: bool,
    /// Whether colibri's QPACK decoder allows the peer a dynamic table in this connection.
    dynamic: bool,
    /// The request streams the program opened, at a client.
    requests_opened: u64,
    /// The steps taken since the connection failed or closed, and whether the census counted it.
    over_steps: u32,
    over_counted: bool,
    crc32: std.hash.Crc32,
    counts: Counts,
    failure_codes: [failure_codes_len]u64,

    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.now_ns = 0;
        world.crc32 = .init();
        world.counts = .{};
        world.failure_codes = @splat(0);
    }

    /// Starts a connection: both QUIC endpoints, their handshake, and colibri's h3, which the
    /// program starts now unless the seed leaves that to a later step.
    pub fn start_life(world: *World) Violation!void {
        const role: quic.connection.Role = if (world.plan.role == .client) .client else .server;
        const peer_role: quic.connection.Role = if (world.plan.role == .client) .server else .client;
        world.colibri.init_with(role, .v1, world.now_ns, world.colibri_parameters(), null, .{});
        world.peer.init_with(peer_role, .v1, world.now_ns, world.peer_parameters(), null, .{});
        world.dynamic = world.coin();
        world.h3.init(world.options());
        world.table.reset();
        world.colibri.application = world.h3.provider(world.table.program_provider());
        world.peer.application = world.table.peer_provider();
        world.section.init();
        // The first request stream is a client's first, whoever the client is (RFC 9000 §2.1).
        world.known = @splat(StreamId.init(.client, .bidirectional, 0).value);
        world.known_next = 0;
        world.started = false;
        world.peer_opened = @splat(0);
        world.peer_control = null;
        world.peer_encoder = null;
        world.peer_decoder = null;
        world.peer_cut = null;
        world.peer_inserts = 0;
        world.peer_capacity = 0;
        world.peer_goaway = std.math.maxInt(u64);
        world.peer_max_push_id = null;
        world.peer_settings_sent = false;
        world.peer_decoder_known = std.math.maxInt(u64);
        world.peer_decoder_outstanding = std.math.maxInt(u64);
        world.receive_rare = world.one_in(limits.receive_rare_one_in);
        world.hostile_rate = world.pick(u64, &limits.hostile_rates);
        world.cutter = world.one_in(limits.cutter_one_in);
        world.life_steps = 0;
        world.requests_opened = 0;
        world.over_steps = 0;
        world.over_counted = false;
        world.counts.lives += 1;
        try world.handshake();
        if (!world.one_in(limits.start_delayed_one_in)) world.start_h3();
    }

    /// What colibri's h3 is built from: its role, a QPACK decoder that allows a dynamic table in
    /// one connection of two (RFC 9204 §5), and the seed's choice of Huffman coding and grease.
    fn options(world: *World) h3.Connection.Options {
        return .{
            .role = if (world.plan.role == .client) .client else .server,
            .qpack = if (world.dynamic) .{ .max_table_capacity = limits.table_capacity, .blocked_streams = limits.blocked_streams } else .{},
            .huffman = world.pick(h3.qpack.Encoder.HuffmanUse, &.{ .never, .always, .when_shorter }),
            .grease = world.random.next(),
        };
    }

    /// What colibri grants its peer (RFC 9000 §18.2).
    fn colibri_parameters(world: *World) quic.transport_parameters.Parameters {
        var held = quic.transport_parameters.Parameters.initial();
        held.initial_max_data = limits.connection_window;
        held.initial_max_stream_data_bidi_local = limits.stream_window;
        held.initial_max_stream_data_bidi_remote = limits.stream_window;
        held.initial_max_stream_data_uni = limits.stream_window;
        held.initial_max_streams_bidi = world.pick(u64, &limits.request_stream_grants);
        held.initial_max_streams_uni = h3.constants.limits.uni_streams_max;
        held.max_idle_timeout_ms = limits.idle_timeout_ms;
        return held;
    }

    /// What the peer grants colibri: mostly what an honest peer does, and now and then a stream
    /// window so short that colibri's own streams wait for credit, or fewer unidirectional
    /// streams than RFC 9114 §6.2 requires.
    fn peer_parameters(world: *World) quic.transport_parameters.Parameters {
        var held = quic.transport_parameters.Parameters.initial();
        const window = world.pick(u64, &limits.stream_windows);
        held.initial_max_data = limits.connection_window;
        held.initial_max_stream_data_bidi_local = window;
        held.initial_max_stream_data_bidi_remote = window;
        held.initial_max_stream_data_uni = window;
        held.initial_max_streams_bidi = world.pick(u64, &limits.request_stream_grants);
        held.initial_max_streams_uni = if (world.coin()) limits.uni_streams_required else limits.uni_streams_more;
        if (world.one_in(limits.hostile_one_in)) held.initial_max_streams_uni = limits.uni_streams_short;
        held.max_idle_timeout_ms = limits.idle_timeout_ms;
        return held;
    }

    /// Carries each side's datagrams to the other until both QUIC endpoints completed the
    /// handshake (RFC 9001 §4.1.1).
    fn handshake(world: *World) Violation!void {
        const client = if (world.plan.role == .client) &world.colibri else &world.peer;
        const server = if (world.plan.role == .client) &world.peer else &world.colibri;
        for (0..limits.handshake_rounds_max) |_| {
            if (client.connection.handshake_complete and server.connection.handshake_complete) return;
            try world.carry(client, server);
            try world.carry(server, client);
            try world.pass(limits.millisecond_ns);
        }
        return error.HandshakeIncomplete;
    }

    /// The program's `start`, which it calls once (RFC 9114 §7.2.4.2), on a QUIC connection that
    /// is open.
    pub fn start_h3(world: *World) void {
        assert(!world.started);
        if (world.colibri.connection.termination.state != .active) return;
        world.started = true;
        world.refusable(world.h3.start(&world.colibri.connection, world.now_ns));
    }

    /// Moves each datagram `from` owes to `to`, in order and at once.
    pub fn carry(world: *World, from: *Endpoint, to: *Endpoint) Violation!void {
        const address = if (from.connection.role == .client) sim.network.client_address_initial else sim.network.server_address;
        for (0..limits.sends_per_pump_max) |_| {
            const sent = (from.send(world.now_ns) catch return error.TransportFailed) orelse return;
            world.counts.datagrams += 1;
            world.fold(tag_datagram, sent.len);
            const ecn = quic_endpoint.network_ecn(sent.ecn);
            to.receive(from.output[0..sent.len], ecn, address, world.now_ns) catch return error.TransportFailed;
        }
    }

    /// Moves the instant forward by `duration_ns`, and has each QUIC endpoint take the deadlines
    /// the instant reached (RFC 9002 §6.2, RFC 9000 §10.1).
    fn pass(world: *World, duration_ns: u64) Violation!void {
        world.now_ns += duration_ns;
        world.colibri.on_instant(world.now_ns) catch return error.TransportFailed;
        world.peer.on_instant(world.now_ns) catch return error.TransportFailed;
    }

    /// Moves the instant forward by one step's time.
    pub fn advance(world: *World) Violation!void {
        const long = world.one_in(limits.long_step_one_in);
        try world.pass(if (long) limits.long_step_ns else world.pick(u64, &limits.step_durations_ns));
    }

    /// Leaves a connection `after_goaway_steps` steps at most: one side sent a GOAWAY (RFC 9114
    /// §5.2), after which the connection takes no new request.
    pub fn shorten_life(world: *World) void {
        world.life_steps = @max(world.life_steps, limits.life_steps_max - limits.after_goaway_steps);
    }

    /// Whether the connection failed or closed: colibri's h3 names a code, or either QUIC
    /// endpoint left RFC 9000 §10's active state.
    pub fn over(world: *const World) bool {
        if (world.h3.failure != null) return true;
        return world.colibri.connection.termination.state != .active or world.peer.connection.termination.state != .active;
    }

    /// Counts a connection that failed or closed, once.
    pub fn count_over(world: *World) void {
        if (world.over_counted) return;
        world.over_counted = true;
        const code = world.h3.failure orelse {
            world.counts.closes += 1;
            return;
        };
        world.counts.failures += 1;
        world.failure_codes[h3_hostile_world_counts.code_index(code)] += 1;
        world.fold(tag_failed, code);
    }

    /// True for a value of the peer that an honest peer does not send.
    pub fn hostile(world: *World) bool {
        return world.random.below(world.hostile_rate) == 0;
    }

    /// True for one draw in two.
    pub fn coin(world: *World) bool {
        return world.random.below(coin_sides) == 0;
    }

    /// True once in `count` draws.
    pub fn one_in(world: *World, count: u64) bool {
        return world.random.below(count) == 0;
    }

    /// One of `values`.
    pub fn pick(world: *World, comptime T: type, values: []const T) T {
        return values[world.random.below(values.len)];
    }

    /// Adds one thing that happened to the run's CRC-32.
    pub fn fold(world: *World, tag: u8, value: u64) void {
        var bytes: [1 + @sizeOf(u64)]u8 = undefined;
        bytes[0] = tag;
        std.mem.writeInt(u64, bytes[1..], value, .little);
        world.crc32.update(&bytes);
    }

    /// Counts a call that can refuse, and whether it did. A call that says the connection failed
    /// must have recorded the code (RFC 9114 §8).
    pub fn refusable(world: *World, result: anyerror!void) void {
        world.counts.calls += 1;
        result catch |refusal| {
            world.counts.calls_refused += 1;
            world.fold(tag_refused, @intFromBool(refusal == error.ConnectionFailed));
        };
    }

    /// Requires a call that returned `error.ConnectionFailed` to have recorded the code.
    pub fn failure_recorded(world: *const World) Violation!void {
        if (world.h3.failure == null) return error.FailureNotRecorded;
    }

    /// Keeps request stream `id` among the streams the driver aims at.
    pub fn note_stream(world: *World, id: u64) void {
        world.known[world.known_next] = id;
        world.known_next = (world.known_next + 1) % limits.known_streams_max;
    }

    /// The request stream the driver noted last.
    pub fn latest_stream(world: *const World) u64 {
        return world.known[(world.known_next + limits.known_streams_max - 1) % limits.known_streams_max];
    }

    /// A stream for a frame or a call: mostly a request stream the driver knows, and once in
    /// `hostile_one_in` another, which `any` allows to be past RFC 9000 §2.1's 62 bits.
    pub fn stream_id(world: *World, any: bool) u64 {
        // One time in two the stream is the latest, so a message gets more than its first part.
        const known = if (world.coin()) world.latest_stream() else world.pick(u64, &world.known);
        // `any` says the program asks, whose calls end no connection.
        if (!(if (any) world.one_in(limits.hostile_one_in) else world.hostile())) return known;
        return world.stray_stream(known, any);
    }

    /// A stream an honest peer or program does not aim at, beside `known`: one of colibri's own
    /// three, one of the peer's first three, the next request stream, a small identifier of any
    /// type, or with `any` any 64 bits.
    pub fn stray_stream(world: *World, known: u64, any: bool) u64 {
        const aim: Aim = @enumFromInt(world.random.below(std.meta.fields(Aim).len));
        const colibri_role: quic.stream.Initiator = if (world.plan.role == .client) .client else .server;
        const index = world.random.below(protocol.critical_streams);
        return switch (aim) {
            .colibri_critical => StreamId.init(colibri_role, .unidirectional, index).value,
            .peer_critical => StreamId.init(colibri_role.peer(), .unidirectional, index).value,
            .next => known + quic.constants.protocol.stream_types,
            .small => world.random.below(quic.constants.protocol.stream_types * limits.streams_per_type_max),
            .any => if (any) world.random.next() else known,
        };
    }

    /// Whether the peer's `quic` takes bytes on stream `id` now: the stream is open to the peer,
    /// the peer has not ended it, and colibri has not asked it to stop (RFC 9000 §3.1, §3.5).
    pub fn peer_writable(world: *World, id: u64) bool {
        const entry = world.table.find(id) orelse return false;
        if (entry.peer.finished) return false;
        // Telling `quic` again of the bytes it has changes nothing, and is refused as a write is.
        quic.Connection.supply(&world.peer.connection, .{ .value = id }, entry.peer.supplied, false) catch return false;
        return true;
    }

    /// A stream for a call or a frame that ends a message: any of the streams the driver knows,
    /// so the latest is ended no more often than the others.
    pub fn stream_to_end(world: *World, any: bool) u64 {
        const hostile_draw = if (any) world.one_in(limits.hostile_one_in) else world.hostile();
        return if (hostile_draw) world.stream_id(any) else world.pick(u64, &world.known);
    }

    /// The identifier of the stream of type `directionality` the peer opens now, or null when
    /// its `quic` or colibri's limit refuses one (RFC 9000 §4.6), the driver keeps no more, or
    /// the peer's stream table would keep no slot for a stream the peer lets colibri open.
    pub fn open_peer_stream(world: *World, directionality: quic.stream.Directionality) ?u64 {
        const opened = &world.peer_opened[@intFromEnum(directionality)];
        if (opened.* == limits.streams_per_type_max) return null;
        if (!world.peer_table_spare()) return null;
        const id = quic.Connection.open_stream(&world.peer.connection, directionality) catch return null;
        assert(id.index() == opened.*);
        opened.* += 1;
        if (directionality == .bidirectional) world.note_stream(id.value);
        return id.value;
    }

    /// Whether the peer's QUIC stream table takes one more stream of the peer's own and still
    /// keeps a slot for each stream the peer lets colibri's h3 open (RFC 9000 §4.6). The peer's
    /// `quic` keeps none (`h3_hostile_world_slots.zig`).
    fn peer_table_spare(world: *const World) bool {
        const streams = &world.peer.connection.streams;
        const Directionality = quic.stream.Directionality;
        const colibri: quic.connection.Role = if (world.plan.role == .client) .client else .server;
        const unidirectional = h3_hostile_world_slots.still_owed(&streams.peer_limit[@intFromEnum(Directionality.unidirectional)]);
        const bidirectional = h3_hostile_world_slots.still_owed(&streams.peer_limit[@intFromEnum(Directionality.bidirectional)]);
        const promised = h3_hostile_world_slots.promised(colibri, unidirectional, bidirectional);
        return h3_hostile_world_slots.spare(streams.len(), promised);
    }

    /// Tells the peer's `quic` how far the peer's bytes on stream `id` reach: all of them, or
    /// once in `split_one_in` a part, so the rest arrives later. With `end` the stream ends
    /// there, and a hostile peer ends it before its last bytes, which may be inside a frame (RFC
    /// 9114 §7.1).
    pub fn supply_peer(world: *World, id: u64, end: bool) void {
        const entry = world.table.find(id) orelse return;
        const side = &entry.peer;
        if (side.finished) return;
        var reach = side.len;
        const part = if (end) world.hostile() else world.one_in(limits.split_one_in);
        if (part) reach = @intCast(world.random.between(side.supplied, side.len));
        world.counts.peer_writes += 1;
        // The peer's `quic` refuses a stream that is not open to it, or that colibri reset.
        quic.Connection.supply(&world.peer.connection, .{ .value = id }, reach, end) catch {
            world.counts.peer_refused += 1;
            world.fold(tag_peer_refused, id);
            side.ending = side.ending or end;
            return;
        };
        side.supplied = reach;
        side.finished = end;
        world.fold(tag_peer_supplied, reach);
    }

    /// Tells the peer's `quic` again of the bytes of each stream the driver knows that it has
    /// not taken: a response the peer wrote before its request arrived (RFC 9114 §4.1), or the
    /// rest of a frame it sent a part of. One stream in two waits for a later step.
    pub fn resupply_peer(world: *World) void {
        for (world.known) |id| {
            const entry = world.table.find(id) orelse continue;
            const side = &entry.peer;
            if (side.finished or (side.supplied == side.len and !side.ending) or world.coin()) continue;
            quic.Connection.supply(&world.peer.connection, .{ .value = id }, side.len, side.ending) catch continue;
            side.supplied = side.len;
            side.finished = side.ending;
            world.fold(tag_peer_supplied, side.len);
        }
    }

    /// Appends `bytes` to what the peer wrote on stream `id` and supplies them. Bytes that do
    /// not fit what the driver keeps are not written.
    pub fn write_peer(world: *World, id: u64, bytes: []const u8, end: bool) void {
        const entry = world.table.find(id) orelse return;
        if (entry.peer.finished) return;
        if (!entry.peer.append(bytes)) return;
        world.supply_peer(id, end);
    }
};

const coin_sides: u64 = 2;

const tag_failed: u8 = 0xf0;
const tag_datagram: u8 = 0xf1;
const tag_refused: u8 = 0xf2;
const tag_peer_refused: u8 = 0xf3;
const tag_peer_supplied: u8 = 0xf4;

comptime {
    // colibri grants no more request streams than its h3 connection holds, and with its peer's
    // unidirectional streams and its own three they fit its QUIC stream table.
    assert(limits.request_streams_many == h3.constants.limits.request_streams_max);
    const granted = limits.request_streams_many + h3.constants.limits.uni_streams_max + protocol.critical_streams;
    assert(granted <= quic.constants.limits.streams_per_connection_max);
}
