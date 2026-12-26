//! The state of one run of the QUIC hostile check (`quic_hostile_check.zig`): one colibri QUIC
//! connection, the subject, and the driver that is both its peer and its program (decision 187
//! ruling 1).
//!
//! A connection's life starts with an honest handshake against a second colibri endpoint over the
//! null suite and the null provider, each datagram delivered at once and in order. Then the
//! honest endpoint sends nothing more. The driver keeps a copy of its suite, `forge`, and seals
//! each later packet of the peer itself (`quic_hostile_forge.zig`), so no packet number of the
//! driver meets one of the honest endpoint.
//!
//! The driver holds what an honest peer and an honest program know: the packets the subject
//! sent, the streams it aims at, the limits it was granted, and the instant it passes to each
//! call. Each check here is one a caller relies on whatever the peer sent, and each thing that
//! happens is added to the run's CRC-32, which two runs of one seed must share.
const std = @import("std");
const sim = @import("sim");
const quic = @import("quic");
const quic_endpoint = @import("quic_endpoint.zig");

const Random = sim.Random;
const limits = sim.constants.quic_hostile;
const protocol = quic.constants.protocol;
const Level = quic.core.Level;
const Endpoint = quic_endpoint.Endpoint;
const Connection = quic.Connection;

pub const levels_count = quic.core.levels_count;

pub const Violation = error{
    /// A call returned more bytes than its space, or changed a byte after its space.
    WrittenPastBuffer,
    /// `receive` returned its error and queued no CONNECTION_CLOSE (RFC 9000 §10.2).
    CloseNotPending,
    /// `send` wrote a datagram on a connection that was draining or closed (RFC 9000 §10.2.2).
    SentAfterDraining,
    /// A byte the program read off a stream is not the byte the peer sent at that offset.
    StreamOctetWrong,
    /// Two colibri endpoints did not complete a handshake whose every datagram arrived.
    HandshakeIncomplete,
    /// `receive` returned its error in a seed whose peer sends no false value.
    HonestPeerRefused,
};

/// What the program of a seed does with the datagrams colibri has to send.
pub const Shape = enum(u8) {
    /// It calls `send` at some of its steps.
    busy,
    /// It calls no `send` once the handshake is over.
    stalled,
    /// It calls `send`, and its peer sends no value that an honest peer never sends. So no
    /// `receive` of the seed may return an error.
    honest,
};

/// What one seed runs.
pub const Plan = struct {
    role: quic.connection.Role,
    shape: Shape,
};

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Connections started, those whose honest handshake completed, and those that ended.
    lives: u64 = 0,
    handshakes: u64 = 0,
    ends: u64 = 0,
    /// Datagrams given to `receive`, the packets it processed, and its errors.
    datagrams_fed: u64 = 0,
    packets_processed: u64 = 0,
    receive_errors: u64 = 0,
    /// Times the path moved (RFC 9000 §9.3).
    moves: u64 = 0,
    /// Calls of `send`, the datagrams it wrote, and its errors.
    sends: u64 = 0,
    datagrams_sent: u64 = 0,
    send_errors: u64 = 0,
    /// Bursts of `send` that left the application level's table of sent packets full.
    tables_filled: u64 = 0,
    /// The program's calls that can refuse, and those that did.
    calls: u64 = 0,
    calls_refused: u64 = 0,
    /// Bytes the program read, and resets it was told of (RFC 9000 §3.2).
    octets_read: u64 = 0,
    resets_read: u64 = 0,
    /// Calls of `read`, `peek` and `consume` on a stream after one of them reported its reset,
    /// and those of `consume` that passed a length from a `peek` made before the reset.
    after_reset_calls: u64 = 0,
    after_reset_stale: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// A stream the driver aims at, and what the peer has sent on it.
pub const Known = struct {
    id: u64 = 0,
    /// The offset after the last byte the peer sent, and whether the peer ended the stream there
    /// (RFC 9000 §4.5).
    peer_end: u64 = 0,
    peer_final: bool = false,
    /// The bytes the program's last `peek` copied and no `read` or `consume` took since.
    peeked_len: usize = 0,
    /// Whether a call told the program of the peer's reset (RFC 9000 §3.2).
    reset_seen: bool = false,
};

pub const World = struct {
    /// The connection under test, with its suite, its provider and its receive pool.
    subject: Endpoint,
    /// The honest endpoint of the handshake.
    peer: Endpoint,
    /// The keys the driver seals its packets with: a copy of the honest endpoint's suite.
    forge: sim.NullSuite,
    random: Random,
    plan: Plan,
    now_ns: u64,
    /// The datagram the subject receives, which the suite opens in place, and a copy of the last
    /// one, which the peer may send again.
    input: [limits.datagram_len]u8,
    replay: [limits.datagram_len]u8,
    replay_len: usize,
    /// The frames of the packet the driver seals, and the bytes a STREAM or CRYPTO frame carries.
    payload: [limits.payload_len]u8,
    data: [limits.data_long]u8,
    /// The spaces the program gives `send`, `read` and `peek`, each with its guard after it.
    output: [limits.datagram_len + limits.guard_len]u8,
    read_buffer: [limits.read_len + limits.guard_len]u8,
    /// The streams the driver aims at, the latest first to be replaced.
    known: [limits.known_streams_max]Known,
    known_next: u32,
    known_len: u32,
    /// The address the honest peer sends from now (decision 72).
    peer_address: sim.network.Address,
    /// The next packet number the driver seals at each level (RFC 9000 §12.3).
    forge_next: [levels_count]u64,
    /// The largest packet number the subject sent at each level, and the packets it sent there
    /// in datagrams marked ECT(0) (RFC 9000 §13.4).
    sent_largest: [levels_count]?u64,
    sent_ect_0: [levels_count]u64,
    /// The packets of each level the peer reports as ECN-CE, which an honest count never lowers
    /// (RFC 9000 §19.3.2).
    peer_ecn_ce: [levels_count]u64,
    /// Whether the peer of this connection sends ACK frames, and ECN counts in them.
    acknowledges: bool,
    reports_ecn: bool,
    /// The index of the next stream the peer opens, by directionality (RFC 9000 §2.1).
    peer_stream_next: [protocol.stream_directionalities]u64,
    /// The stream bytes the peer sent, which the connection's window bounds (RFC 9000 §4.1).
    peer_data_sent: u64,
    /// The limits the peer advertised last (RFC 9000 §19.9, §19.11).
    peer_max_data: u64,
    peer_max_streams: [protocol.stream_directionalities]u64,
    /// The sequence number of the next connection ID the peer issues, the Retire Prior To it
    /// sent last, and whether it has retired its connection IDs once (RFC 9000 §5.1.1, §5.1.2).
    /// Then the count the program issued, and the sequence number of the last.
    peer_id_next: u64,
    peer_retire_prior: u64,
    peer_retired: bool,
    issued_count: u64,
    issued_last: ?u64,
    /// The data the program last gave `challenge_path`, whether it gave any, and whether a move
    /// still waits for its call (decision 72).
    challenge: Connection.ChallengeData,
    challenge_given: bool,
    should_call_challenge_path: bool,
    /// The steps taken since the connection closed or failed.
    ended_steps: u32,
    crc32: std.hash.Crc32,
    counts: Counts,

    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.now_ns = 0;
        world.crc32 = .init();
        world.counts = .{};
    }

    /// Starts a connection: every field of the driver set, the honest handshake run, and the
    /// driver's keys taken from the honest endpoint.
    pub fn start_life(world: *World) Violation!void {
        const role = world.plan.role;
        const controller = world.pick(quic.CongestionController, std.enums.values(quic.CongestionController));
        const congestion: quic_endpoint.Congestion = .{ .controller = controller, .bandwidth_probe_waits = world.random.next() };
        world.subject.init_with(role, .v1, world.now_ns, parameters(), null, congestion);
        world.peer.init_with(role.peer(), .v1, world.now_ns, parameters(), null, .{});
        // Neither endpoint sends the transfer of the QUIC connection check: the driver's program
        // makes the subject's calls, and the honest peer sends its handshake alone.
        world.subject.application = quic.StreamProvider.none();
        world.peer.application = quic.StreamProvider.none();
        world.replay_len = 0;
        world.known = @splat(.{});
        world.known_next = 0;
        world.known_len = 0;
        world.peer_address = if (role == .server) sim.network.client_address_initial else sim.network.server_address;
        world.sent_largest = @splat(null);
        world.sent_ect_0 = @splat(0);
        world.peer_ecn_ce = @splat(0);
        world.acknowledges = !world.one_in(limits.silent_one_in);
        world.reports_ecn = !world.one_in(limits.no_ecn_one_in);
        world.peer_stream_next = @splat(0);
        world.peer_data_sent = 0;
        world.peer_max_data = limits.connection_window;
        world.peer_max_streams = @splat(limits.streams_granted);
        world.peer_id_next = 1;
        world.peer_retire_prior = 0;
        world.peer_retired = false;
        world.issued_count = 0;
        world.issued_last = null;
        world.challenge = std.mem.zeroes(Connection.ChallengeData);
        world.challenge_given = false;
        world.should_call_challenge_path = false;
        world.ended_steps = 0;
        world.counts.lives += 1;
        try world.handshake();
        world.take_keys();
    }

    /// Runs the honest handshake, or the rounds of it the seed leaves.
    fn handshake(world: *World) Violation!void {
        const cut = world.one_in(limits.handshake_cut_one_in);
        const rounds = if (cut) world.random.below(limits.handshake_rounds_max) else limits.handshake_rounds_max;
        for (0..rounds) |_| {
            const there = try world.exchange(&world.subject, &world.peer);
            const back = try world.exchange(&world.peer, &world.subject);
            if (there + back == 0) break;
        }
        const complete = world.subject.connection.handshake_confirmed;
        world.counts.handshakes += @intFromBool(complete);
        world.fold(tag_handshake, @intFromBool(complete));
        if (!cut and !complete) return error.HandshakeIncomplete;
    }

    /// Passes to `to` each datagram that `from` has to send now, and returns how many went.
    fn exchange(world: *World, from: *Endpoint, to: *Endpoint) Violation!u32 {
        const address = if (from.connection.role == .server) sim.network.server_address else sim.network.client_address_initial;
        for (0..limits.handshake_sends_max) |index| {
            // Two colibri endpoints give each other no error, so one here ends the handshake.
            const sent = (from.send(world.now_ns) catch return error.HandshakeIncomplete) orelse return @intCast(index);
            if (from == &world.subject) world.note_sent(&sent);
            to.receive(from.output[0..sent.len], quic_endpoint.network_ecn(sent.ecn), address, world.now_ns) catch return error.HandshakeIncomplete;
        }
        return limits.handshake_sends_max;
    }

    /// Copies the honest endpoint's suite, and starts the driver's packet numbers after the
    /// honest endpoint's. The driver seals at every level, so a packet of a level whose keys the
    /// subject discarded still arrives (RFC 9001 §4.9).
    fn take_keys(world: *World) void {
        world.forge = world.peer.suite;
        world.forge.keys = @splat(@splat(.available));
        for (&world.forge_next, 0..) |*next, index| {
            next.* = quic.connection.space_at(&world.peer.connection, @enumFromInt(index)).next_packet_number;
        }
    }

    /// True for one draw in two.
    pub fn coin(world: *World) bool {
        return world.random.below(coin_sides) == 0;
    }

    /// True once in `count` draws.
    pub fn one_in(world: *World, count: u64) bool {
        return world.random.below(count) == 0;
    }

    /// True once in `hostile_one_in` draws: the next value is one an honest peer never sends.
    pub fn hostile(world: *World) bool {
        // The draw is taken in an honest seed too, so each shape reads one sequence of draws.
        const drawn = world.one_in(limits.hostile_one_in);
        return drawn and world.plan.shape != .honest;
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

    /// Adds an error a call returned to the run's CRC-32, by its name: the number of an error
    /// changes with the errors of the whole program.
    pub fn fold_error(world: *World, tag: u8, failure: anyerror) void {
        world.fold(tag, std.hash.Crc32.hash(@errorName(failure)));
    }

    /// Moves the instant forward by one step's time.
    pub fn advance(world: *World) void {
        const long = world.one_in(limits.long_step_one_in);
        world.now_ns += if (long) world.pick(u64, &limits.long_durations_ns) else world.pick(u64, &limits.step_durations_ns);
    }

    /// Whether the connection closed or failed: it left the active state, or its CONNECTION_CLOSE
    /// waits to be sent (RFC 9000 §10.2).
    pub fn ended(world: *const World) bool {
        const connection = &world.subject.connection;
        return connection.termination.state != .active or connection.pending_close != null;
    }

    /// Keeps `id` among the streams the driver aims at, and returns its entry.
    pub fn note_stream(world: *World, id: u64) *Known {
        const known = &world.known[world.known_next];
        known.* = .{ .id = id };
        world.known_next = (world.known_next + 1) % limits.known_streams_max;
        world.known_len = @min(world.known_len + 1, limits.known_streams_max);
        return known;
    }

    /// One of the streams the driver aims at, or null before it knows one.
    pub fn pick_known(world: *World) ?*Known {
        if (world.known_len == 0) return null;
        return &world.known[world.random.below(world.known_len)];
    }

    /// The driver's entry of stream `id`, when it keeps one.
    pub fn find_known(world: *World, id: u64) ?*Known {
        for (world.known[0..world.known_len]) |*known| {
            if (known.id == id) return known;
        }
        return null;
    }

    /// A stream identifier to aim at: mostly one the driver knows, and once in `hostile_one_in`
    /// the same stream of the other initiator or the other directionality, the next of its type,
    /// or any of the 62 bits' values (RFC 9000 §2.1).
    pub fn stream_id(world: *World) ?u64 {
        const known = (world.pick_known() orelse return null).id;
        if (!world.hostile()) return known;
        const aim: Aim = @enumFromInt(world.random.below(std.meta.fields(Aim).len));
        return switch (aim) {
            .other_initiator => known ^ protocol.stream_id_initiator_bit,
            .other_directionality => known ^ protocol.stream_id_directionality_bit,
            .next => (known + protocol.stream_types) & protocol.stream_id_max,
            .any => world.random.below(protocol.stream_id_max + 1),
        };
    }

    /// The identifier of a stream the peer opens now, which the driver then knows, or null when
    /// the peer holds as many of the directionality as the subject granted (RFC 9000 §4.6).
    pub fn open_peer_stream(world: *World) ?*Known {
        const directionality: quic.stream.Directionality = if (world.coin()) .bidirectional else .unidirectional;
        const next = &world.peer_stream_next[@intFromEnum(directionality)];
        // An honest peer opens no stream past the limit, and the driver's does once in
        // `hostile_one_in`: RFC 9000 §4.6 makes it a STREAM_LIMIT_ERROR.
        if (next.* >= limits.streams_granted and !world.hostile()) return null;
        const initiator: quic.stream.Initiator = if (world.plan.role == .server) .client else .server;
        const id = quic.StreamId.init(initiator, directionality, next.*);
        next.* += 1;
        return world.note_stream(id.value);
    }

    /// The subject's record of stream `id`, which the driver reads to keep the contracts of
    /// `supply` and to check what `read` copied. A program holds the same two offsets itself.
    pub fn live(world: *World, id: u64) ?*quic.Stream {
        return switch (world.subject.connection.streams.lookup(.{ .value = id })) {
            .live => |stream| stream,
            .closed, .unopened => null,
        };
    }

    /// Records the packets of a datagram the subject sent, as a peer that received them does.
    pub fn note_sent(world: *World, sent: *const Connection.Sent) void {
        for (sent.written()) |packet| {
            const index = @intFromEnum(packet.level);
            world.sent_largest[index] = @max(world.sent_largest[index] orelse 0, packet.packet_number);
            world.sent_ect_0[index] += @intFromBool(sent.ecn == .ect_0);
        }
        world.counts.datagrams_sent += 1;
        world.fold(tag_sent, sent.len);
        world.fold(tag_sent_to, sent.to.port);
    }

    /// Fills `into` with the bytes of stream `id` from `offset`.
    pub fn fill(id: u64, offset: u64, into: []u8) void {
        for (into, 0..) |*octet, index| octet.* = octet_at(id, offset + index);
    }

    /// The provider the subject reads its own stream bytes through (decision 57).
    pub fn stream_provider(world: *World) quic.StreamProvider {
        return .{ .context = world, .vtable = &stream_vtable };
    }

    /// The first `space_len` bytes of `buffer`, with the guard written after them.
    pub fn guarded(buffer: []u8, space_len: usize) []u8 {
        @memset(buffer[space_len..][0..limits.guard_len], limits.guard_octet);
        return buffer[0..space_len];
    }

    /// Requires that a call which returned `written_len` wrote inside its space of `space_len`.
    pub fn check_guard(buffer: []const u8, space_len: usize, written_len: usize) Violation!void {
        if (written_len > space_len) return error.WrittenPastBuffer;
        for (buffer[space_len..][0..limits.guard_len]) |octet| {
            if (octet != limits.guard_octet) return error.WrittenPastBuffer;
        }
    }
};

/// What each endpoint advertises (RFC 9000 §18.2).
fn parameters() quic.transport_parameters.Parameters {
    var held = quic.transport_parameters.Parameters.initial();
    held.initial_max_data = limits.connection_window;
    held.initial_max_stream_data_bidi_local = limits.stream_window;
    held.initial_max_stream_data_bidi_remote = limits.stream_window;
    held.initial_max_stream_data_uni = limits.stream_window;
    held.initial_max_streams_bidi = limits.streams_granted;
    held.initial_max_streams_uni = limits.streams_granted;
    held.max_idle_timeout_ms = limits.idle_timeout_ms;
    held.active_connection_id_limit = limits.active_connection_ids;
    return held;
}

const stream_vtable: quic.StreamProvider.VTable = .{ .read = supply_octets };

/// The subject's stream, read back by offset. Every call at one offset answers the same bytes,
/// which RFC 9000 §2.2 asks of a retransmission.
fn supply_octets(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
    _ = context;
    World.fill(stream_id, offset, output);
    return output.len;
}

/// The byte of stream `id` at `offset`, in each direction.
pub fn octet_at(id: u64, offset: u64) u8 {
    return @truncate(offset *% octet_stride +% id *% id_stride +% octet_seed);
}

const octet_stride: u64 = 7;
const id_stride: u64 = 13;
const octet_seed: u64 = 0x2b;

/// The stream a hostile frame or call names, measured from one the driver knows.
const Aim = enum { other_initiator, other_directionality, next, any };

const coin_sides: u64 = 2;

const tag_handshake: u8 = 0xf0;
const tag_sent: u8 = 0xf1;
const tag_sent_to: u8 = 0xf2;
