//! The state of one run of the h2 hostile check (`h2_hostile_check.zig`): one colibri h2
//! connection, and the driver that is both its peer and its program (decision 187 ruling 1).
//!
//! The driver holds the few stream identifiers it aims at, the rest of a field block it has begun,
//! and the instant it passes to each call. `feed` gives the connection one frame, and `written`
//! takes the count of a write. Each checks what a caller relies on whatever the peer sent, and
//! each adds what happened to the run's CRC-32, which two runs of one seed must share.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const core = @import("core");
const h2 = @import("h2");

const Random = sim.Random;
const limits = sim.constants.h2_hostile;
const protocol = h2.constants.protocol;

pub const Violation = error{
    /// `receive` took more bytes than it was given, or part of a frame.
    ConsumedWrong,
    /// `receive` returned its error and the connection does not say it failed.
    FailureNotRecorded,
    /// `receive` read a frame on a connection that had failed (RFC 9113 §5.4.1).
    ReadAfterFailure,
    /// A write returned more bytes than its space.
    WrittenPastBuffer,
    /// A new connection did not write its whole preface into a space that holds it.
    PrefaceNotWritten,
};

/// What the program of a seed does with colibri's pending frames.
pub const Shape = enum(u8) {
    /// It writes them at some of its steps.
    busy,
    /// It writes the preface and then nothing, as when the peer reads nothing.
    stalled,
    /// It writes nothing, and the peer sends DATA past the largest window.
    flood,
};

/// What one seed runs.
pub const Plan = struct {
    role: h2.Role,
    shape: Shape,
    /// The step at which a seed of shape `flood` sends its DATA.
    flood_at: u32,
};

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Connections started, and those that failed.
    lives: u64 = 0,
    failures: u64 = 0,
    /// Frames given to `receive`, those it took, and the events it returned.
    frames_fed: u64 = 0,
    frames_taken: u64 = 0,
    events: u64 = 0,
    /// The program's calls that can refuse, and those that did.
    calls: u64 = 0,
    calls_refused: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// The largest frame the peer sends: a header, and one byte more than colibri allows (RFC 9113
/// §4.2).
pub const input_len: usize = protocol.frame_header_len + h2.constants.limits.frame_size_max + 1;

/// What the peer's DATA frames and the program's carry.
pub const payload: [h2.constants.limits.frame_size_max + 1]u8 = @splat('x');

pub const World = struct {
    connection: h2.Connection,
    random: Random,
    plan: Plan,
    now_ns: u64,
    input: [input_len]u8,
    output: [limits.output_len]u8,
    /// The identifiers the driver aims at, the latest first to be replaced.
    known: [limits.known_streams_max]u32,
    known_next: u32,
    /// The identifier of the next stream the peer opens (RFC 9113 §5.1.1).
    peer_next_id: u32,
    /// The stream of the field block the peer has begun and not ended, or 0, and the bytes of
    /// the block it has not sent.
    block_stream: u32,
    block_rest: []const u8,
    /// The steps taken since the connection failed.
    failed_steps: u32,
    crc32: std.hash.Crc32,
    counts: Counts,
    /// The connections that failed with each error code of RFC 9113 §7, the last entry holding
    /// every code past them.
    failure_codes: [failure_codes_len]u64,

    pub fn init(world: *World, plan: Plan, random: Random) void {
        world.random = random;
        world.plan = plan;
        world.now_ns = 0;
        world.crc32 = .init();
        world.counts = .{};
        world.failure_codes = @splat(0);
    }

    /// Starts a connection: its preface written, and the peer's read, unless the seed breaks it.
    pub fn start_life(world: *World) Violation!void {
        world.connection.init(.{ .role = world.plan.role });
        world.known_next = 0;
        // RFC 9113 §5.1.1: the peer of a server is a client, whose streams are odd.
        world.peer_next_id = if (world.plan.role == .server) protocol.stream_id_client_first else protocol.stream_id_server_first;
        // A life whose preface the seed breaks opens no stream, and still aims at one.
        world.known = @splat(world.peer_next_id);
        world.block_stream = protocol.connection_stream_id;
        world.block_rest = &.{};
        world.failed_steps = 0;
        world.counts.lives += 1;
        if (world.plan.role == .server and world.one_in(limits.limit_streams_one_in)) {
            world.connection.limit_peer_streams(@intCast(world.random.between(1, h2.constants.limits.concurrent_streams_max)));
        }
        // Every call that writes a frame of the program's needs the preface out (RFC 9113 §3.4).
        _ = try world.written(world.connection.write_pending(&world.output, world.now_ns), world.output.len);
        if (!world.connection.preface_done()) return error.PrefaceNotWritten;
        if (world.plan.role == .server) _ = try world.feed(protocol.client_preface);
        if (world.one_in(limits.preface_broken_one_in)) return;
        _ = try world.feed(world.frame(.settings, 0, protocol.connection_stream_id, &.{}, &.{}));
        try world.open_first_stream();
    }

    /// Opens the stream the driver aims at first: a request the peer sends a server, or one a
    /// client's program writes.
    fn open_first_stream(world: *World) Violation!void {
        if (world.plan.role == .server) {
            const flags = protocol.flag_end_headers;
            _ = try world.feed(world.frame(.headers, flags, world.open_peer_stream(), first_request_block, &.{}));
            return;
        }
        const opened = world.connection.write_request(&world.output, &first_request, &.{}, &.{}, false) catch return;
        _ = try world.written(opened.written, world.output.len);
        world.known = @splat(opened.stream_id);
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

    /// Moves the instant forward by one step's time.
    pub fn advance(world: *World) void {
        world.now_ns += world.pick(u64, &limits.step_durations_ns);
    }

    /// Keeps `id` among the identifiers the driver aims at.
    pub fn note_stream(world: *World, id: u32) void {
        // The first stream of a connection fills the table, so each entry is a stream that opened.
        if (id == protocol.stream_id_client_first or id == protocol.stream_id_server_first) world.known = @splat(id);
        world.known[world.known_next] = id;
        world.known_next = (world.known_next + 1) % limits.known_streams_max;
    }

    /// A stream identifier to aim at: mostly one the driver knows, and once in `hostile_one_in`
    /// the connection's stream 0, one beside a known one, or any of the 31 bits' values.
    pub fn stream_id(world: *World) u32 {
        const known = world.pick(u32, &world.known);
        if (!world.one_in(limits.hostile_one_in)) return known;
        const aim: Aim = @enumFromInt(world.random.below(std.meta.fields(Aim).len));
        const drawn: u32 = switch (aim) {
            .connection => protocol.connection_stream_id,
            .other_parity => known +| 1,
            .next => known +| protocol.stream_id_step,
            .any => @intCast(world.random.below(@as(u64, protocol.stream_id_max) + 1)),
        };
        return drawn & protocol.stream_id_max;
    }

    /// The identifier of a stream the peer opens now, which the driver then knows.
    pub fn open_peer_stream(world: *World) u32 {
        const id = world.peer_next_id;
        if (id <= protocol.stream_id_max - protocol.stream_id_step) world.peer_next_id += protocol.stream_id_step;
        world.note_stream(id);
        return id;
    }

    /// Writes one frame of two payload parts into `input` with colibri's header writer, and
    /// returns it. The header states the parts' length, and any stream and any flags.
    pub fn frame(world: *World, frame_type: h2.frame.Type, flags: u8, id: u32, first: []const u8, second: []const u8) []const u8 {
        var writer = core.Writer.init(&world.input);
        const header: h2.frame.Header = .{ .length = @intCast(first.len + second.len), .type = frame_type, .flags = flags, .stream_id = id };
        // `input` holds the largest frame the driver draws, so no write can fall short.
        h2.frame.write_header(&writer, header) catch unreachable;
        writer.write_bytes(first) catch unreachable;
        writer.write_bytes(second) catch unreachable;
        return writer.written();
    }

    /// Gives the connection `bytes`, one frame or the client's preface, and returns whether it
    /// took them.
    pub fn feed(world: *World, bytes: []const u8) Violation!bool {
        const failed_before = world.connection.has_failed();
        world.counts.frames_fed += 1;
        const received = world.connection.receive(bytes, world.now_ns) catch {
            if (!world.connection.has_failed()) return error.FailureNotRecorded;
            const code = world.connection.failure orelse 0;
            if (!failed_before) world.count_failure(code);
            world.fold(tag_failed, code);
            return false;
        };
        if (failed_before) return error.ReadAfterFailure;
        // `receive` takes one whole frame or none (decision 39).
        if (received.consumed != 0 and received.consumed != bytes.len) return error.ConsumedWrong;
        world.counts.frames_taken += @intFromBool(received.consumed != 0);
        if (received.event) |event| world.on_event(event);
        world.fold(tag_fed, received.consumed);
        return received.consumed != 0;
    }

    /// Counts a connection that failed with `code`, by the peer's frame or by the program's call.
    pub fn count_failure(world: *World, code: u32) void {
        world.counts.failures += 1;
        world.failure_codes[@min(code, failure_codes_len - 1)] += 1;
    }

    fn on_event(world: *World, event: h2.Event) void {
        world.counts.events += 1;
        world.fold(tag_event, @intFromEnum(event));
        // The program reads the section an event names, as a server's route does.
        _ = world.connection.field_section();
    }

    /// Takes the count a write returned into `space_len` bytes.
    pub fn written(world: *World, len: usize, space_len: usize) Violation!usize {
        if (len > space_len) return error.WrittenPastBuffer;
        world.fold(tag_written, len);
        return len;
    }
};

/// The request that opens a connection's first stream: a POST whose content follows, as a
/// program writes it and as HPACK codes it (RFC 7541 §6).
const first_request: h2.Connection.RequestHead = .{ .method = "POST", .scheme = "https", .path = "/", .authority = "example.test" };
const first_request_block = "\x83\x86\x84\x41\x0bexample.com";

/// The stream a hostile frame names: the connection's, the one beside a known stream in each
/// parity, or any.
const Aim = enum { connection, other_parity, next, any };

const coin_sides: u64 = 2;

/// The error codes RFC 9113 §7 defines, 0 to HTTP_1_1_REQUIRED, and one entry for every other.
const other_codes: usize = 1;
pub const failure_codes_len: usize = protocol.error_http_1_1_required + 1 + other_codes;

const tag_failed: u8 = 0xf0;
const tag_fed: u8 = 0xf1;
const tag_event: u8 = 0xf2;
const tag_written: u8 = 0xf3;
