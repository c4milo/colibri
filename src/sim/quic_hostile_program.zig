//! The program of the QUIC hostile check (`quic_hostile_check.zig`): one public call of the
//! subject a step, in an order the seed draws. Each call keeps what its doc comment asks of a
//! caller, and nothing more: the program calls `send` late or never, calls `on_instant` long
//! after a deadline, and goes on calling a connection that closed or failed.
//!
//! The calls on streams are in `quic_hostile_program_streams.zig`.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const quic_hostile_world = @import("quic_hostile_world.zig");
const quic_hostile_program_streams = @import("quic_hostile_program_streams.zig");

const limits = sim.constants.quic_hostile;
const protocol = quic.constants.protocol;
const Connection = quic.Connection;
const World = quic_hostile_world.World;
const Violation = quic_hostile_world.Violation;

/// The call a step of the program makes.
pub const Kind = enum(u8) {
    send,
    send_burst,
    deadline_instant,
    instant,
    open,
    supply,
    read,
    peek,
    consume,
    reset,
    stop_sending,
    priority,
    challenge,
    issue_id,
    key_update,
    keep_alive,
    close,
    query,
};

const kinds = std.meta.fields(Kind).len;

pub fn step(world: *World) Violation!Kind {
    const kind: Kind = @enumFromInt(world.random.below(kinds));
    switch (kind) {
        .send => try send(world, world.pick(usize, &limits.send_spaces)),
        .send_burst => try send_burst(world),
        .deadline_instant => deadline_instant(world),
        .instant => instant(world),
        .open => quic_hostile_program_streams.open(world),
        .supply => quic_hostile_program_streams.supply(world),
        .read => try quic_hostile_program_streams.read(world),
        .peek => try quic_hostile_program_streams.peek(world),
        .consume => quic_hostile_program_streams.consume(world),
        .reset => quic_hostile_program_streams.reset(world),
        .stop_sending => quic_hostile_program_streams.stop_sending(world),
        .priority => quic_hostile_program_streams.priority(world),
        .challenge => challenge(world),
        .issue_id => issue_id(world),
        .key_update => key_update(world),
        .keep_alive => keep_alive(world),
        .close => close(world),
        .query => query(world),
    }
    return kind;
}

/// Asks the subject for one datagram, into a space of `space_len` bytes. The program of a stalled
/// seed asks for none.
fn send(world: *World, space_len: usize) Violation!void {
    if (world.plan.shape == .stalled) return;
    _ = try send_one(world, space_len);
}

/// Calls `send` once, and returns whether it wrote a datagram.
fn send_one(world: *World, space_len: usize) Violation!bool {
    const subject = &world.subject;
    const silent = subject.connection.termination.permission() == .send_nothing;
    const space = World.guarded(&world.output, space_len);
    world.counts.sends += 1;
    const sent = Connection.send(
        &subject.connection,
        subject.suite.suite(),
        subject.provider.provider(),
        world.stream_provider(),
        .{},
        &subject.send_scratch,
        space,
        world.now_ns,
    ) catch |failure| {
        try World.check_guard(&world.output, space_len, 0);
        world.counts.send_errors += 1;
        world.fold_error(tag_send_failed, failure);
        return false;
    } orelse {
        try World.check_guard(&world.output, space_len, 0);
        world.fold(tag_send_nothing, space_len);
        return false;
    };
    try World.check_guard(&world.output, space_len, sent.len);
    // RFC 9000 §10.2.2: a draining endpoint sends no packet, and neither does a closed one.
    if (silent) return error.SentAfterDraining;
    world.note_sent(&sent);
    return true;
}

/// Calls `send` many times at one step, as a program whose socket takes every datagram does.
/// A long burst asks for a keep-alive before each call, so each datagram is ack-eliciting and
/// the table of sent packets fills when the peer acknowledges none (RFC 9002 Appendix A.1).
fn send_burst(world: *World) Violation!void {
    if (world.plan.shape == .stalled) return;
    const long = world.one_in(limits.burst_long_one_in);
    const count = if (long) quic.constants.limits.sent_packets_max + world.random.below(limits.burst_long_more) else 1 + world.random.below(limits.burst_short_max);
    for (0..count) |_| {
        if (long) Connection.queue_keep_alive(&world.subject.connection);
        if (try send_one(world, limits.datagram_len)) continue;
        if (!long) break;
        // RFC 9002 §7.7: the pacer holds a datagram back until an instant, which a program
        // waits for.
        const deadline = Connection.deadline(&world.subject.connection) orelse break;
        if (deadline.kind != .pacing) break;
        world.now_ns = @max(world.now_ns, deadline.at_ns);
    }
    const table = &world.subject.connection.recovery.tables[@intFromEnum(quic.core.Level.application)];
    world.counts.tables_filled += @intFromBool(table.is_full());
}

/// Calls `on_instant` at the deadline the subject names, or long after it once in `late_one_in`.
fn deadline_instant(world: *World) void {
    const deadline = Connection.deadline(&world.subject.connection) orelse {
        world.fold(tag_no_deadline, 0);
        return;
    };
    world.fold(tag_deadline, @intFromEnum(deadline.kind));
    // RFC 9000 §10.1: the idle timeout ends the connection, so the program waits for it once in
    // `ending_one_in`, and calls before it the other times.
    if (deadline.kind == .idle and !world.one_in(limits.ending_one_in)) return instant(world);
    world.now_ns = @max(world.now_ns, deadline.at_ns);
    if (world.one_in(limits.late_one_in)) world.now_ns += world.pick(u64, &limits.long_durations_ns);
    instant(world);
}

/// Calls `on_instant` now, whether or not a deadline has come.
fn instant(world: *World) void {
    const subject = &world.subject;
    world.counts.calls += 1;
    const fired = Connection.on_instant(&subject.connection, subject.suite.suite(), &subject.scratch.recovery, world.now_ns) catch |failure| {
        // `on_instant`'s doc comment: the caller closes the connection on its error.
        Connection.initiate_close(&subject.connection, quic.ConnectionClose.transport(quic.error_code.internal_error, null));
        world.counts.calls_refused += 1;
        world.fold_error(tag_instant_failed, failure);
        return;
    };
    world.fold(tag_instant, fired_bits(fired));
}

fn fired_bits(fired: anytype) u64 {
    var bits: u64 = 0;
    inline for (std.meta.fields(@TypeOf(fired))) |field| {
        if (field.type == bool) bits = bits << 1 | @intFromBool(@field(fired, field.name));
    }
    return bits;
}

/// Decision 72: gives `challenge_path` the data of a move that still waits for it.
fn challenge(world: *World) void {
    if (!world.should_call_challenge_path) return;
    world.should_call_challenge_path = false;
    Connection.challenge_path(&world.subject.connection, world.challenge);
    world.fold(tag_challenge, 0);
}

/// RFC 9000 §5.1.1: issues a connection ID of the length of the subject's first, with bytes no
/// other has. Once in `hostile_one_in` its length differs, which the call refuses.
fn issue_id(world: *World) void {
    world.issued_count += 1;
    var octets: [issued_id_len + 1]u8 = @splat(issued_octet);
    std.mem.writeInt(u32, octets[0..@sizeOf(u32)], @truncate(world.issued_count), .big);
    var token: [protocol.stateless_reset_token_len]u8 = @splat(issued_octet);
    std.mem.writeInt(u64, token[0..@sizeOf(u64)], world.issued_count, .big);
    const len: usize = if (world.hostile()) world.pick(usize, &.{ 0, issued_id_len - 1, issued_id_len + 1 }) else issued_id_len;
    world.counts.calls += 1;
    const sequence = Connection.issue_connection_ids(&world.subject.connection, octets[0..len], &token) catch |failure| {
        world.counts.calls_refused += 1;
        world.fold_error(tag_issue_refused, failure);
        return;
    };
    world.issued_last = sequence;
    world.fold(tag_issued, sequence);
}

/// RFC 9001 §6.1: asks for a key update, which the subject refuses until the rules permit one.
fn key_update(world: *World) void {
    const subject = &world.subject;
    world.counts.calls += 1;
    Connection.initiate_key_update(&subject.connection, subject.suite.suite(), world.now_ns) catch |failure| {
        world.counts.calls_refused += 1;
        world.fold_error(tag_key_update_refused, failure);
        return;
    };
    world.fold(tag_key_update, subject.suite.phase);
}

fn keep_alive(world: *World) void {
    Connection.queue_keep_alive(&world.subject.connection);
    world.fold(tag_keep_alive, 0);
}

/// RFC 9000 §10.2: the program closes the connection, once in `ending_one_in` draws of this
/// kind, with a transport code or an application's.
fn close(world: *World) void {
    if (!world.one_in(limits.ending_one_in)) return query(world);
    const code = world.random.below(protocol.stream_offset_max + 1);
    const what: quic.ConnectionClose = if (world.coin())
        quic.ConnectionClose.transport(code, null)
    else
        .{ .layer = .application, .error_code = code, .frame_type = null, .reason = "done" };
    Connection.initiate_close(&world.subject.connection, what);
    world.fold(tag_close, code);
}

/// Asks what a program asks between calls. Each answer is added to the run's CRC-32.
fn query(world: *World) void {
    const connection = &world.subject.connection;
    world.fold(tag_query, Connection.idle_deadline_ns(connection) orelse 0);
    world.fold(tag_query, Connection.idle_timeout_ns(connection) orelse 0);
    world.fold(tag_query, Connection.probe_timeout_ns(connection));
    world.fold(tag_query, @intFromBool(Connection.has_unsent_keep_alive(connection)));
    world.fold(tag_query, @intFromBool(Connection.close_due(connection)));
    world.fold(tag_query, @intFromBool(Connection.has_unsent_credit(connection)));
    world.fold(tag_query, @intFromBool(Connection.has_unsent_count_credit(connection)));
    world.fold(tag_query, @intFromBool(Connection.has_unsent_data_credit(connection)));
    world.fold(tag_query, @intFromEnum(connection.termination.state));
    const id: quic.StreamId = .{ .value = world.stream_id() orelse 0 };
    world.fold(tag_query, Connection.reset_code(connection, id) orelse 0);
    world.fold(tag_query, Connection.acknowledged_end(connection, id) orelse 0);
    world.fold(tag_query, Connection.send_credit(connection, id) orelse 0);
    world.fold(tag_query, @intFromBool(Connection.resets_acknowledged(connection)));
    world.fold(tag_query, @intFromBool(Connection.resume_state(connection, world.now_ns) != null));
    // RFC 9000 §5.2: an endpoint asks each connection whether a packet's Destination Connection
    // ID is one of its own, also for an ID of no connection and for one of no bytes.
    const issued: [issued_id_len]u8 = @splat(issued_octet);
    world.fold(tag_query, @intFromBool(connection.addressed_by(&issued)));
    world.fold(tag_query, @intFromBool(connection.addressed_by(&.{})));
}

/// The bytes of a connection ID the program issues: the length of the subject's first
/// (`quic_endpoint.zig`), and the byte that fills it.
const issued_id_len: usize = 8;
const issued_octet: u8 = 0x9c;

const tag_send_failed: u8 = 0xa0;
const tag_send_nothing: u8 = 0xa1;
const tag_no_deadline: u8 = 0xa2;
const tag_deadline: u8 = 0xa3;
const tag_instant_failed: u8 = 0xa4;
const tag_instant: u8 = 0xa5;
const tag_challenge: u8 = 0xa6;
const tag_issue_refused: u8 = 0xa7;
const tag_issued: u8 = 0xa8;
const tag_key_update_refused: u8 = 0xa9;
const tag_key_update: u8 = 0xaa;
const tag_keep_alive: u8 = 0xab;
const tag_close: u8 = 0xac;
const tag_query: u8 = 0xad;
