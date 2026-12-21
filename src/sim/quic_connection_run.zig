//! The driver of the QUIC connection check: one seed's run of `quic_connection_check.zig`. It is a
//! file of its own because a hand-written source file stays at or under 500 lines (CLAUDE.md).
//!
//! What it does each step: give each endpoint what the network delivered, fire whichever of its
//! deadlines have come, have it send until colibri has nothing more to send, read invariants
//! 17 to 21 off both, and move time to the next instant anything is due at.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");
const constants = sim.constants;
const quic_endpoint = @import("quic_endpoint.zig");
const quic_invariants = @import("quic_invariants.zig");
const qlog_records = @import("qlog_records.zig");
const check = @import("quic_connection_check.zig");

const Random = sim.random.Random;
const Schedule = sim.network.Schedule;
const Side = sim.network.Endpoint;
const Result = check.Result;
const Storage = check.Storage;
const Violation = check.Violation;

/// Runs one seed and returns its counts.
pub fn run_seed(storage: *Storage, seed: u64) Violation!Result {
    var random = Random.init(seed);
    storage.network.init(seed, schedule_of(storage.adversary, &random));
    storage.failure = null;
    // Decision 108: every other seed runs version 2, and the server the version of the client's
    // first flight (RFC 9368 §2).
    const version: quic.packet.header.Version = if (seed % check.version_2_every == 1) .v2 else .v1;
    // Bounded by the two sides of the network.
    for (std.enums.values(Side)) |side| {
        const at = @intFromEnum(side);
        // Decision 136: the caller draws the probe waits. The seed is the draw here, which leaves
        // the generator's later draws, and so the census under CUBIC, as they were.
        // Decision 149: the client, which sends the stream, starts from the run's saved set.
        const resumed_from = if (side == .client) storage.resumed_from else null;
        const congestion: quic_endpoint.Congestion = .{ .controller = storage.controller, .bandwidth_probe_waits = seed, .resumed_from = resumed_from };
        storage.endpoints[at].init(role_of(side), version, check.start_ns, log_of(storage, side), congestion);
        storage.histories[at].init(&storage.endpoints[at]);
    }
    if (storage.resumed_from != null) {
        // Bounded by the two sides.
        for (&storage.endpoints) |*endpoint| endpoint.transfer_len = check.resume_transfer_len;
    }
    apply_fault(storage);
    apply_adversary(storage);
    var run: Run = .{
        .storage = storage,
        .now_ns = check.start_ns,
        .result = .{},
        .digest = std.hash.Crc32.init(),
        .qlog_digest = std.hash.Crc32.init(),
    };
    // Bounded by `steps_max`, which is a named limit.
    for (0..check.steps_max) |_| {
        if (try run.step()) {
            try check_ecn(storage);
            return run.finish();
        }
    }
    return Violation.StepsExhausted;
}

/// Puts the defect a fault test asked for into the run (`check.Fault`).
fn apply_fault(storage: *Storage) void {
    const server = &storage.endpoints[@intFromEnum(Side.server)];
    switch (storage.fault) {
        .none => {},
        .server_alert => server.provider.fails_with = .handshake_failure,
        .keys_refused => server.suite.keys_unavailable = 1,
        .number_reused => storage.histories[@intFromEnum(Side.client)].largest_sent[@intFromEnum(quic.core.Level.initial)] = 0,
        .wrong_octet => storage.endpoints[@intFromEnum(Side.client)].supplies_wrong_octet = true,
        .ecn_cleared, .qlog_overflow => {},
    }
}

/// Under an adversary the client sends a request that fits one packet. Without acknowledgments a
/// sender's window never grows, so only a stream that small can arrive before the idle timeout,
/// whatever the probes carry. It is the request the QUIC Interop Runner's client lost.
fn apply_adversary(storage: *Storage) void {
    switch (storage.adversary) {
        // A rebind wants the stream long enough that the client is still sending when it lands.
        .none, .rebind_port, .rebind_address, .light_loss => return,
        .drop_ack_only, .runner_handshake_loss, .cut_client_finished => {},
    }
    // Bounded by the two sides.
    for (&storage.endpoints) |*endpoint| endpoint.transfer_len = quic_endpoint.request_len;
}

/// The runner's scenario when the run asks for it (`check.Adversary.runner_handshake_loss`), and
/// a schedule drawn for the seed otherwise.
fn schedule_of(adversary: check.Adversary, random: *Random) Schedule {
    switch (adversary) {
        .none, .drop_ack_only => return draw_schedule(random),
        // The first rebind is set once the handshake is confirmed (`Run.note_handshake`).
        .rebind_port, .rebind_address => {
            var drawn = draw_schedule(random);
            drawn.rebind_every_ns = check.rebind_every_ns;
            drawn.rebind_host = adversary == .rebind_address;
            return drawn;
        },
        .runner_handshake_loss => {},
        // One delay and no loss, so what the server receives early is the cut alone.
        .cut_client_finished => return .{ .delay_min_ns = check.light_delay_ns, .delay_max_ns = check.light_delay_ns },
        .light_loss => return .{
            .drop = @intCast(random.below(check.light_drop_max + 1)),
            .duplicate = @intCast(random.below(check.duplicate_max + 1)),
            .delay_min_ns = check.light_delay_ns,
            .delay_max_ns = check.light_delay_ns,
        },
    }
    return .{
        .drop = check.runner_drop,
        .drop_run_max = check.runner_drop_run_max,
        .delay_min_ns = check.runner_delay_ns,
        .delay_max_ns = check.runner_delay_ns,
    };
}

/// A seed's network: up to `drop_max` datagrams dropped, up to `duplicate_max` duplicated and up
/// to `mark_max` marked ECN-CE, out of `schedule_denominator`, over the default delays, which
/// reorder on their own.
fn draw_schedule(random: *Random) Schedule {
    return .{
        .drop = @intCast(random.below(check.drop_max + 1)),
        .duplicate = @intCast(random.below(check.duplicate_max + 1)),
        .mark_congestion = @intCast(random.below(check.mark_max + 1)),
    };
}

/// RFC 9000 §13.4.2.1's validation fails only on counts a path or a peer got wrong. The network
/// sets ECN-CE on a marked datagram and changes no other codepoint, and both endpoints report
/// what they received, so a failure here is colibri's.
fn check_ecn(storage: *const Storage) Violation!void {
    // Bounded by the two sides.
    for (&storage.endpoints) |*endpoint| {
        if (endpoint.connection.recovery.ecn_failed()) return Violation.EcnValidationFailed;
    }
}

/// `side`'s qlog, started afresh, when the run logs (decision 102), and null when it does not.
fn log_of(storage: *Storage, side: Side) ?*quic.qlog.Log {
    if (!storage.logged) return null;
    const at = @intFromEnum(side);
    const buffer: []u8 = if (storage.fault == .qlog_overflow)
        storage.log_buffers[at][0..quic.qlog.constants.limits.log_len_min]
    else
        &storage.log_buffers[at];
    quic_endpoint.start_log(&storage.logs[at], buffer, role_of(side), &quic_endpoint.quic_schemas, check.start_ns);
    return &storage.logs[at];
}

fn role_of(side: Side) quic.connection.Role {
    return switch (side) {
        .client => .client,
        .server => .server,
    };
}

/// One seed's driver.
const Run = struct {
    storage: *Storage,
    now_ns: u64,
    result: Result,
    digest: std.hash.Crc32,
    /// The digest of every qlog record the run took, in order.
    qlog_digest: std.hash.Crc32,
    /// Each endpoint's records read back so far.
    records: [Side.count]qlog_records.Records = @splat(.{}),

    /// One step. Returns whether the run is over.
    fn step(run: *Run) Violation!bool {
        // Bounded by the two sides.
        for (std.enums.values(Side)) |side| try run.deliver(side);
        for (std.enums.values(Side)) |side| try run.fire(side);
        for (std.enums.values(Side)) |side| try run.send_datagrams(side);
        for (std.enums.values(Side)) |side| try run.storage.histories[@intFromEnum(side)].check(&run.storage.endpoints[@intFromEnum(side)]);
        for (std.enums.values(Side)) |side| try run.take_log(side);
        run.result.steps += 1;
        run.note_handshake();
        if (run.is_done()) return true;
        run.now_ns = run.next_instant();
        return false;
    }

    /// Takes the records `side` logged this step, as a caller that writes them to a file does
    /// (decision 102). Every event of the step must have fit.
    fn take_log(run: *Run, side: Side) Violation!void {
        if (!run.storage.logged) return;
        const log = &run.storage.logs[@intFromEnum(side)];
        if (log.dropped > 0) return Violation.QlogEventDropped;
        try run.records[@intFromEnum(side)].check(log.bytes(), &run.storage.record_storage);
        run.result.qlog_len += log.bytes().len;
        run.qlog_digest.update(log.bytes());
        log.clear();
    }

    /// Gives `side` every datagram the network has for it now.
    fn deliver(run: *Run, side: Side) Violation!void {
        const endpoint = &run.storage.endpoints[@intFromEnum(side)];
        // Bounded by the network's own slot count, which is a named limit.
        for (0..constants.network_in_flight_max) |_| {
            const delivery = run.storage.network.receive(run.now_ns, side) orelse return;
            run.storage.histories[@intFromEnum(side)].on_received(delivery.octets.len);
            endpoint.receive(delivery.octets, delivery.ecn, delivery.from_address, run.now_ns) catch |failure| return run.fail(failure);
        }
    }

    /// Fires `side`'s deadlines that have come (design §4.2).
    fn fire(run: *Run, side: Side) Violation!void {
        const endpoint = &run.storage.endpoints[@intFromEnum(side)];
        endpoint.on_instant(run.now_ns) catch |failure| return run.fail(failure);
    }

    /// Has `side` send until colibri has no datagram left to send, and puts each on the path.
    fn send_datagrams(run: *Run, side: Side) Violation!void {
        const at = @intFromEnum(side);
        const endpoint = &run.storage.endpoints[at];
        // Bounded by a named limit: the congestion window stops a sender long before it.
        for (0..check.sends_per_step_max) |_| {
            const sent = (endpoint.send(run.now_ns) catch |failure| return run.fail(failure)) orelse return;
            const octets = endpoint.output[0..sent.len];
            try run.storage.histories[at].on_sent(endpoint, sent, octets);
            run.digest.update(octets);
            run.result.datagrams += 1;
            run.result.packets += sent.count;
            const cut_len = run.adversary_cut_len(side, &sent);
            if (cut_len > 0) run.result.adversary_dropped += 1;
            if (cut_len == octets.len) continue;
            // Decision 72: the datagram goes where colibri named, which a rebind may have left.
            const to = quic_endpoint.network_address(sent.to);
            if (run.storage.network.send_to(run.now_ns, side, octets[cut_len..], run.carried_ecn(&sent), to) == .no_slot) return Violation.NetworkFull;
        }
        return Violation.SendsExhausted;
    }

    /// Decision 68: the datagram carries the codepoint `connection_send` named for it, unless a
    /// fault test has the path clear it (`check.Fault.ecn_cleared`).
    fn carried_ecn(run: *const Run, sent: *const quic.Connection.Sent) sim.network.Ecn {
        if (run.storage.fault == .ecn_cleared) return .not_ect;
        return quic_endpoint.network_ecn(sent.ecn);
    }

    /// How many bytes off the front of the datagram `sent` describes the run's adversary takes
    /// (`check.Adversary`): none, all of them, which drops it, or the packets before its 1-RTT one.
    fn adversary_cut_len(run: *const Run, side: Side, sent: *const quic.Connection.Sent) usize {
        switch (run.storage.adversary) {
            .none, .runner_handshake_loss, .rebind_port, .rebind_address, .light_loss => return 0,
            .drop_ack_only => {
                // Bounded by the levels a datagram coalesces.
                for (sent.written()) |packet| {
                    if (packet.ack_eliciting) return 0;
                }
                return sent.len;
            },
            .cut_client_finished => return run.client_finished_cut_len(side, sent),
        }
    }

    /// The bytes of the Initial and Handshake packets at the front of a client datagram, sent once
    /// the client's handshake completed, for the first `check.finished_cuts_max` such datagrams.
    fn client_finished_cut_len(run: *const Run, side: Side, sent: *const quic.Connection.Sent) usize {
        if (side != .client or run.result.adversary_dropped >= check.finished_cuts_max) return 0;
        const client = &run.storage.endpoints[@intFromEnum(Side.client)];
        if (!client.connection.handshake_complete) return 0;
        var cut_len: usize = 0;
        // Bounded by the levels a datagram coalesces, which `send` writes in level order.
        for (sent.written()) |packet| {
            if (packet.level == .application) break;
            cut_len += packet.len;
        }
        assert(cut_len <= sent.len);
        return cut_len;
    }

    /// Keeps the instant both endpoints first had the handshake confirmed.
    fn note_handshake(run: *Run) void {
        if (run.result.handshake_ns != 0) return;
        const client = &run.storage.endpoints[@intFromEnum(Side.client)];
        const server = &run.storage.endpoints[@intFromEnum(Side.server)];
        if (!client.connection.handshake_confirmed or !server.connection.handshake_confirmed) return;
        run.result.handshake_ns = run.now_ns - check.start_ns;
        // RFC 9000 §9: "The design of QUIC relies on endpoints retaining a stable address for
        // the duration of the handshake", so a rebinding run starts rebinding after it.
        const rebinding = run.storage.adversary == .rebind_port or run.storage.adversary == .rebind_address;
        if (rebinding) run.storage.network.next_rebind_ns = run.now_ns + check.rebind_after_handshake_ns;
    }

    /// The run is over once both endpoints have confirmed the handshake, the client's stream has
    /// been acknowledged whole and read whole, and nothing is left on the path. Under an
    /// adversary that drops every acknowledgment sent alone, the client may never learn its
    /// stream arrived, so that run is over once the server has read it.
    fn is_done(run: *const Run) bool {
        const client = &run.storage.endpoints[@intFromEnum(Side.client)];
        const server = &run.storage.endpoints[@intFromEnum(Side.server)];
        if (!client.connection.handshake_confirmed or !server.connection.handshake_confirmed) return false;
        if (!server.transfer_read) return false;
        if (run.storage.adversary == .drop_ack_only) return true;
        if (!client.transfer_done) return false;
        return run.storage.network.in_flight_count() == 0;
    }

    /// The next instant anything is due at: a datagram arriving or either endpoint's deadline.
    /// Never behind the current instant, and never more than `idle_step_ns` past it.
    fn next_instant(run: *Run) u64 {
        var at_ns: u64 = run.now_ns +| check.idle_step_ns;
        if (run.storage.network.next_arrival_ns()) |arrival_ns| at_ns = @min(at_ns, arrival_ns);
        // Bounded by the two sides.
        for (&run.storage.endpoints) |*endpoint| {
            if (endpoint.next_deadline_ns()) |deadline_ns| at_ns = @min(at_ns, deadline_ns);
        }
        return @max(at_ns, run.now_ns +| 1);
    }

    /// Keeps the error an endpoint stopped with, for the trace, and ends the run.
    fn fail(run: *Run, failure: quic_endpoint.Error) Violation {
        run.storage.failure = failure;
        return Violation.ConnectionError;
    }

    /// Whether a BBRv3 client set RFC 9959 Appendix C's flag, which leaves its round recorded.
    fn resumed_bbr(client: *const quic_endpoint.Endpoint) bool {
        return switch (client.connection.recovery.congestion.state) {
            .bbr => |*bbr| bbr.resuming.end_round != 0,
            .cubic, .newreno => false,
        };
    }

    fn finish(run: *Run) Result {
        var result = run.result;
        result.finished_ns = run.now_ns - check.start_ns;
        result.octets_crc32 = run.digest.final();
        result.qlog_crc32 = run.qlog_digest.final();
        // Bounded by the two sides.
        for (run.records) |held| result.qlog_events += held.events;
        const client = &run.storage.endpoints[@intFromEnum(Side.client)];
        result.round_trip_ns = client.connection.recovery.rtt.smoothed_ns;
        const server = &run.storage.endpoints[@intFromEnum(Side.server)];
        result.migrations = server.migrations;
        // A field the program does not read: the check counts what RFC 9001 §5.7 kept and opened.
        result.early_opened = server.connection.early_packets.opened;
        // RFC 9959 §3.3: a packet sent in the Unvalidated Phase, or BBRv3's flag set, is a jump.
        const careful = &client.connection.recovery.careful_resume;
        result.jumped = careful.first_unvalidated != null or resumed_bbr(client);
        result.retreated = careful.retreated;
        return result;
    }
};
