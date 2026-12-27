//! What the driver of the pool secure hostile check (`pool_secure_hostile_world.zig`) counts
//! and calls a violation beside what the pool hostile check does (`pool_hostile_ledger.zig`),
//! the plan of a seed, and a ticket the program keeps.
const std = @import("std");
const tls = @import("tls");
const pool_hostile_ledger = @import("pool_hostile_ledger.zig");
const pool_hostile_world = @import("pool_hostile_world.zig");

pub const Shape = pool_hostile_world.Shape;

pub const Violation = pool_hostile_ledger.Violation || error{
    /// In an honest seed a server could not open a record the pool wrote, or the pool's
    /// handshake failed.
    HonestRecordRefused,
    HonestHandshakeFailed,
    /// A `ticket` names a connection whose handshake is not complete or whose server issues no
    /// ticket, or `take_ticket` gave none after it.
    TicketWrong,
    /// The pool wrote a datagram to another address than its `open` named.
    DatagramAddressWrong,
};

/// The transports of each life of a seed.
pub const Paths = enum(u8) {
    /// h11 and h2 over TCP alone.
    tcp,
    /// h3 over QUIC alone.
    quic,
    /// Both, so the pool chooses between them (decision 117 as amended).
    both,
};

pub const Plan = struct {
    shape: Shape,
    paths: Paths,
};

/// What a run counts, which the census sums: the counts of the pool hostile check, and those
/// only TLS and QUIC have.
pub const Counts = struct {
    lives: u64 = 0,
    closed: u64 = 0,
    opens: u64 = 0,
    recycled: u64 = 0,
    connects_refused: u64 = 0,
    connected: u64 = 0,
    closes: u64 = 0,
    cut: u64 = 0,
    requests: u64 = 0,
    requests_full: u64 = 0,
    requests_refused: u64 = 0,
    pieces: u64 = 0,
    pieces_taken: u64 = 0,
    headers: u64 = 0,
    bodies: u64 = 0,
    finished: u64 = 0,
    responses: u64 = 0,
    failures: u64 = 0,
    cancelled: u64 = 0,
    sends: u64 = 0,
    bytes_out: u64 = 0,
    bytes_in: u64 = 0,
    replies: u64 = 0,
    false_values: u64 = 0,
    calls: u64 = 0,
    calls_refused: u64 = 0,
    stale_calls: u64 = 0,
    shutdowns: u64 = 0,
    upgrades: u64 = 0,
    tunnels: u64 = 0,
    tunnel_waits: u64 = 0,
    tunnel_pieces: u64 = 0,
    tunnel_writes: u64 = 0,
    tunnel_bodies: u64 = 0,
    tunnels_ended: u64 = 0,
    /// The times that `ConnectionPool.holds_body` said that the program holds a piece.
    pieces_held: u64 = 0,
    init_refused: u64 = 0,
    starts_refused: u64 = 0,
    handshakes: u64 = 0,
    handshakes_failed: u64 = 0,
    handshakes_stalled: u64 = 0,
    resumes_offered: u64 = 0,
    resumed: u64 = 0,
    tickets: u64 = 0,
    records_sealed: u64 = 0,
    records_opened: u64 = 0,
    records_refused: u64 = 0,
    close_notifies: u64 = 0,
    alerts: u64 = 0,
    wire_damaged: u64 = 0,
    connected_h11: u64 = 0,
    connected_h2: u64 = 0,
    connected_h3: u64 = 0,
    quic_opens: u64 = 0,
    races: u64 = 0,
    datagrams_out: u64 = 0,
    datagrams_in: u64 = 0,
    datagrams_false: u64 = 0,
    quic_handshakes: u64 = 0,
    quic_replies: u64 = 0,
    quic_resets: u64 = 0,
    quic_closes: u64 = 0,
    goaways: u64 = 0,
    alternatives: u64 = 0,
    quic_spent: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// A ticket the program took from the pool, and the instant it took it.
pub const Kept = struct {
    held: bool,
    ticket: tls.Ticket,
    taken_ns: u64,
};
