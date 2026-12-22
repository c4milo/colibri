//! What a run of the engine hostile check did (`engine_hostile_check.zig`), which its census
//! prints.
const std = @import("std");

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Engines started, and those that reported `closed`.
    lives: u64 = 0,
    closed: u64 = 0,
    /// Connections accepted, `accept` calls that gave none, and connections that ended, of which
    /// those the engine said failed and those it cut for a deadline or a limit.
    accepted: u64 = 0,
    accepts_refused: u64 = 0,
    ended: u64 = 0,
    failed: u64 = 0,
    cut: u64 = 0,
    /// Slots that took a connection after another ended there.
    recycled: u64 = 0,
    /// Events, and those of each kind the census prints.
    events: u64 = 0,
    requests: u64 = 0,
    bodies: u64 = 0,
    trailers: u64 = 0,
    sent: u64 = 0,
    cancelled: u64 = 0,
    writables: u64 = 0,
    sends: u64 = 0,
    half_closes: u64 = 0,
    closes: u64 = 0,
    /// The 101 responses that opened a tunnel, and the `body` events of those tunnels.
    tunnels: u64 = 0,
    tunnel_bodies: u64 = 0,
    /// The `timer` events (decision 192).
    timers: u64 = 0,
    /// The `wake` events (decision 199).
    wakes: u64 = 0,
    /// Bytes the peers wrote that the engine consumed, and bytes the engine wrote.
    bytes_in: u64 = 0,
    bytes_out: u64 = 0,
    /// The program's calls that can refuse, those that did, and its stale calls.
    calls: u64 = 0,
    calls_refused: u64 = 0,
    stale_calls: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};
