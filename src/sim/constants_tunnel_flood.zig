//! The limits of the tunnel flood check (`tunnel_flood_check.zig`, decision 196): how long a seed
//! floods its tunnels, how much a socket and the program hold, and how often the driver takes
//! each branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--tunnel-flood-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The steps of the flood. Each is a write of one peer, a delivery of one socket's bytes, a send
/// of one connection, or a poll.
pub const steps: u32 = 1024;

/// The steps of the drain at most, after the peers write no more. Each delivers every socket's
/// bytes, sends each connection's whole output, and polls, until no byte waits to be delivered or
/// sent.
pub const drain_steps_max: u32 = 256;

/// The TCP slots of the engine under test, and its peers: one tunnel each.
pub const slots: usize = 2;

/// The bytes a peer's socket holds that the engine has not consumed: what the test server reads
/// at once (design §8 step 135). A peer writes no more than fits, as a socket whose buffer is
/// full takes none.
pub const wire_len: usize = 65_536;

/// The bytes of echoes the program holds for one tunnel that the engine has not taken: the
/// router's response memory, in the check's terms. While a response waits, the engine reads no
/// byte of its tunnel (decision 196), so the program holds at most the echo of one read.
pub const memory_len: usize = wire_len;

/// The lengths a peer writes at once: a byte, a small frame, a part of a frame, a frame of
/// 16 KiB with its header, and a socket's whole buffer. The frame is listed twice, so a peer
/// writes it most.
pub const write_byte: usize = 1;
pub const write_small: usize = 7;
pub const write_part: usize = 512;
pub const write_page: usize = 4096;
pub const write_frame: usize = 16_392;
pub const write_lens = [_]usize{ write_byte, write_small, write_part, write_page, write_frame, write_frame, wire_len };

/// The spaces a send copies into, or the bytes a send in place takes: none, a byte, a part of a
/// frame, a frame's payload, the server's output (`server.constants.limits.output_len`), and
/// more than it.
pub const space_part: usize = 100;
pub const space_page: usize = 4096;
pub const space_payload: usize = 16_384;
pub const space_output: usize = 49_161;
pub const send_space_max: usize = 65_536;
pub const send_spaces = [_]usize{ 0, 1, space_part, space_page, space_payload, space_output, send_space_max };

/// The bytes after a send's space that the driver checks no call wrote.
pub const guard_len: usize = 16;

/// One send that a step draws in this many takes place, and each other is a poll. A plan draws
/// how often its program sends: as fast as the peers write, or as a slow client reads.
pub const sends_every: u64 = 1;
pub const sends_often: u64 = 4;
pub const sends_seldom: u64 = 16;
pub const sends_one_in = [_]u64{ sends_every, sends_often, sends_seldom };

/// One delivery in this many passes the engine a part of the bytes a socket holds.
pub const deliver_part_one_in: u64 = 4;

/// The calls of one poll at most: `receive` with no input until it reports nothing.
pub const poll_calls_max: u32 = 64;

/// The bytes of the pattern each peer writes: byte `n` of a tunnel is byte `n % pattern_cycle`.
/// A prime, so a lost run of bytes moves every later byte.
pub const pattern_cycle: usize = 251;

/// The instant the engine starts at, the Unix time there, and the time one step takes.
pub const start_ns: u64 = 1_000_000_000;
pub const start_unix_seconds: u64 = 1_800_000_000;
pub const step_ns: u64 = 1_000_000;

/// A seed takes less time than the soonest default deadline of a connection, the 10 s of its
/// first request (decision 110), and no deadline runs on a tunnel that waits (decision 191).
pub const run_max_ns: u64 = 10_000_000_000;

comptime {
    // The drain sends at least what one delivery may read.
    assert(send_space_max >= wire_len);
    // A write fits a socket's empty buffer.
    for (write_lens) |len| assert(len <= wire_len);
    // No deadline of decision 110 passes in a seed.
    assert((steps + drain_steps_max) * step_ns < run_max_ns);
}
