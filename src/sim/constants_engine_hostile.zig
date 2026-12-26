//! The limits of the engine hostile check (`engine_hostile_check.zig`, decision 187): how long a
//! seed runs one engine, how many peers and requests its driver holds, and how often the driver
//! takes each rarer branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--engine-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The steps of one seed. Each is one step of a peer or one call of the program, or a few calls
/// of one kind.
pub const steps: u32 = 2048;

/// The TCP slots of the engine under test.
pub const slots: usize = 3;

/// The QUIC slots of the engine under test. In cleartext the engine has no TLS identity, so it
/// starts no QUIC connection (RFC 9001 §3), and these slots stay free. The engine secure hostile
/// check (`engine_secure_hostile_check.zig`) drives them, and both checks share one driver.
pub const datagram_slots: usize = 2;

/// The peers the driver holds. More than `slots`, so a peer asks for a connection while each
/// slot holds one.
pub const peers: usize = 5;

/// The requests the driver's ledger holds open at once: more than the engine reports open, which
/// is `slots` connections of `requests_most` requests each.
pub const requests_max: usize = 128;

/// The ids of requests that ended, and the handles of connections that ended, which the driver
/// keeps to make its stale calls with: the latest of each.
pub const ended_requests_max: usize = 16;
pub const ended_connections_max: usize = 8;

/// The streams of one h2 connection whose bodies the peer keeps to send: the latest it opened.
pub const peer_streams_max: usize = 4;

/// The bytes a peer wrote that the engine has not consumed. A peer writes no message that does
/// not fit, as a socket whose buffer is full takes none.
pub const wire_len: usize = 65_536;

/// The values `Limits.requests_max` takes, one for each life of the engine.
pub const requests_few: u32 = 4;
pub const requests_most: u32 = 16;
pub const requests_limits = [_]u32{ 1, requests_few, requests_most };

/// One seed in this many is honest: no peer sends a false value or closes its socket, and the
/// program moves no instant past a deadline. One seed in this many of the others is timed: its
/// steps take up to a minute, so the deadlines of decision 110 pass.
pub const honest_one_in: u64 = 4;
pub const timed_one_in: u64 = 4;

/// One value in this many is one an honest peer never sends, and one call in this many names a
/// request or a connection that the driver did not draw from the open ones.
pub const hostile_one_in: u64 = 32;

/// One connection in this many has a peer that reads nothing: the program takes none of its
/// output.
pub const never_reads_one_in: u64 = 4;

/// The address the program names for the peers, 127.0.0.1, the port of the first peer that
/// connects, and a later port for each later one. One connection in `unnamed_one_in` has a peer
/// whose address the program does not name (decision 200).
pub const peer_host = [_]u8{ peer_host_first, 0, 0, 1 };
const peer_host_first: u8 = 127;
pub const peer_port_first: u16 = 20_000;
pub const unnamed_one_in: u64 = 4;

/// One delivery in this many passes the engine a part of the bytes a peer wrote, and one in this
/// many passes none.
pub const deliver_part_one_in: u64 = 4;
pub const deliver_none_one_in: u64 = 16;

/// One close that a peer draws in this many closes its socket, in a seed that is not honest.
/// A peer draws a close at one step in 14.
pub const close_one_in: u64 = 4;

/// One `shutdown` the program draws in this many is called. The others are a poll.
pub const shutdown_one_in: u64 = 16;

/// The steps the driver goes on calling an engine that reported `closed`, or that it shut down,
/// before it starts a new one (decision 187 ruling 2).
pub const after_closed_steps: u32 = 16;
pub const after_shutdown_steps: u32 = 256;

/// The calls of one `drain` step at most: `receive` with no input until it reports nothing.
pub const drain_calls_max: u32 = 64;

/// One response head in this many ends the response, and one body piece in this many does.
pub const end_one_in: u64 = 2;
pub const body_end_one_in: u64 = 4;

/// One h2 request in this many sends its field block as HEADERS and CONTINUATION.
pub const continuation_one_in: u64 = 4;

/// One h2 body in this many ends with a trailer section.
pub const trailers_one_in: u64 = 4;

/// The bytes the program gives `send_stream` to write into, and the bytes after them that no
/// call may write.
pub const output_len: usize = 65_536;
pub const guard_len: usize = 16;

/// The spaces the program gives `send_stream`: none, one byte, less than an h2 frame header, a
/// few frames, and all of `output_len`.
pub const space_under_header: usize = 8;
pub const space_few_frames: usize = 64;
pub const space_frame: usize = 4096;
pub const send_spaces = [_]usize{ 0, 1, space_under_header, space_few_frames, space_frame, output_len };

/// The lengths of the pieces of content the peers and the program write: none, one byte, the
/// five bytes the driver's requests declare, and longer ones up to a whole h2 frame and past the
/// engine's output.
pub const piece_declared: u32 = 5;
pub const piece_short: u32 = 64;
pub const piece_long: u32 = 1024;
pub const piece_frame: u32 = 16_384;
pub const piece_past_output: u32 = 70_000;
pub const peer_pieces = [_]u32{ 0, 1, piece_declared, piece_short, piece_long, piece_frame };
pub const program_pieces = [_]u32{ 0, 1, piece_declared, piece_short, piece_long, piece_frame, piece_past_output };

/// The bytes of DATA an honest h2 peer sends on one connection at most: the connection's first
/// window (RFC 9113 §6.9.2), since the driver reads no WINDOW_UPDATE.
pub const data_budget: u32 = 65_535;

/// The content an h11 request declares and sends in pieces: more than the engine discards
/// (decision 160).
pub const big_body_len: u64 = 300_000;

/// The body lengths the program expects (`expect_body`), up to every value of the type.
pub const expect_long: u64 = 1_048_576;
pub const expect_lens = [_]u64{ 0, 1, piece_declared, expect_long, std.math.maxInt(u64) };

/// The spans the program gives `set_timer` (decision 192): none, which drops the timer, a span
/// of 0, spans within a run and past it, and every value of the type.
pub const timer_spans = [_]?u64{ null, 0, microsecond_ns, millisecond_ns, millisecond_ns, second_ns, hour_ns, std.math.maxInt(u64) };

/// The time one step takes, in nanoseconds. An honest seed's steps add up to less than each of
/// decision 110's default deadlines.
pub const microsecond_ns: u64 = 1_000;
pub const millisecond_ns: u64 = 1_000_000;
pub const second_ns: u64 = 1_000_000_000;
pub const minute_ns: u64 = 60_000_000_000;
pub const hour_ns: u64 = 3_600_000_000_000;
pub const durations_honest_ns = [_]u64{ 0, microsecond_ns, microsecond_ns, millisecond_ns };
pub const durations_timed_ns = [_]u64{
    0,              microsecond_ns, microsecond_ns, microsecond_ns, millisecond_ns, millisecond_ns, millisecond_ns, millisecond_ns,
    millisecond_ns, millisecond_ns, millisecond_ns, millisecond_ns, millisecond_ns, second_ns,      second_ns,      minute_ns,
};

/// One `on_instant` in this many passes the deadline the engine names, or an instant after it,
/// in a seed that is not honest. Each other one passes the step's instant.
pub const deadline_one_in: u64 = 8;

/// The instant a run starts at, and the Unix time there.
pub const start_ns: u64 = second_ns;
pub const start_unix_seconds: u64 = 1_800_000_000;

/// The limits the program gives `set_timeouts`: short ones, the defaults, and one the engine
/// refuses.
pub const timeout_short_ns: u64 = millisecond_ns;

/// An honest run takes less time than the soonest default deadline of a connection, the 10 s
/// of its first request (decision 110).
pub const honest_run_max_ns: u64 = 10_000_000_000;

comptime {
    assert(peers > slots and slots > 0);
    assert(requests_max >= slots * requests_most);
    assert(steps * durations_honest_ns[durations_honest_ns.len - 1] < honest_run_max_ns);
    assert(send_spaces[send_spaces.len - 1] == output_len);
    assert(wire_len > piece_frame + piece_frame);
}
