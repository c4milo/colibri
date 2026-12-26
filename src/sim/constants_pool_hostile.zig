//! The limits of the pool hostile check (`pool_hostile_check.zig`, decision 187): how long a
//! seed runs one pool, how many servers and exchanges its driver holds, and how often the driver
//! takes each rarer branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--pool-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// Seeds of the nightly run in which one flipped bit turns a server's status into a code under
/// 100 (design §8 step 117). The first gives `000` and ends with `finished`. The other two give
/// `000` and `004` for a streamed response, so the pool reports `headers`.
pub const seed_status_000_finished: u64 = 0x6b1c9411;
pub const seed_status_000_headers: u64 = 0x6b1dc3fa;
pub const seed_status_004_headers: u64 = 0x6b1dc759;
pub const status_under_100_seeds = [_]u64{ seed_status_000_finished, seed_status_000_headers, seed_status_004_headers };

/// The seed of the nightly run of 2026-12-20 in which the program hands an empty piece to a
/// streamed request that waits behind a websocket upgrade, in an honest life of one connection
/// (design §8 step 133). The request waits for the upgrade's end, and then goes on the next
/// connection (design §8 step 141).
pub const seed_empty_piece_behind_upgrade: u64 = 0x6b27c11e;

/// The seed of the nightly run of 2026-12-21 in which a request waits behind two websocket
/// upgrades in turn, in an honest life of one connection (design §8 step 141). The pool queued it
/// behind each upgrade, each 101 refused it, and the second refusal ended it `refused`.
pub const seed_request_behind_two_upgrades: u64 = 0x6b292f6a;

/// The steps of one seed. Each is one step of a server or one call of the program, or a few
/// calls of one kind.
pub const steps: u32 = 2048;

/// The TCP connections a pool of the check holds at most, and the values
/// `Config.tcp_connections` takes, one for each life of the pool.
pub const slots_max: usize = 3;
pub const slots_two: u16 = 2;
pub const slot_counts = [_]u16{ 1, slots_two, slots_max };

/// The values `Config.requests` and `Config.connection_requests` take, one for each life.
pub const requests_few: u16 = 4;
pub const requests_most: u16 = 16;
pub const request_counts = [_]u16{ 1, requests_few, requests_most };

/// The exchanges the driver places memory for: more than a pool holds, so `request` returns
/// `Full`.
pub const exchanges_max: usize = 20;

/// The ids of exchanges that ended, and the handles of connections that ended, which the driver
/// keeps to make its stale calls with: the latest of each.
pub const ended_ids_max: usize = 16;
pub const ended_handles_max: usize = 8;

/// The responses of one h2 connection that a server writes at once: the latest it began.
pub const replies_max: usize = 16;

/// The bytes a server wrote that the pool has not consumed. A server writes no message that
/// does not fit, as a socket whose buffer is full takes none.
pub const wire_len: usize = 131_072;

/// One seed in this many is honest: no server sends a false value, refuses a connect or closes
/// its socket, and the program closes no socket and moves no instant past a deadline.
pub const honest_one_in: u64 = 4;

/// One seed in this many of the others is timed: its steps take up to a minute.
pub const timed_one_in: u64 = 4;

/// The protocol mixes a seed draws from: h11 in each life, h2 in each life, or one a life.
pub const mixes: u64 = 3;

/// One value in this many is one an honest server never sends, and one call in this many names
/// an exchange or a connection that the driver did not draw from the open ones.
pub const hostile_one_in: u64 = 32;

/// One connection in this many has a server that reads nothing: the program takes none of the
/// pool's output for it.
pub const never_reads_one_in: u64 = 8;

/// One step of a server that the pool asked to connect in this many refuses the connect, and
/// one in this many waits, in a seed that is not honest.
pub const refuse_one_in: u64 = 6;
pub const wait_one_in: u64 = 3;

/// One delivery in this many passes the pool a part of the bytes a server wrote, and one in
/// this many passes none.
pub const deliver_part_one_in: u64 = 4;
pub const deliver_none_one_in: u64 = 16;

/// One close that a server draws in this many closes its socket, in a seed that is not honest.
pub const close_one_in: u64 = 24;

/// One `cancel` the program draws in this many is called. The others are a poll.
pub const cancel_one_in: u64 = 3;

/// One `shutdown` the program draws in this many is called. The others are a poll.
pub const shutdown_one_in: u64 = 12;

/// The steps the driver goes on calling a pool that reported `closed`, or that it shut down,
/// before it starts a new one (decision 187 ruling 2).
pub const after_closed_steps: u32 = 24;
pub const after_shutdown_steps: u32 = 384;

/// The calls with no input that end a life at most, after the program cancelled each exchange
/// and closed each socket.
pub const last_calls_max: u32 = 64;

/// One request in this many has a shape that `request` refuses, or one that no protocol sends,
/// in a seed that is not honest.
pub const refused_shape_one_in: u64 = 12;

/// One request in this many streams its request body, and one in this many its response body.
pub const streamed_request_one_in: u64 = 3;
pub const streamed_response_one_in: u64 = 3;

/// One streamed request body in this many states its length, and one piece in this many ends
/// a body with no length stated.
pub const stated_one_in: u64 = 2;
pub const piece_end_one_in: u64 = 3;

/// One request in this many carries a trailer section, and one in this many a header.
pub const trailers_one_in: u64 = 6;
pub const headers_one_in: u64 = 3;

/// One response in this many is chunked over h11 or ends with a trailer section over h2, one in
/// this many has an interim response before it, and one chunked response in this many ends with
/// a trailer section.
pub const chunked_one_in: u64 = 3;
pub const interim_one_in: u64 = 6;
pub const reply_trailers_one_in: u64 = 4;

/// One h2 response head in this many goes as HEADERS and CONTINUATION, and one DATA frame in
/// this many is padded.
pub const continuation_one_in: u64 = 4;
pub const padded_one_in: u64 = 8;

/// The bytes the program gives `send_stream` to write into, and the bytes after each space that
/// no call may write.
pub const output_len: usize = 65_536;
pub const guard_len: usize = 16;

/// The spaces the program gives `send_stream`: none, one byte, less than an h2 frame header, a
/// few frames, and all of `output_len`.
pub const space_under_header: usize = 8;
pub const space_few_frames: usize = 64;
pub const space_frame: usize = 4096;
pub const send_spaces = [_]usize{ 0, 1, space_under_header, space_few_frames, space_frame, output_len };

/// The space of a response's body: none, one byte, a small one, and one that holds each content
/// an honest server sends. A streamed response's space is never empty (`Streamed.response`).
pub const body_space_small: usize = 64;
pub const body_space_large: usize = 32_768;
pub const body_spaces = [_]usize{ 0, 1, body_space_small, body_space_large, body_space_large };
pub const body_spaces_streamed = [_]usize{ 1, body_space_small, body_space_large, body_space_large };

/// The buffer of a response's header section and of its trailer section: none, which drops the
/// section, one that holds no line, and one that holds each section a server sends.
pub const lines_space_small: usize = 6;
pub const lines_space_large: usize = 512;
pub const lines_spaces = [_]usize{ 0, lines_space_small, lines_space_large, lines_space_large };

/// The lengths of the content of a request, of a piece of it, and of a response: none, one
/// byte, and longer ones up to a whole h2 frame. A false response is longer than each space.
pub const piece_declared: u32 = 5;
pub const piece_short: u32 = 64;
pub const piece_long: u32 = 1024;
pub const piece_frame: u32 = 16_384;
pub const piece_past_space: u32 = 70_000;
pub const request_pieces = [_]u32{ 0, 0, 1, piece_declared, piece_short, piece_long, piece_frame, piece_past_space };
pub const reply_lens = [_]u32{ 0, 1, piece_declared, piece_short, piece_long, piece_frame };
pub const server_pieces = [_]u32{ 1, piece_declared, piece_short, piece_long, piece_frame };

/// The length a streamed request body states at most.
pub const stated_len_max: u64 = 40_000;

/// The bytes of DATA an honest h2 server sends on one connection at most: the connection's
/// first window (RFC 9113 §6.9.2), since the driver reads no WINDOW_UPDATE.
pub const data_budget: u32 = 65_535;

/// The modulus of the content's pattern: byte `i` of each content is `i % pattern_modulus`.
pub const pattern_modulus: usize = 251;

/// The time one step takes, in nanoseconds. An honest seed's steps add up to less than the
/// time of an h11 drop (decision 146).
pub const microsecond_ns: u64 = 1_000;
pub const millisecond_ns: u64 = 1_000_000;
pub const second_ns: u64 = 1_000_000_000;
pub const minute_ns: u64 = 60_000_000_000;
pub const hour_ns: u64 = 3_600_000_000_000;
pub const durations_honest_ns = [_]u64{ 0, microsecond_ns, microsecond_ns, microsecond_ns };
pub const durations_hostile_ns = [_]u64{ 0, microsecond_ns, microsecond_ns, millisecond_ns };
pub const durations_timed_ns = [_]u64{
    0,              microsecond_ns, microsecond_ns, microsecond_ns, millisecond_ns, millisecond_ns, millisecond_ns, millisecond_ns,
    millisecond_ns, millisecond_ns, millisecond_ns, millisecond_ns, millisecond_ns, second_ns,      second_ns,      minute_ns,
};

/// One `on_instant` in this many passes the deadline the pool names, or an instant after it, in
/// a seed that is not honest. Each other one passes the step's instant.
pub const deadline_one_in: u64 = 4;

/// The instant a run starts at, and the Unix time there.
pub const start_ns: u64 = second_ns;
pub const start_unix_seconds: u64 = 1_800_000_000;

/// The time of an h11 drop the program sets in some lives (`Timeouts.drop_ns`): a short one,
/// beside the default, none and 0.
pub const drop_short_ns: u64 = millisecond_ns;

/// An honest run takes less time than the default time of an h11 drop (decision 146).
pub const honest_run_max_ns: u64 = 50_000_000;

/// The origin's port, which each `open` names (RFC 9110 §4.2.1).
pub const port: u16 = 80;

/// The addresses the program gives the pool, and the bytes of each.
pub const addresses: usize = 2;
pub const address_len: usize = 4;
pub const address_first: u8 = 0x0a;

comptime {
    assert(exchanges_max > requests_most);
    assert(steps * durations_honest_ns[durations_honest_ns.len - 1] < honest_run_max_ns);
    assert(send_spaces[send_spaces.len - 1] == output_len);
    assert(body_space_large >= reply_lens[reply_lens.len - 1]);
    assert(piece_past_space > body_space_large);
    assert(wire_len > piece_past_space + piece_frame);
    assert(replies_max >= requests_most);
}
