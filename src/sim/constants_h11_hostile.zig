//! The limits of the h11 hostile check (`h11_hostile_check.zig`, decision 187): how long a seed
//! runs its connections, and how often its driver takes each rarer branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--h11-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The steps of one seed. Each is one unit of the peer's bytes or one call of the program, or a
/// burst of one of them.
pub const steps: u32 = 1024;

/// The steps one connection takes at most. A new connection starts after them, so a seed runs
/// many exchanges, and a tunnel does not take the rest of the seed.
pub const life_steps_max: u32 = 96;

/// The steps the driver goes on calling a connection that failed or closed, before it starts a
/// new one (decision 187 ruling 2).
pub const after_end_steps: u32 = 8;

/// One seed in this many has a peer that sends no false value. `receive` must refuse nothing
/// there.
pub const honest_one_in: u64 = 4;

/// One seed in this many has a program that calls `receive` at one in `deaf_receive_one_in` of
/// the steps where another program calls it.
pub const deaf_one_in: u64 = 8;
pub const deaf_receive_one_in: u64 = 16;

/// One value in this many is one that an honest peer never sends: a start line of another shape,
/// a length that is false, a chunk size past its data.
pub const hostile_one_in: u64 = 32;

/// One connection in this many has no decoder pool, so it decodes no `gzip` or `deflate` body.
pub const no_pool_one_in: u64 = 4;

/// The decoders of the driver's pool. One connection holds one at most.
pub const pool_count: usize = 2;

/// One step of the peer in this many is a burst: several messages in one piece.
pub const burst_one_in: u64 = 8;

/// A short burst repeats this many times at most.
pub const burst_short_max: u64 = 8;

/// One burst in this many is long: more messages than a client's pipeline holds (RFC 9112
/// §9.3.2), and a flood of interim responses (RFC 9110 §15.2).
pub const burst_long_one_in: u64 = 4;
pub const burst_long: u64 = 64;

/// One step of the peer in this many is bytes that are no whole message.
pub const fragment_one_in: u64 = 32;

/// One step of the peer in this many is the close of the transport, and one `fail` the program
/// draws in this many is called, since each ends what a connection does.
pub const ending_one_in: u64 = 64;

/// One server's response head in this many follows `request_body = .keep_reading`.
pub const keep_reading_one_in: u64 = 4;

/// One `receive` step of a server's program in this many ends with a whole response, wherever
/// the request stands.
pub const answer_at_once_one_in: u64 = 8;

/// The field lines a message of the peer carries beside the ones its framing needs, at most.
pub const extra_lines_max: u64 = 3;

/// The chunks of a chunked body of the peer, at most, beside the last chunk.
pub const chunks_max: u64 = 3;

/// The bytes the peer has written and the connection has not consumed, at most. It holds two
/// heads of the longest length that h11 reads, so a head with no end passes each limit.
pub const wire_len: usize = 65_536;

/// The bytes the program gives a write call at most. A head of the most field lines fits.
pub const output_len: usize = 4096;

/// The bytes after each space that a call must leave as they are.
pub const guard_len: usize = 16;

/// The spaces the program gives a write call: none, one byte, less than a chunk's framing, less
/// than a head, and all of `output_len`.
pub const space_short: usize = 8;
pub const space_line: usize = 64;
pub const write_spaces = [_]usize{ 0, 1, space_short, space_line, output_len };

/// The spaces the program gives `receive` to decode a coded body into (decision 98).
pub const decoded_len: usize = 4096;
pub const decoded_space_short: usize = 16;
pub const decoded_spaces = [_]usize{ 1, decoded_space_short, decoded_len };

/// The body lengths the peer and the program draw: none, one byte, the five bytes that most of
/// the driver's heads declare, and two longer ones.
pub const body_len_declared: usize = 5;
pub const body_len_short: usize = 64;
pub const body_len_long: usize = 1024;
pub const body_lens = [_]usize{ 0, 1, body_len_declared, body_len_short, body_len_long };

/// The values of `Options.discard_len_max` a server's connection draws (decision 160): none, less
/// than a chunk's framing, a short body, a long one, and every length.
pub const discard_short: u64 = 4;
pub const discard_body: u64 = 64;
pub const discard_long: u64 = 65_536;
pub const discard_len_maxes = [_]u64{ 0, 1, discard_short, discard_body, discard_long, std.math.maxInt(u64) };

/// The bytes the program delivers to the connection at one `receive` step, beside none and all:
/// one byte, or a short piece of this many at most.
pub const piece_short_max: u64 = 16;

/// The calls of `receive` one step makes at most, while each call consumes bytes or returns an
/// event.
pub const receive_calls_max: u32 = 8;

/// The lengths of the lines the peer fills to pass a limit of h11: a start line, a chunk-size
/// line, a field value, a trailer section and a head, each one byte past the limit, and a head
/// of the longest length that `wire_len` leaves space for.
pub const fill_short: usize = 100;
pub const fill_chunk_line: usize = 4097;
pub const fill_start_line: usize = 8193;
pub const fill_value: usize = 8193;
pub const fill_trailers: usize = 24_577;
pub const fill_head: usize = 32_769;
pub const fill_lens = [_]usize{ fill_short, fill_chunk_line, fill_start_line, fill_trailers, fill_head };

/// The field lines of a head with one line more than `core.constants.limits.field_count_max`.
pub const lines_past_max: usize = 129;

comptime {
    assert(check_seeds_default > 0 and steps > 0 and life_steps_max > after_end_steps);
    assert(honest_one_in > 1 and deaf_one_in > 1 and hostile_one_in > 1);
    assert(write_spaces[write_spaces.len - 1] == output_len);
    assert(decoded_spaces[decoded_spaces.len - 1] == decoded_len);
    assert(wire_len > fill_head + fill_trailers);
    assert(burst_short_max > 1 and burst_long > burst_short_max);
}
