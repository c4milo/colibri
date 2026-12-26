//! The limits of the h2 hostile check (`h2_hostile_check.zig`, design §8 step 105, decision 187):
//! how long a seed runs one connection, and how often its driver takes each rarer branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--h2-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The steps of one seed. Each is one frame of the peer or one call of the program, or a burst
/// of one of them.
pub const steps: u32 = 1024;

/// The stream identifiers the driver keeps to aim its frames and its calls at: the latest it
/// opened or saw opened.
pub const known_streams_max: u32 = 8;

/// The steps the driver goes on calling a connection that failed, before it starts a new one
/// (decision 187 ruling 2).
pub const after_failure_steps: u32 = 8;

/// One seed in this many has a program that writes nothing colibri has to send once its preface is
/// out, as when the peer reads nothing.
pub const stalled_one_in: u64 = 4;

/// One seed in this many has that program and a peer that sends one DATA frame past the largest
/// window, RFC 9113 §6.9.1's 2^31-1 bytes.
pub const flood_one_in: u64 = 16;

/// One value in this many is one that the frame's writer at an honest peer never sends: stream
/// 0, an increment of 0, a flag the block does not end with.
pub const hostile_one_in: u64 = 32;

/// One step in this many repeats its frame or its call.
pub const burst_one_in: u64 = 8;

/// A short burst repeats this many times at most.
pub const burst_short_max: u64 = 8;

/// One burst in this many is as long as the connection's stream table and more.
pub const burst_long_one_in: u64 = 4;

/// One frame in this many, while the peer's field block is open, is not its CONTINUATION.
pub const block_broken_one_in: u64 = 32;

/// One server's connection in this many lowers the streams its peer may open, before its preface.
pub const limit_streams_one_in: u64 = 4;

/// One connection in this many gets no SETTINGS frame as the peer's first frame (RFC 9113 §3.4).
pub const preface_broken_one_in: u64 = 16;

/// One HEADERS frame in this many carries END_STREAM, and one DATA frame of the peer or of the
/// program does.
pub const end_stream_one_in: u64 = 4;

/// One DATA frame in this many is as long as the largest frame.
pub const full_frame_one_in: u64 = 4;

/// One DATA frame of the program in this many is written as its header alone, with
/// `write_data_header`.
pub const data_header_one_in: u64 = 4;

/// One HEADERS frame of a server's peer in this many is on a stream the driver knows, where the
/// others open one.
pub const known_stream_one_in: u64 = 4;

/// One `shutdown` or `fail` the program draws in this many is called, and one GOAWAY the peer
/// draws is sent, since each ends what a connection does. The others are a question and DATA.
pub const ending_one_in: u64 = 32;

/// The bytes the program gives a call to write into. A request's or a response's frames and a
/// full DATA frame fit.
pub const output_len: usize = 65_536;

/// The spaces the program gives `write_pending` and `write_replies`: none, less than a frame
/// header, one header, a few frames, and all of `output_len`.
pub const space_under_header: usize = 8;
pub const space_header: usize = 9;
pub const space_few_frames: usize = 64;
pub const write_spaces = [_]usize{ 0, space_under_header, space_header, space_few_frames, output_len };

/// The DATA payload lengths the peer and the program draw beside the largest frame's: none, one
/// byte, the five bytes the driver's field blocks declare, and two longer ones.
pub const data_len_declared: u32 = 5;
pub const data_len_short: u32 = 64;
pub const data_len_long: u32 = 1024;
pub const data_lens = [_]u32{ 0, 1, data_len_declared, data_len_short, data_len_long };

/// The time one step takes, in nanoseconds: none, a microsecond, a millisecond, a second, and a
/// minute, which is longer than each of the connection's rate periods.
pub const microsecond_ns: u64 = 1_000;
pub const millisecond_ns: u64 = 1_000_000;
pub const second_ns: u64 = 1_000_000_000;
pub const minute_ns: u64 = 60_000_000_000;
pub const step_durations_ns = [_]u64{ 0, microsecond_ns, millisecond_ns, second_ns, minute_ns };

comptime {
    assert(check_seeds_default > 0 and steps > 0 and known_streams_max > 0);
    assert(stalled_one_in > 0 and flood_one_in > 0 and hostile_one_in > 0);
    assert(burst_one_in > 0 and burst_short_max > 1 and burst_long_one_in > 0);
    assert(write_spaces[write_spaces.len - 1] == output_len);
    assert(data_header_one_in > 0);
    assert(end_stream_one_in > 0 and full_frame_one_in > 0 and known_stream_one_in > 0 and ending_one_in > 0);
}
