//! The limits of the h3 hostile check (`h3_hostile_check.zig`, decision 187): how long a seed runs
//! one connection, what each endpoint grants the other, and how often its driver takes each rarer
//! branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--h3-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The seed of the nightly run of 2026-12-13 whose peer filled its own stream table: its 127
/// streams left one slot for the three streams that colibri's h3 opens (design §8 step 118).
/// The peer's `quic` now refuses the stream that would take a promised slot (decision 189).
pub const seed_peer_table_full: u64 = 0x6b1f1ba6;

/// The steps of one seed. Each is one step of the peer or one call of the program, or a burst
/// of one of them.
pub const steps: u32 = 1024;

/// The request stream identifiers the driver keeps to aim its frames and its calls at: the
/// latest it opened or saw opened.
pub const known_streams_max: u32 = 8;

/// The streams of each of RFC 9000 §2.1's four types that the driver keeps bytes for in one
/// connection. The driver opens no stream past them.
pub const streams_per_type_max: u32 = 128;

/// The bytes the driver keeps for each direction of one stream. A side that filled them writes
/// no more on that stream.
pub const stream_len: usize = 512;

/// The steps the driver goes on calling a connection that failed or closed, before it starts a
/// new one (decision 187 ruling 2).
pub const after_failure_steps: u32 = 8;

/// One seed in this many has a program that sends none of colibri's datagrams once the handshake is
/// complete, as when its socket takes none.
pub const stalled_one_in: u64 = 4;

/// One seed in this many has a peer that reads no stream, so colibri gets no more credit than
/// the peer's transport parameters gave (RFC 9000 §4.1).
pub const peer_deaf_one_in: u64 = 8;

/// One value in this many is one that the writer at an honest peer never sends: a second
/// control stream, a frame its stream does not take, an increment of 0.
pub const hostile_one_in: u64 = 32;

/// The peers of the connections of one seed differ: one value in this many of a connection's
/// peer is hostile. An h3 connection ends at most of them (RFC 9114 §8), so the peer of the
/// first rate ends its connection early, and the peer of the last lets the program go far.
pub const hostile_rates = [_]u64{ hostile_one_in, hostile_seldom_one_in, hostile_rare_one_in };
pub const hostile_seldom_one_in: u64 = 256;
pub const hostile_rare_one_in: u64 = 2048;

/// One connection in `cutter_one_in` has a peer that cuts DATA frames: one of its DATA frames
/// in `cut_one_in` states a length other than its content's, and the peer then ends the stream
/// inside the frame (RFC 9114 §7.1). That is the one way to a stream that ends inside content
/// the program holds (`release_data`), and it ends the connection.
pub const cutter_one_in: u64 = 4;
pub const cut_one_in: u64 = 4;

/// The steps one connection takes at most. The peer then closes it (RFC 9000 §10.2), so one
/// seed runs more than one connection whatever its peer does.
pub const life_steps_max: u32 = 384;

/// The steps a connection takes at most once the peer sent a GOAWAY or the program called
/// `shutdown`, before the peer closes it.
pub const after_goaway_steps: u32 = 32;

/// One step in this many repeats.
pub const burst_one_in: u64 = 8;

/// A short burst repeats this many times at most.
pub const burst_short_max: u64 = 8;

/// One burst in this many is as long as colibri's request stream table.
pub const burst_long_one_in: u64 = 8;

/// One connection in this many gets no control stream and no SETTINGS frame from the peer at
/// its start (RFC 9114 §6.2.1).
pub const preface_broken_one_in: u64 = 16;

/// One connection in this many leaves `start` to a later step of the program.
pub const start_delayed_one_in: u64 = 8;

/// One connection in this many has a program that calls `receive` at few of its steps.
pub const receive_rare_one_in: u64 = 8;

/// One connection in two has a colibri whose QPACK decoder allows a dynamic table (RFC 9204 §5),
/// and one in two has a peer that allows colibri's encoder one.
pub const table_capacity: u64 = 4096;
pub const blocked_streams: u64 = 16;

/// One write in this many tells `quic` of a part of the stream's bytes alone, so a frame arrives
/// in two parts or more.
pub const split_one_in: u64 = 4;

/// One message part in this many ends its stream (RFC 9000 §19.8's FIN bit).
pub const end_stream_one_in: u64 = 2;

/// One field section of the peer in this many references the QPACK dynamic table, where colibri
/// allows one (RFC 9204 §4.5.2).
pub const dynamic_section_one_in: u64 = 4;

/// All requests of a client's program but one in this many hold their response's content in
/// `quic` (`RequestHead.hold_data`).
pub const hold_data_one_in: u64 = 4;

/// One `shutdown` or `fail` the program draws in this many is called, and one GOAWAY, one
/// CONNECTION_CLOSE and one reset of a critical stream the peer draws is sent, since each ends
/// what a connection does. The others are a question, or DATA.
pub const ending_one_in: u64 = 32;

/// One step in this many takes `long_step_ns`, which is longer than the idle timeout each
/// endpoint advertises (RFC 9000 §10.1).
pub const long_step_one_in: u64 = 2048;

/// The bytes the program gives `receive` for content, and the spaces it draws from them.
pub const body_len: usize = 1024;
pub const body_short: usize = 16;
pub const body_spaces = [_]usize{ 1, body_short, body_len };

/// The spaces the program gives a call that writes a frame: none, less than a frame header, a
/// short frame, and all that is free of the stream's bytes.
pub const space_under_header: usize = 1;
pub const space_short: usize = 24;
pub const write_spaces = [_]usize{ 0, space_under_header, space_short, space_short } ++ [_]usize{stream_len} ** spaces_whole;
pub const spaces_whole: usize = 12;

/// The DATA payload lengths the peer and the program draw: none, one byte, the five bytes the
/// driver's field sections declare, and two longer ones.
pub const data_len_declared: u32 = 5;
pub const data_len_short: u32 = 64;
pub const data_len_long: u32 = 200;
pub const data_lens = [_]u32{ 0, 1, data_len_declared, data_len_declared, data_len_short, data_len_long };

/// The datagrams one endpoint sends at one step at most. The congestion window stops a sender
/// before it.
pub const sends_per_pump_max: u32 = 64;

/// The times each side sends while the handshake runs, at most (RFC 9001 §4.1).
pub const handshake_rounds_max: u32 = 16;

/// The events the program reads in one `receive` step at most.
pub const receives_per_step_max: u32 = 32;

/// The reads of one stream at one step of the peer, at most.
pub const reads_per_stream_max: u32 = 8;

/// What each endpoint grants the other (RFC 9000 §18.2): a connection window, a stream window,
/// and a stream window so short that a critical stream waits for credit.
pub const connection_window: u64 = 1_048_576;
pub const stream_window: u64 = 65_536;
pub const stream_window_short: u64 = 64;
pub const stream_windows = [_]u64{ stream_window, stream_window, stream_window, stream_window_short };

/// The request streams each endpoint lets the other open at first: a few, some, and as many as
/// colibri's h3 connection holds. With more, the streams colibri grants pass what its QUIC
/// stream table holds, and its `quic` then answers a stream inside the grant with an error.
pub const request_streams_few: u64 = 2;
pub const request_streams_some: u64 = 16;
pub const request_streams_many: u64 = 100;
pub const request_stream_grants = [_]u64{ request_streams_few, request_streams_some, request_streams_some, request_streams_many };

/// The unidirectional streams the peer lets colibri open: the three RFC 9114 §6.2 requires, and
/// more. One connection in `hostile_one_in` gets `uni_streams_short`, which §6.2 forbids.
pub const uni_streams_short: u64 = 2;
pub const uni_streams_required: u64 = 3;
pub const uni_streams_more: u64 = 8;

/// The idle timeout each endpoint advertises, in milliseconds (RFC 9000 §10.1).
pub const idle_timeout_ms: u64 = 30_000;

/// The time one step takes, in nanoseconds: none, a microsecond, a millisecond, and 20
/// milliseconds, which is longer than a probe timeout on a path with no delay (RFC 9002 §6.2).
pub const microsecond_ns: u64 = 1_000;
pub const millisecond_ns: u64 = 1_000_000;
pub const step_long_ns: u64 = 20_000_000;
pub const step_durations_ns = [_]u64{ 0, microsecond_ns, millisecond_ns, millisecond_ns, step_long_ns };
pub const long_step_ns: u64 = 40_000_000_000;

comptime {
    assert(check_seeds_default > 0 and steps > 0 and known_streams_max > 0);
    assert(stalled_one_in > 0 and peer_deaf_one_in > 0 and hostile_one_in > 0);
    assert(after_goaway_steps < life_steps_max);
    assert(burst_one_in > 0 and burst_short_max > 1 and burst_long_one_in > 0);
    assert(write_spaces[write_spaces.len - 1] == stream_len);
    assert(body_spaces[body_spaces.len - 1] == body_len);
    // A long step passes the idle timeout.
    assert(long_step_ns > idle_timeout_ms * millisecond_ns);
    // The longest DATA frame the driver writes, with its header, fits a stream's bytes.
    assert(data_len_long < stream_len);
    assert(stream_window >= stream_len);
}
