//! The limits of the h2 window check (decision 179 as amended, design §8 step 84), split off
//! `constants.zig` because a hand-written source file stays at or under 500 lines (CLAUDE.md).
//! `constants.zig` exports them as `h2_window`. The `sim` module imports no protocol module, so the
//! check asserts where these meet h2's own limits (`h2_window_check.zig`).
const std = @import("std");
const assert = std.debug.assert;

/// Each step of the run advances the clock by this much.
pub const step_ns: u64 = 1_000_000;
/// The time the path holds each byte in each direction, and its round trip, which is the time
/// each way twice.
pub const one_way_ns: u64 = 25_000_000;
pub const round_trip_ns: u64 = 50_000_000;
/// The bytes the path carries in each direction each step: 1 Gbit/s. A path that fast holds
/// 3,125,000 bytes in flight each way at once, far more than an h2 window of 65,535 bytes.
pub const link_len_per_step: u32 = 125_000;
/// The steps one direction holds a byte for, and the steps it holds bytes for beyond them: the
/// step that writes them and the step whose bytes are due.
pub const one_way_steps: u32 = one_way_ns / step_ns;
pub const steps_beyond_one_way: u32 = 2;
/// The bytes one direction of the path holds at most: what it carries in each step it holds
/// bytes for.
pub const link_len_max: u32 = link_len_per_step * (one_way_steps + steps_beyond_one_way);
/// The steps whose bytes one direction holds at once at most.
pub const segments_max: u32 = one_way_steps + steps_beyond_one_way;
/// The steps' bytes each endpoint's input holds: what the path delivers in a step, and the rest
/// of a frame that has not arrived whole.
pub const input_steps: u32 = 2;
pub const input_len: u32 = input_steps * link_len_per_step;
/// The 65,535-byte window a stream starts with (RFC 9113 §6.9.2), and the bytes of the body each
/// run moves, 32 MiB: 512 times that window.
pub const initial_window_len: u32 = 65_535;
pub const body_len: u32 = 33_554_432;
/// The longest DATA payload one `write_data` call takes: SETTINGS_MAX_FRAME_SIZE's initial value
/// (RFC 9113 §6.5.2).
pub const chunk_len_max: u32 = 16_384;
/// The period of the body's pattern: byte `i` of the body is `i % pattern_period`.
pub const pattern_period: u32 = 251;
/// The bytes of the shortest frame: its header alone (RFC 9113 §4.1).
pub const frame_len_min: u32 = 9;
/// Frames one endpoint's turn reads at most, every frame its input holds at their shortest, and its
/// calls of `receive` at most: one for each frame, and one for each write of its pending frames.
pub const frames_per_input_max: u32 = input_len / frame_len_min;
pub const calls_per_frame: u32 = 2;
pub const frames_per_turn_max: u32 = calls_per_frame * frames_per_input_max;
/// Calls to `write_data` one endpoint's turn makes at most: a step's bytes in the shortest DATA
/// frames the windows let through.
pub const writes_per_turn_max: u32 = link_len_per_step;
/// The round trips a window of 65,535 bytes that never grows takes to move `body_len`.
pub const fixed_window_round_trips: u64 = body_len / initial_window_len + 1;
/// The steps a run takes at most: more than such a window takes, so a run that reaches the bound
/// stalled.
pub const steps_max: u64 = 60_000;
/// The round trips each run must end within. The body at the path's rate takes 5.4 of them, and
/// the request and the answer one more. On 2026-11-29 the download took 7, the upload whose route
/// opened the window 8, and the upload whose window grew 14. Mutated, the download took 13 with a
/// client that starts at 65,535 bytes, and the upload 514 with windows that never grow. Without
/// the route's call the widened upload is the grown one.
pub const download_round_trips_max: u64 = 9;
pub const upload_widened_round_trips_max: u64 = 9;
pub const upload_grown_round_trips_max: u64 = 18;

comptime {
    assert(round_trip_ns == one_way_ns + one_way_ns);
    assert(round_trip_ns % step_ns == 0 and one_way_ns % step_ns == 0);
    assert(input_len > link_len_per_step);
    assert(steps_max * step_ns > fixed_window_round_trips * round_trip_ns);
    assert(download_round_trips_max < upload_grown_round_trips_max);
}
