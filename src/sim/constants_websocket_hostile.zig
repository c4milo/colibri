//! The limits of the websocket hostile check (`websocket_hostile_check.zig`, decision 187): how
//! long a seed runs its connections, and how often its driver takes each rarer branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--websocket-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The steps of one seed. Each is one unit of the peer's bytes or one call of the program.
pub const steps: u32 = 1024;

/// The steps one connection takes at most. A new connection starts after them, so a seed runs
/// many connections.
pub const life_steps_max: u32 = 128;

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

/// One unit of the peer in this many holds a value that an honest peer never sends: a frame
/// with the wrong mask, a reserved bit, a length that is false, text that is not UTF-8.
pub const hostile_one_in: u64 = 24;

/// One step of the peer in this many is the close of the transport, and one close of the
/// program's in this many is `transport_closed`, since each ends what a connection does.
pub const ending_one_in: u64 = 64;

/// One unit of the peer in this many, and one Close frame of the program's, is its Close frame.
pub const close_one_in: u64 = 24;

/// One message in this many is `payload_len_long` bytes, whose frame takes a length of 64 bits
/// (RFC 6455 §5.2).
pub const long_one_in: u64 = 32;

/// One value of the program in this many is one that a call refuses: another kind inside a
/// message, a status code that no Close frame carries, a payload past a control frame's.
pub const odd_one_in: u64 = 6;

/// The decoders of each pool. One connection holds one at most.
pub const pool_count: usize = 1;

/// The payloads a message holds: none, one byte, the lengths at each side of the two edges of a
/// header's length (RFC 6455 §5.2), and two longer ones.
pub const payload_len_short: usize = 5;
pub const payload_len_one_byte_max: usize = 125;
pub const payload_len_two_bytes_min: usize = 126;
pub const payload_len_medium: usize = 300;
pub const payload_len_kilobyte: usize = 1024;
pub const payload_lens = [_]usize{ 0, 1, payload_len_short, payload_len_one_byte_max, payload_len_two_bytes_min, payload_len_medium, payload_len_kilobyte };
/// A payload past the 65,535 bytes that a length of 16 bits holds.
pub const payload_len_long: usize = 66_000;

/// The payloads a control frame holds (RFC 6455 §5.5), and one byte more, which no call takes.
pub const control_len_past: usize = 126;
pub const control_lens = [_]usize{ 0, 1, payload_len_short, payload_len_one_byte_max };

/// The values of `Options.message_len_max` a connection draws: none, a short message, the
/// longest that a length of one byte holds, a kilobyte, and colibri's default.
pub const message_len_default: u64 = 4_194_304;
pub const message_len_maxes = [_]u64{ 0, payload_len_short, payload_len_one_byte_max, payload_len_kilobyte, message_len_default, message_len_default };

/// The frames an honest message of the peer takes at most.
pub const fragments_max: u64 = 3;

/// The bytes the peer has written and the connection has not consumed, at most: two of the
/// longest frames.
pub const wire_len: usize = 140_000;

/// The bytes of the records that say what a reader's events must be, at most: what `wire_len`
/// bytes hold, and what the program wrote and its peer has not read.
pub const expected_len: usize = 160_000;

/// The bytes the peer builds one message in, and compresses one into.
pub const scratch_len: usize = 70_000;

/// The bytes the program gives a write call at most: the longest payload and its header.
pub const output_len: usize = 70_000;

/// The bytes after each space that a call must leave as they are.
pub const guard_len: usize = 16;

/// The spaces the program gives a write call: none, less than a header, a header alone, a
/// masked header and one byte, a short frame, and all of `output_len`.
pub const space_header: usize = 2;
pub const space_masked: usize = 7;
pub const space_short: usize = 16;
pub const space_line: usize = 64;
pub const write_spaces = [_]usize{ 0, 1, space_header, space_masked, space_short, space_line, payload_len_medium, output_len };

/// The spaces the program gives `receive` to decompress a message into: none, one byte, a short
/// one, and a long one.
pub const decoded_len: usize = 4096;
pub const decoded_space_short: usize = 16;
pub const decoded_spaces = [_]usize{ 0, 1, decoded_space_short, decoded_len, decoded_len };

/// The bytes the program delivers to the connection at one step, beside none and all: one
/// byte, or a short piece of this many at most.
pub const piece_short_max: u64 = 16;

/// The calls of `receive` one step makes at most, while each call consumes bytes or returns an
/// event.
pub const receive_calls_max: u32 = 16;

/// The calls of `receive` the mirror makes for one frame at most: one for each byte that the
/// longest message decompresses to in the mirror's space, and a few more.
pub const mirror_calls_max: u32 = 1024;

/// The space the mirror decompresses into.
pub const mirror_decoded_len: usize = 4096;

/// The bytes of a unit of the peer that are no frame.
pub const noise_len_max: u64 = 64;

/// The status codes a Close frame carries (RFC 6455 §7.4.1), with the first and the last of the
/// ranges that §7.4.2 gives to libraries and to private use.
pub const close_code_normal: u16 = 1000;
pub const close_code_going_away: u16 = 1001;
pub const close_code_policy_violation: u16 = 1008;
pub const close_code_internal_error: u16 = 1011;
pub const close_code_registered_first: u16 = 3000;
pub const close_code_registered: u16 = 3102;
pub const close_code_private_first: u16 = 4000;
pub const close_code_private_last: u16 = 4999;
pub const close_codes = [_]u16{
    close_code_normal,           close_code_going_away, close_code_policy_violation, close_code_internal_error,
    close_code_registered_first, close_code_registered, close_code_private_first,    close_code_private_last,
};

/// The status codes no Close frame carries: one under the first range, the three that an
/// endpoint reports and never sends (RFC 6455 §7.4.1), and one past the last range.
pub const close_code_below: u16 = 999;
pub const close_code_no_status: u16 = 1005;
pub const close_code_abnormal: u16 = 1006;
pub const close_code_tls_handshake: u16 = 1015;
pub const close_code_above: u16 = 5000;
pub const close_codes_refused = [_]u16{
    0, close_code_below, close_code_no_status, close_code_abnormal, close_code_tls_handshake, close_code_above, std.math.maxInt(u16),
};

/// The bytes the records of the program's messages hold at most before the program ends its
/// message, so that an encoder that holds a message back does not fill them.
pub const records_held_max: usize = 80_000;

/// The space the records of the peer's frames have for one unit at least: its longest message,
/// and the tags and the control frames between its fragments.
pub const record_space_min: usize = 71_024;

/// The bytes of each pattern that messages hold: the longest payload from any place of a cycle.
pub const pattern_len: usize = 66_512;

/// The length of a Close frame's reason that is one byte too long for a control frame (RFC
/// 6455 §5.5).
pub const reason_len_past: usize = 124;

comptime {
    assert(check_seeds_default > 0 and steps > 0 and life_steps_max > after_end_steps);
    assert(honest_one_in > 1 and deaf_one_in > 1 and hostile_one_in > 1);
    assert(write_spaces[write_spaces.len - 1] == output_len);
    assert(payload_len_long > std.math.maxInt(u16));
    assert(wire_len > 2 * payload_len_long and expected_len > wire_len);
    assert(output_len > payload_len_long and scratch_len > payload_len_long);
    assert(records_held_max + payload_len_long < expected_len and record_space_min > scratch_len);
    assert(record_space_min < expected_len and pattern_len > payload_len_long);
}
