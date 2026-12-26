//! The limits of the h11 calls replay (`h11_calls_replay.zig`, design §8 step 112): what one line
//! of a walk of `spec/tla/h11_server_calls` holds, and the bytes the replay gives a connection.
const std = @import("std");
const assert = std.debug.assert;

/// The bytes of one line of a walk, at most. The model's longest line is under half of them.
pub const line_len_max: usize = 256;

/// The bytes of one walk's lines, which the replay keeps to print the walk of a mismatch.
pub const walk_len_max: usize = 65_536;

/// The tokens of the model's wire that the replay holds at most, and their bytes. The model's
/// `WireMax` is far under the first, and a head is under 128 bytes.
pub const tokens_max: usize = 64;
pub const wire_len: usize = 4096;

/// The bytes the program gives a write call whose space the model names `full`. Each head and
/// each body piece of the replay fits.
pub const output_len: usize = 256;

/// The bytes of a result class as the replay writes the code's, at most.
pub const result_len_max: usize = 64;

/// The bytes of one value of a mismatch as the replay prints it, at most.
pub const value_len_max: usize = 64;

/// The body bytes one call writes or counts, at most: the model's `BodyMax + 1`.
pub const body_len_max: usize = 16;

/// The statuses of the replay's responses: an interim one, the one that switches protocols, and
/// one that is no status (RFC 9110 §15).
pub const status_interim: u16 = 100;
pub const status_upgrade: u16 = 101;
pub const status_invalid: u16 = 99;

/// The radix of each number in a walk.
pub const radix: u8 = 10;

/// The walks and the steps of `h11_calls_walks.txt`, the committed walks that the replay's test
/// reads. `tools/h11_calls_replay.sh --write` writes the file and prints both counts.
pub const committed_walks: u64 = 64;
pub const committed_steps: u64 = 2560;

comptime {
    assert(walk_len_max > line_len_max and wire_len > tokens_max);
    assert(output_len > body_len_max and result_len_max > 0);
}
