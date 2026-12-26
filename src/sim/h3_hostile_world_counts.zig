//! What a run of the h3 hostile check counts (`h3_hostile_world.zig`): what the driver and the
//! connection did, and the code each connection failed with.
const std = @import("std");
const h3 = @import("h3");

const protocol = h3.constants.protocol;

/// What a run did, which the census adds up.
pub const Counts = struct {
    /// Connections started, those whose h3 failed, and those whose QUIC closed with no h3 failure.
    lives: u64 = 0,
    failures: u64 = 0,
    closes: u64 = 0,
    /// Datagrams carried, both ways.
    datagrams: u64 = 0,
    /// The events `receive` returned, and those of them that are a message's head, content
    /// written to the caller's space, and content held in `quic` (`data_available`).
    events: u64 = 0,
    heads: u64 = 0,
    contents: u64 = 0,
    holds: u64 = 0,
    /// The held bytes `release_data` took.
    released: u64 = 0,
    /// The program's calls that can refuse, and those that did.
    calls: u64 = 0,
    calls_refused: u64 = 0,
    /// The writes of the peer on its streams, and those its `quic` refused.
    peer_writes: u64 = 0,
    peer_refused: u64 = 0,

    pub fn add(counts: *Counts, other: Counts) void {
        inline for (std.meta.fields(Counts)) |field| @field(counts, field.name) += @field(other, field.name);
    }
};

/// The codes a connection fails with, counted apart: RFC 9114 §8.1's, from H3_NO_ERROR to
/// H3_VERSION_FALLBACK, then RFC 9204 §6's three, then every other code.
const h3_codes: usize = protocol.error_version_fallback - protocol.error_no_error + 1;
const qpack_codes: usize = 3;
const other_codes: usize = 1;
pub const failure_codes_len: usize = h3_codes + qpack_codes + other_codes;

/// Where `failure_codes` counts `code`.
pub fn code_index(code: u64) usize {
    if (code >= protocol.error_no_error and code <= protocol.error_version_fallback) return @intCast(code - protocol.error_no_error);
    const qpack_first = h3.qpack.constants.protocol.error_decompression_failed;
    if (code >= qpack_first and code < qpack_first + qpack_codes) return h3_codes + @as(usize, @intCast(code - qpack_first));
    return failure_codes_len - 1;
}
