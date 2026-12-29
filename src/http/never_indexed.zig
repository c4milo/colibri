//! The parts of a request that no intermediary may add to a compression table.
const Field = @import("field.zig").Field;

/// Which parts of a request go out as never-indexed literals: RFC 7541 §6.2.3 and §7.1.3 in h2, and
/// RFC 9204 §4.5.4 in h3. The type is in `http`, so `s3` and `sigv4` can give one to `client`
/// (decision 211).
pub const NeverIndexed = struct {
    /// The path, which carries the query, as a DoH GET's does (RFC 8484 §4.1).
    path: bool = false,
    /// The headers that go out never-indexed, after the request's other headers, as std's
    /// `privileged_headers` do (decision 158 ruling 9). Empty for none. A name in both lists goes
    /// out in the other headers first, which sets the order of its values (RFC 9110 §5.3).
    headers: []const Field = &.{},
};
