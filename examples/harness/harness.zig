//! The examples' harness (decision 181): the links each example runs over, in place of the
//! sockets a program would use. It is a package, not an example, and each example that runs over
//! a link depends on it by path.
//!
//! - `link` moves a stream of bytes between two sides, each on its own Rotor loop.
//! - `link_datagram` moves datagrams on the same loops, for QUIC.
//! - `link_streams` moves several streams, for a pool of connections.
pub const link = @import("link.zig");
pub const link_datagram = @import("link_datagram.zig");
pub const link_streams = @import("link_streams.zig");

test {
    _ = link;
    _ = link_datagram;
    _ = link_streams;
}
