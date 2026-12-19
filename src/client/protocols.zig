//! The versions a client speaks (decision 117), and the one a TCP connection in cleartext speaks.
//! A pool builds its ALPN lists from it (decision 120), so `versions` is the one place a
//! program names a version. `client.zig` exports `Protocols` alone.
const std = @import("std");
const testing = std.testing;
const event = @import("event.zig");
const pool_choice = @import("pool/pool_choice.zig");

const Protocol = event.Protocol;
const Transport = pool_choice.Transport;

/// Which of h11, h2 and h3 the client speaks, each true by default (decision 117). A TCP
/// connection speaks h11 or h2, and h3 runs over QUIC alone (RFC 9114 §3.1). A pool opens TCP
/// only while `versions` allows h11 or h2, and QUIC only while it allows h3. Over TLS it offers
/// the protocols `versions` allows in its ALPN list, h2 before h11 (decision 120), and in
/// cleartext `cleartext` chooses.
pub const Protocols = struct {
    h11: bool = true,
    h2: bool = true,
    h3: bool = true,
    /// The transport a pool opens first, when `versions` allows a version on each (decision 117
    /// as amended). With `.tcp`, the pool opens QUIC only once TCP fails. With `.quic`, it opens
    /// TCP once QUIC fails or the fallback delay passes during QUIC's handshake (RFC 9114 §3.1).
    prefer: Transport = .tcp,
};

/// The version a TCP connection in cleartext speaks: h11 when `versions` allows it, and otherwise h2
/// with prior knowledge (RFC 9113 §3.3). Null when it allows neither, which leaves a TCP connection
/// no version to speak.
pub fn cleartext(versions: Protocols) ?Protocol {
    if (versions.h11) return .h11;
    if (versions.h2) return .h2;
    return null;
}

/// Whether `versions` allows h11 and no other version: what a pool speaks that carries a websocket
/// upgrade (decision 191). The upgrade is h11's, and colibri builds no WebSocket over h2 or h3
/// (decision 19), so a pool that may choose either refuses the request.
pub fn h11_alone(versions: Protocols) bool {
    return versions.h11 and !versions.h2 and !versions.h3;
}

test "decision 117: a client in cleartext speaks h11 when allowed, and h2 with prior knowledge when not" {
    try testing.expectEqual(.h11, cleartext(.{}).?);
    try testing.expectEqual(.h11, cleartext(.{ .h2 = false }).?);
    try testing.expectEqual(.h2, cleartext(.{ .h11 = false }).?);
    // RFC 9114 §3.1: h3 alone leaves a TCP connection nothing to speak.
    try testing.expectEqual(null, cleartext(.{ .h11 = false, .h2 = false }));
}

test "decision 191: only a pool that allows h11 and no other version carries the websocket upgrade" {
    try testing.expect(h11_alone(.{ .h2 = false, .h3 = false }));
    try testing.expect(!h11_alone(.{}));
    try testing.expect(!h11_alone(.{ .h2 = false }));
    try testing.expect(!h11_alone(.{ .h3 = false }));
    // No version at all is no h11 either.
    try testing.expect(!h11_alone(.{ .h11 = false, .h2 = false, .h3 = false }));
}
