//! The tests of the datagrams `connection_send.zig` builds in what RFC 9000 §8's
//! anti-amplification limit leaves a server: a few dozen bytes, whose number the client chooses
//! by the length of its own datagrams. Each one must be a whole packet that the client reads.
//!
//! The fixture is `connection_send_test.zig`'s.
const std = @import("std");
const constants = @import("../constants.zig");
const fixture = @import("connection_send_test.zig");

const testing = std.testing;

/// A handshake flight longer than three times the client's datagram, so the limit of §8 stops
/// the server and the flight does not. Test-only.
const flight_len: usize = 6000;
const flight_octet: u8 = 0x6d;
const flight: [flight_len]u8 = @splat(flight_octet);
/// The bytes past §14.1's 1,200 that the client's datagram holds. Three times each is what
/// the server may send after its three whole datagrams. Test-only.
const extra_last: u64 = 64;
/// More datagrams than the allowance holds. Test-only.
const datagrams_max: usize = 8;
/// The server stops with fewer bytes left than its smallest packet takes: a long header, a
/// CRYPTO frame of one byte and a tag (RFC 9000 §17.2, §19.6, RFC 9001 §5.3). Test-only.
const unused_max: u64 = 48;

/// Sends the server's flight in the allowance that one datagram of `received_len` gives it,
/// and returns the bytes it left unused. The client reads each datagram.
fn send_flight(received_len: u64) !u64 {
    fixture.open_pair();
    fixture.provider_holder = .{ .unsent_handshake = &flight, .unsent_handshake_level = .handshake };
    fixture.server.path.init(.unvalidated);
    fixture.server.path.on_datagram_received(received_len);
    for (0..datagrams_max) |_| {
        const allowance = fixture.server.path.send_allowance();
        const sent = (try fixture.send_from(&fixture.server)) orelse break;
        // RFC 9000 §8: no datagram passes what is left of three times the bytes received.
        try testing.expect(sent.len <= allowance);
        // RFC 9000 §17.2: the Length names the packet's end, so the client reads one packet.
        try testing.expectEqual(1, try fixture.walk_back(&fixture.client, sent));
    }
    return fixture.server.path.send_allowance();
}

test "RFC 9000 §8, §17.2: a server sends a whole packet in each remainder of its allowance" {
    for (0..extra_last + 1) |extra| {
        const unused = try send_flight(constants.protocol.datagram_len_min + extra);
        try testing.expect(unused < unused_max);
    }
}
