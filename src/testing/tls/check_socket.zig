//! The blocking socket the two one-connection TLS checks share: `tls-accept` and `tls-handshake`
//! (design §8 step 5). Each serves one connection and exits, so decision 46 does not govern it,
//! and a blocking read or write here waits for its peer and nothing else.
//!
//! `Input` holds what was read and not yet taken, since a session takes whole records and leaves a
//! partial one for the next call.
const std = @import("std");
const assert = std.debug.assert;
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");

/// The reads a handshake may take on either side: a ClientHello, a second one after a
/// HelloRetryRequest, and the flight that answers it, each possibly split across reads.
pub const handshake_reads_max: usize = 16;

/// What the socket delivered, of which the first `len` bytes are not yet taken.
pub const Input = struct {
    octets: [constants.tls_record_buffer_len]u8 = undefined,
    len: usize = 0,

    /// The bytes not yet taken, which a session may unprotect in place.
    pub fn unread(input: *Input) []u8 {
        return input.octets[0..input.len];
    }

    /// Reads at least one byte after those not yet taken, which is what a peer with a record to
    /// send always sends.
    pub fn read_more(input: *Input, socket: std.c.fd_t) !void {
        const space = input.octets[input.len..];
        if (space.len == 0) return error.RecordTooLong;
        const read = std.c.recv(socket, space.ptr, space.len, 0);
        if (read <= 0) return error.PeerClosed;
        input.len += @intCast(read);
    }

    /// Reads until the input holds one whole record, which is what `decrypt_record` opens.
    pub fn read_record(input: *Input, socket: std.c.fd_t) ![]u8 {
        // Bounded: each pass reads at least one byte, and a record fits the buffer.
        for (0..input.octets.len) |_| {
            if (whole_record(input.unread())) break;
            try input.read_more(socket);
        }
        return input.unread();
    }

    /// Drops the `consumed` bytes taken, keeping what follows at the front.
    pub fn take(input: *Input, consumed: usize) void {
        assert(consumed <= input.len);
        @memmove(input.octets[0 .. input.len - consumed], input.octets[consumed..input.len]);
        input.len -= consumed;
    }
};

/// Whether `octets` begins with a whole record: its header, and the length that names (RFC 9846
/// §5.1).
fn whole_record(octets: []const u8) bool {
    var reader = tls_provider.core.Reader.init(octets);
    _ = reader.take(record_length_offset) catch return false;
    const length = reader.take_int_big(u16) catch return false;
    _ = reader.take(length) catch return false;
    return true;
}

/// Where the length sits in a record's header: after the content type and the legacy version
/// (RFC 9846 §5.1).
const record_length_offset: usize = 3;

/// Writes every byte, looping because a blocking send may still move fewer than it was asked.
pub fn write_all(socket: std.c.fd_t, octets: []const u8) !void {
    var sent: usize = 0;
    // Bounded by the slice, and every pass moves at least one byte or returns.
    while (sent < octets.len) {
        const wrote = std.c.send(socket, octets.ptr + sent, octets.len - sent, 0);
        if (wrote <= 0) return error.SendFailed;
        sent += @intCast(wrote);
    }
}
