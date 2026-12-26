//! The stream bytes of the h3 hostile check (`h3_hostile_check.zig`): what the peer wrote on each
//! stream and what colibri's program keeps for each (decision 79), and the two stream providers
//! that `quic` reads them through (decision 57).
//!
//! A stream's entry is found from its identifier with no search: RFC 9000 §2.1 gives each of the
//! four stream types its own count, so the table holds one row for each type. Each side writes
//! its bytes once and never changes them, so every read at one offset answers the same bytes
//! (RFC 9000 §2.2).
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const quic = @import("quic");

const limits = sim.constants.h3_hostile;
const protocol = quic.constants.protocol;

/// The bytes after a space that a call must leave as they are, and the value they hold.
pub const guard_len: usize = 8;
pub const guard_byte: u8 = 0xa5;

/// A space of `len` bytes at the front of `buffer`, with guard bytes set after it.
pub fn guarded(buffer: []u8, len: usize) []u8 {
    assert(len + guard_len <= buffer.len);
    @memset(buffer[len..][0..guard_len], guard_byte);
    return buffer[0..len];
}

/// Whether the guard bytes after a space of `len` bytes at the front of `buffer` are unchanged.
pub fn guard_holds(buffer: []const u8, len: usize) bool {
    return std.mem.allEqual(u8, buffer[len..][0..guard_len], guard_byte);
}

/// The bytes one endpoint wrote on one stream.
pub const Side = struct {
    /// Bytes written, and how far the endpoint told its `quic` they reach.
    len: usize,
    supplied: usize,
    /// Whether the endpoint ended the stream (RFC 9000 §19.8), after which it supplies no more.
    finished: bool,
    /// Whether `quic` refused the stream's end, which the endpoint then tells it again.
    ending: bool,
    bytes: [limits.stream_len + guard_len]u8,

    pub fn reset(side: *Side) void {
        side.len = 0;
        side.supplied = 0;
        side.finished = false;
        side.ending = false;
    }

    /// The bytes that are free, with space for the guard after them.
    pub fn free(side: *Side) []u8 {
        return side.bytes[side.len..];
    }

    pub fn free_len(side: *const Side) usize {
        return limits.stream_len - side.len;
    }

    /// Appends `bytes`, or none of them when they do not fit, and returns whether they fit.
    pub fn append(side: *Side, bytes: []const u8) bool {
        if (bytes.len > side.free_len()) return false;
        @memcpy(side.bytes[side.len..][0..bytes.len], bytes);
        side.len += bytes.len;
        return true;
    }

    fn read(side: *const Side, offset: u64, output: []u8) usize {
        if (offset >= side.len) return 0;
        const from: usize = @intCast(offset);
        const len = @min(output.len, side.len - from);
        @memcpy(output[0..len], side.bytes[from..][0..len]);
        return len;
    }
};

/// Where the message the peer sends on a request stream is (RFC 9114 §4.1).
pub const Phase = enum(u8) {
    /// The header section comes next.
    head,
    /// The header section went out: DATA frames or the trailer section come next.
    content,
    /// The trailer section went out, and only the stream's end follows.
    done,
    /// A DATA frame went out with less content than it states, so no frame can follow it.
    cut,
};

/// One stream: each endpoint's bytes, and what the program holds of its content.
pub const Entry = struct {
    peer: Side,
    program: Side,
    peer_phase: Phase,
    /// The length of the last `data_available` event on the stream, until the program releases
    /// it.
    held_len: u64,
};

pub const Table = struct {
    entries: [protocol.stream_types][limits.streams_per_type_max]Entry,

    /// Forgets every stream's bytes, at the start of a connection.
    pub fn reset(table: *Table) void {
        for (&table.entries) |*row| {
            for (row) |*entry| {
                entry.peer.reset();
                entry.program.reset();
                entry.peer_phase = .head;
                entry.held_len = 0;
            }
        }
    }

    /// The entry of stream `id`, or null for a stream past the ones the driver keeps.
    pub fn find(table: *Table, id: u64) ?*Entry {
        const index = id >> protocol.stream_id_type_bits;
        if (index >= limits.streams_per_type_max) return null;
        const row: usize = @intCast(id & type_mask);
        return &table.entries[row][@intCast(index)];
    }

    /// The provider the peer's `quic` reads the peer's bytes through.
    pub fn peer_provider(table: *Table) quic.StreamProvider {
        return .{ .context = table, .vtable = &peer_vtable };
    }

    /// The provider colibri's h3 passes each request stream's read to (decision 79).
    pub fn program_provider(table: *Table) quic.StreamProvider {
        return .{ .context = table, .vtable = &program_vtable };
    }
};

/// The bits of a stream identifier that name its type (RFC 9000 §2.1).
const type_mask: u64 = protocol.stream_types - 1;

const peer_vtable: quic.StreamProvider.VTable = .{ .read = read_peer };
const program_vtable: quic.StreamProvider.VTable = .{ .read = read_program };

fn read_peer(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
    const table: *Table = @ptrCast(@alignCast(context));
    const entry = table.find(stream_id) orelse return 0;
    return entry.peer.read(offset, output);
}

fn read_program(context: *anyopaque, stream_id: u64, offset: u64, output: []u8) usize {
    const table: *Table = @ptrCast(@alignCast(context));
    const entry = table.find(stream_id) orelse return 0;
    return entry.program.read(offset, output);
}

comptime {
    // The type bits of an identifier select one of the table's rows.
    assert(protocol.stream_types == 1 << protocol.stream_id_type_bits);
}
