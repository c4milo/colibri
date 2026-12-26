//! The limits of the QUIC hostile check (`quic_hostile_check.zig`, decision 187): how long a seed
//! runs one connection, and how often its driver takes each rarer branch.
const std = @import("std");
const assert = std.debug.assert;

/// The seeds `--quic-hostile-check` runs with no count, and the seeds the check's test runs.
pub const check_seeds_default: u64 = 256;

/// The steps of one seed. Each is one datagram of the peer or one call of the program, or a
/// burst of one of them.
pub const steps: u32 = 1024;

/// The streams the driver keeps to aim its frames and its calls at: the latest it opened or
/// saw opened.
pub const known_streams_max: u32 = 8;

/// The steps the driver goes on calling a connection that closed or failed, before it starts a
/// new one (decision 187 ruling 2).
pub const after_close_steps: u32 = 16;

/// One seed in this many has a program that calls no `send` once the handshake is over, as when the
/// socket takes no datagram. So nothing colibri has to send goes out.
pub const stalled_one_in: u64 = 4;

/// One seed in this many has a peer that sends no value an honest peer never sends, so each
/// `receive` of the seed must return no error.
pub const honest_one_in: u64 = 4;

/// One connection in this many has a peer that sends no ACK frame, so the tables of sent packets
/// fill.
pub const silent_one_in: u64 = 4;

/// One connection in this many has a peer whose ACK frames carry no ECN counts (RFC 9000
/// §19.3.2), as behind a path that clears the codepoint.
pub const no_ecn_one_in: u64 = 4;

/// One connection in this many stops its honest handshake after some of its rounds, so the
/// driver's packets meet a connection that holds part of its keys.
pub const handshake_cut_one_in: u64 = 8;

/// The rounds of an honest handshake: a datagram each way, until neither endpoint has one to send.
/// The null provider's handshake takes fewer.
pub const handshake_rounds_max: u32 = 16;

/// The datagrams one endpoint sends in one round of the handshake at most.
pub const handshake_sends_max: u32 = 8;

/// One value in this many is one that an honest peer never sends: a stream it may not open, a
/// limit that falls, a packet number it used before.
pub const hostile_one_in: u64 = 32;

/// One step in this many repeats its datagram or its call.
pub const burst_one_in: u64 = 8;

/// A short burst repeats this many times at most.
pub const burst_short_max: u64 = 8;

/// One burst in this many is as long as the table of sent packets and more.
pub const burst_long_one_in: u64 = 16;

/// A long burst repeats as many times as the table of sent packets holds, and up to this many
/// more.
pub const burst_long_more: u64 = 64;

/// One ACK, CRYPTO, PING or PADDING frame of the peer in this many goes in a packet of a drawn
/// level, where the others go in a 1-RTT packet.
pub const other_level_one_in: u64 = 8;

/// One ACK frame with ECN counts in this many reports some packets as ECN-CE (RFC 9000 §13.4),
/// as a path with a congested router does.
pub const congested_one_in: u64 = 8;

/// One CONNECTION_CLOSE the peer draws in this many is sent, and one close the program draws is
/// called, since each ends what a connection does. The others are a PING and a question.
pub const ending_one_in: u64 = 32;

/// One datagram in this many carries a long header packet ahead of its last packet (RFC 9000
/// §12.2).
pub const coalesced_one_in: u64 = 8;

/// One datagram of the peer in this many comes from an address the peer did not use before
/// (RFC 9000 §9).
pub const moved_one_in: u64 = 64;

/// One packet in this many carries a second and a third frame.
pub const more_frames_one_in: u64 = 4;

/// One STREAM frame of the peer in this many opens a stream, where the others carry bytes of a
/// stream the driver knows.
pub const open_stream_one_in: u64 = 4;

/// One STREAM frame in this many carries the FIN bit, and one `supply` of the program ends its
/// stream.
pub const fin_one_in: u64 = 8;

/// One move of the path in this many gets its `challenge_path` at a later step of the program,
/// where the others get it at once.
pub const challenge_later_one_in: u64 = 8;

/// One step in this many takes a long time.
pub const long_step_one_in: u64 = 256;

/// One `on_instant` at a deadline in this many is called long after it.
pub const late_one_in: u64 = 8;

/// What each endpoint grants its peer (RFC 9000 §18.2): the streams of each directionality, the
/// bytes of one stream and of the connection, and the idle timeout.
pub const streams_granted: u64 = 16;
pub const stream_window: u64 = 65_536;
pub const connection_window: u64 = 262_144;
pub const idle_timeout_ms: u64 = 60_000;
pub const active_connection_ids: u64 = 4;

/// The bytes of the largest datagram either side builds, and of the frames of one packet the
/// driver seals.
pub const datagram_len: usize = 1500;
pub const payload_len: usize = 1280;

/// The bytes after each space the program gives a call. A call that writes past its space changes
/// one of them.
pub const guard_len: usize = 16;
pub const guard_octet: u8 = 0xa5;

/// The spaces the program gives `send`: none, less than a packet, RFC 9000 §14.1's smallest
/// datagram, and a whole datagram.
pub const space_short: usize = 64;
pub const space_smallest: usize = 1200;
pub const send_spaces = [_]usize{ 0, space_short, space_smallest, datagram_len };

/// The spaces the program gives `read` and `peek`.
pub const read_short: usize = 64;
pub const read_len: usize = 4096;
pub const read_spaces = [_]usize{ 0, 1, read_short, read_len };

/// The bytes a STREAM or CRYPTO frame of the peer carries, and the bytes one `supply` adds.
pub const data_short: u64 = 64;
pub const data_long: u64 = 1000;
pub const data_lens = [_]u64{ 0, 1, data_short, data_long };

/// The time one step takes, in nanoseconds. Most steps take a short time, and one in
/// `long_step_one_in` a long one: the longest passes the idle timeout.
pub const microsecond_ns: u64 = 1_000;
pub const millisecond_ns: u64 = 1_000_000;
pub const ack_delay_ns: u64 = 25_000_000;
pub const second_ns: u64 = 1_000_000_000;
pub const ten_seconds_ns: u64 = 10_000_000_000;
pub const two_minutes_ns: u64 = 120_000_000_000;
pub const step_durations_ns = [_]u64{ 0, microsecond_ns, millisecond_ns, ack_delay_ns };
pub const long_durations_ns = [_]u64{ second_ns, ten_seconds_ns, two_minutes_ns };

comptime {
    assert(check_seeds_default > 0 and steps > 0 and known_streams_max > 0);
    assert(stalled_one_in > 0 and silent_one_in > 0 and no_ecn_one_in > 0 and hostile_one_in > 0);
    assert(burst_one_in > 0 and burst_short_max > 1 and burst_long_one_in > 0);
    assert(send_spaces[send_spaces.len - 1] == datagram_len);
    assert(read_spaces[read_spaces.len - 1] == read_len);
    assert(data_long + guard_len <= payload_len and payload_len < datagram_len);
    assert(two_minutes_ns > idle_timeout_ms * millisecond_ns);
}
