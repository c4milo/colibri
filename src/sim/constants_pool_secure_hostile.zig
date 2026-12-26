//! The limits of the pool secure hostile check (`pool_secure_hostile_check.zig`, decision 187):
//! what its driver holds beside the limits of the pool hostile check, which it shares, and how
//! often it takes each branch that only TLS and QUIC have.
const std = @import("std");
const assert = std.debug.assert;
const pool_hostile = @import("constants_pool_hostile.zig");

/// Seeds `--pool-secure-hostile-check` runs when no count is named, and that the unit test runs.
pub const check_seeds_default: u64 = 256;
/// Steps of one run. A TLS handshake takes several steps of each side, so a run is longer than
/// one of the pool hostile check.
pub const steps: u32 = 3072;
/// A seed in which the program gives `send_datagram` a space of a few dozen bytes while the pool's
/// QUIC connection has a Handshake packet to send (design §8 step 119). It is in the range of the
/// nightly run of 2026-12-13, which stopped at a seed of the h3 hostile check before it.
pub const seed_length_in_small_space: u64 = 0x6b1f1c5f;

/// The port of the origin, the port an HTTPS record names, and the port Alt-Svc names.
pub const port: u16 = 443;
pub const port_record: u16 = 8443;
pub const port_alternative: u16 = 9443;

/// Bytes of the records a TCP server holds for the pool, and of the records the pool sent that
/// the server has not opened.
pub const cipher_len: usize = 196_608;
pub const input_len: usize = 65_536;
/// Bytes of one flight or of one sealed write, and of the plaintext of one opened record.
pub const scratch_len: usize = 32_768;
/// The lengths of plaintext a server seals into one record.
pub const record_short: usize = 16;
pub const record_frame: usize = 1024;
pub const record_whole: usize = 16_384;
pub const seal_lens = [_]usize{ 1, record_short, record_frame, record_whole, record_whole };
/// Records one seal step writes at most.
pub const seals_max: usize = 12;
/// Records one step opens at most.
pub const opens_max: usize = 64;
/// Bytes of garbage a server writes after its last record.
pub const garbage_len: usize = 24;

/// The ALPN lists a TCP server selects from. The first two hold each protocol a pool offers
/// over TCP, so an honest server selects from one of them.
pub const alpn_sets: usize = 5;
pub const alpn_set_h2_first: usize = 0;
pub const alpn_set_h11_first: usize = 1;
pub const alpn_set_h2_alone: usize = 2;
pub const alpn_set_other: usize = 3;
pub const alpn_set_none: usize = 4;
pub const alpn_sets_honest: usize = 2;
/// A server selects from a list that holds no protocol of the pool, or from none, once in these.
pub const alpn_false_one_in: u64 = 12;
/// A server issues no ticket once in these.
pub const ticket_none_one_in: u64 = 4;
/// A server never answers the handshake once in these.
pub const stall_one_in: u64 = 12;
/// The program offers a ticket it holds once in these starts, and one of the other transport or
/// with a false age once in the next.
pub const resume_one_in: u64 = 2;
pub const resume_false_one_in: u64 = 8;
/// The pool takes no ticket once in these lives.
pub const takes_none_one_in: u64 = 4;
/// The program gives no receive pool once in these lives, so the pool offers no QUIC.
pub const receive_none_one_in: u64 = 8;
/// The destination names an HTTPS record, and an alternative, once in these.
pub const record_one_in: u64 = 3;
pub const alternative_one_in: u64 = 4;
/// A TCP server names h3 in Alt-Svc once in these responses.
pub const alt_svc_one_in: u64 = 4;

/// Bytes of a datagram's space, and the spaces `send_datagram` writes into. RFC 9000 §14.1: a
/// client's Initial packet takes a datagram of 1200 bytes.
pub const datagram_len: usize = 1500;
pub const datagram_initial: usize = 1200;
pub const datagram_small: usize = 64;
pub const datagram_spaces = [_]usize{ 0, 1, datagram_small, datagram_initial, datagram_len, datagram_len, datagram_len, pool_hostile.output_len };
/// Datagrams the QUIC server wrote that the program has not passed to the pool.
pub const queue_max: usize = 24;
/// Datagrams one step of the program takes from the pool, and of the server writes, at most.
pub const datagrams_step_max: usize = 8;
/// Responses the QUIC server of one connection holds. A connection that asks for more ends the
/// life.
pub const quic_replies_max: usize = 48;
/// Bytes of a response's frames before its content, and after it.
pub const prefix_len: usize = 512;
pub const suffix_len: usize = 64;
/// Bytes of content one h3 event reads, and events one step reads at most.
pub const h3_body_len: usize = 16_384;
pub const h3_events_max: usize = 64;
/// Bytes of the server's connection ID, and of its transport parameters.
pub const id_len: usize = 8;
pub const parameters_len: usize = 1024;
/// What an honest server grants the pool (RFC 9000 §18.2), and the small grants a hostile one
/// draws from.
pub const window: u64 = 1_048_576;
pub const stream_window: u64 = 262_144;
pub const window_few_bytes: u64 = 64;
pub const window_page: u64 = 4096;
pub const window_record: u64 = 16_384;
pub const windows_small = [_]u64{ 1, window_few_bytes, window_page, window_record };
pub const streams_two: u64 = 2;
pub const streams_small = [_]u64{ 0, 1, streams_two };
pub const small_one_in: u64 = 8;
pub const idle_timeout_ms: u64 = 30_000;
pub const idle_short_ms: u64 = 50;
/// The QUIC server reads no datagram once in these connections, and writes none once in these.
pub const deaf_one_in: u64 = 12;
pub const silent_one_in: u64 = 12;
/// The program passes a datagram the server wrote out of order, twice, or not at all, once in
/// these, and the pool's datagram reaches no server once in these.
pub const datagram_fate_one_in: u64 = 12;

/// The fallback delays a life draws from (decision 117 as amended).
pub const fallback_long_ns: u64 = 250_000_000;
pub const fallback_delays_ns = [_]u64{ 0, pool_hostile.millisecond_ns, fallback_long_ns };
/// The short one of the connect, the handshake and the silence timeouts a life draws from.
pub const connect_short_ns: u64 = 5_000_000;
/// The step times of an honest seed. A QUIC endpoint acknowledges within 25 ms (RFC 9000
/// §18.2), so an honest program lets some pass.
pub const duration_honest_long_ns: u64 = 100_000;
pub const durations_honest_ns = [_]u64{ 0, pool_hostile.microsecond_ns, pool_hostile.microsecond_ns, pool_hostile.microsecond_ns, duration_honest_long_ns };
/// The longest an honest run takes, which stays under each deadline no honest seed passes.
pub const honest_run_max_ns: u64 = 500_000_000;
/// A ticket's age the program states when it states a false one, in milliseconds: past the
/// seven days RFC 9846 §4.7.1 allows a ticket.
pub const age_false_ms: u64 = 691_200_000;

comptime {
    assert(steps * durations_honest_ns[durations_honest_ns.len - 1] < honest_run_max_ns);
    assert(honest_run_max_ns < idle_timeout_ms * pool_hostile.millisecond_ns);
    assert(cipher_len > pool_hostile.wire_len);
    assert(scratch_len > record_whole);
    assert(alpn_sets_honest == alpn_set_h2_alone);
}

/// A TCP server does one harm once in these steps that draw one.
pub const harm_one_in: u64 = 3;
/// The least space in which a pool over TLS writes each record it has to send
/// (`client.constants.limits.stream_output_len_min`), and the spaces `send_stream` writes into.
pub const space_record: usize = 16_645;
pub const send_spaces = pool_hostile.send_spaces ++ [_]usize{ space_record, space_record, pool_hostile.output_len };
