//! The bounds `colibri` chose (decision 137), which size the memory a `Server` holds. Ask the
//! owner before changing one (CLAUDE.md).
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const tls = @import("tls");
const server = @import("server");

/// The longest PEM text of a server's certificate chain (RFC 7468 §2): an ML-DSA-87 chain's two
/// certificates, about 7,500 bytes of DER each, as base64.
pub const chain_pem_len_max: usize = 24 * 1024;
/// The DER space that holds any chain text of `chain_pem_len_max` bytes: base64 carries three
/// bytes in four characters (RFC 4648 §4).
pub const chain_der_len_max: usize = chain_pem_len_max / 4 * 3;
/// The certificates of a chain, as many as `tls` reads.
pub const chain_certificates_max: usize = tls.constants.limits.certificate_chain_len_max;

/// The bytes a TCP socket reads and holds unread: whatever a connection holds before it consumes
/// a whole record, frame or head (`server.constants.limits.plaintext_in_len`).
pub const socket_input_len: usize = server.constants.limits.plaintext_in_len;
/// The bytes a TCP socket holds to send: what a connection writes before `send` takes it. While a
/// send is in flight, the connection writes after the bytes it sends, and it waits for the send
/// once the output is full (design §8 step 60).
pub const socket_output_len: usize = server.constants.limits.output_len;
/// The connections the kernel holds for `accept` before the server takes them.
pub const listen_backlog: u31 = 1024;
/// The longest a tick waits, so a `shutdown` from another thread takes effect within it.
pub const stop_wait_ns_max: u64 = 50_000_000;
/// The datagrams the UDP socket receives into at once: the buffers of the loop's group.
pub const udp_receive_buffers: u16 = 16;
/// Each receive buffer's bytes: a datagram the kernel coalesced from one peer on Linux (UDP_GRO),
/// up to 64 KiB, and on macOS, which coalesces none, one QUIC datagram of the largest size colibri
/// sends and takes (RFC 9000 §14).
pub const udp_receive_buffer_len: u32 = if (builtin.os.tag == .linux) 66 * 1024 else 2048;
/// The bytes one segmented send holds: the largest UDP payload over IPv4 (RFC 768, RFC 791).
pub const udp_segmented_bytes_max: usize = 65_507;
/// The datagrams one segmented send holds, which Linux bounds (UDP_MAX_SEGMENTS).
pub const udp_segments_max: usize = 64;
/// The batches the server fills each turn, one for each peer and codepoint, each one send.
pub const udp_batches: usize = 16;
/// The longest datagram the engine writes in one `send_datagram`: a 1,500-byte path's payload,
/// as the test-only UDP server's `quic_datagram_len_max`.
pub const udp_datagram_len_max: usize = 1500;
/// Events one pass of a step reads at most, and passes one step makes. A step that reaches the
/// bound leaves its entry pending, so the loop comes back to it with no wait.
pub const events_per_step_max: usize = 1024;
/// The sockets that one turn of an `.attached` object steps at most (decision 205). The other parts of
/// the program wait for the turn's end, so the turn leaves the rest to the next one.
pub const sockets_per_turn_max: usize = 32;
/// The events of its engine or its pool that each half of a turn of an `.attached` object handles at most:
/// the read before the sockets' steps, and the steps (decision 205). An event may run a route or a
/// handler of the program, and one answer of a database can wake every request that waits. A step of
/// a small request takes two or three events, so 32 sockets with one each fit.
pub const events_per_half_turn_max: usize = 96;
/// The datagrams that one turn of an `.attached` object takes at most (decision 205). colibri opens each
/// one, which costs about as much as a small step of a TCP socket.
pub const datagrams_per_turn_max: usize = 32;
/// The binds a server on port 0 tries at most. The system chooses a free TCP port, and another
/// program may hold UDP on that number, so the server asks for another port (decision 150).
pub const bind_tries_max: u32 = 16;
/// The bytes of the spans that ended and wait for a trace exporter (decision 203). A span of a
/// request takes about 250, so the default holds some 4,000 of them. More of them drop, and the
/// exporter counts them.
pub const trace_ring_bytes_default: usize = 1024 * 1024;
/// The body of one request of a trace exporter.
pub const trace_batch_bytes_default: usize = 256 * 1024;
/// What a trace exporter says of its service in each request.
pub const trace_resource_bytes_max: usize = 512;
/// The body of the collector's answer. An answer that fits keeps the connection open for the next
/// request. The exporter reads none of it.
pub const trace_answer_bytes_max: usize = 1024;
/// How long a span waits at most until the exporter looks for it.
pub const trace_interval_ns: u64 = 1_000_000_000;
/// How long the collector can take for one request.
pub const trace_timeout_ns: u64 = 10_000_000_000;
/// How many times the exporter sends a request whose answer lets it try again, once in each
/// interval. A collector can start again in that time, and the ring holds the new spans.
pub const trace_attempts_max: u32 = 5;

comptime {
    assert(udp_datagram_len_max <= udp_receive_buffer_len and udp_datagram_len_max <= udp_segmented_bytes_max);
    assert(socket_input_len > 0 and socket_output_len >= server.constants.limits.output_len);
    assert(listen_backlog > 0 and events_per_step_max > 0 and stop_wait_ns_max > 0);
    assert(chain_der_len_max > 0 and chain_der_len_max < chain_pem_len_max);
    assert(chain_certificates_max > 0);
    assert(sockets_per_turn_max > 0 and events_per_half_turn_max > 0 and datagrams_per_turn_max > 0);
    assert(bind_tries_max > 1);
    assert(trace_attempts_max > 1 and trace_interval_ns > 0 and trace_timeout_ns > trace_interval_ns);
}

test "decision 137: the limits of colibri" {
    try std.testing.expectEqual(24 * 1024, chain_pem_len_max);
    try std.testing.expectEqual(18 * 1024, chain_der_len_max);
    try std.testing.expectEqual(16, chain_certificates_max);
    try std.testing.expectEqual(1024, listen_backlog);
    try std.testing.expectEqual(1024, events_per_step_max);
    try std.testing.expectEqual(32, sockets_per_turn_max);
    try std.testing.expectEqual(96, events_per_half_turn_max);
    try std.testing.expectEqual(32, datagrams_per_turn_max);
    try std.testing.expectEqual(50_000_000, stop_wait_ns_max);
    try std.testing.expectEqual(16, udp_receive_buffers);
    try std.testing.expectEqual(65_507, udp_segmented_bytes_max);
    try std.testing.expectEqual(64, udp_segments_max);
    try std.testing.expectEqual(16, udp_batches);
    try std.testing.expectEqual(1500, udp_datagram_len_max);
    try std.testing.expectEqual(16, bind_tries_max);
    try std.testing.expectEqual(1_048_576, trace_ring_bytes_default);
    try std.testing.expectEqual(262_144, trace_batch_bytes_default);
    try std.testing.expectEqual(512, trace_resource_bytes_max);
    try std.testing.expectEqual(1024, trace_answer_bytes_max);
    try std.testing.expectEqual(1_000_000_000, trace_interval_ns);
    try std.testing.expectEqual(10_000_000_000, trace_timeout_ns);
    try std.testing.expectEqual(5, trace_attempts_max);
}
