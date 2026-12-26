//! The bounds colibri chose for client, which size memory or bound a loop or a queue. Ask the
//! owner before changing one (CLAUDE.md): the test at the end pins each value.
//! Decision 137 groups them, and `constants.zig` exports this file as `limits`.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const h2 = @import("h2");
const h11 = @import("h11");
const tls = @import("tls");
const tls_provider = @import("tls_provider");
const quic = @import("quic");
const h3 = @import("h3");

/// Requests one connection holds at once when a program names no count, each with its response:
/// waiting to be written, in flight, or finished and not yet reported. A request past them is
/// refused until one is reported. `Config.connection_requests` is the count a program names
/// (decision 186), and this is its default, and the default of a pool's `requests`.
pub const requests_max: u32 = 16;

/// Requests one connection holds at once at most (decision 186): `Config.connection_requests` is
/// from 1 to this. It is the request streams an h3 connection holds state for
/// (`h3.constants.limits.request_streams_max`), which is under the streams an h2 connection
/// holds, so a connection of either protocol holds a stream for each request.
pub const connection_requests_max: u16 = 100;

/// TCP connections one pool holds at most (decision 125). `Config.tcp_connections` is at least 1
/// and at most this, and it bounds each loop over a pool's TCP connections.
pub const pool_tcp_connections_max: u16 = 64;

/// Requests one pool holds at once at most (decision 125). `Config.requests` is at least 1 and
/// at most this, and it bounds each loop over a pool's table of exchanges.
pub const pool_requests_max: u16 = 1024;

/// Bytes of an h2 frame of the largest size colibri advertises, its header included (RFC 9113
/// §4.1, §4.2).
pub const frame_len_max: usize = h2.constants.protocol.frame_header_len + h2.constants.limits.frame_size_max;

/// Bytes of the protocol's stream that records opened and `receive` has not read: the longest
/// unit that is not whole yet, and space to open one more record after it. So the next record always
/// opens while a unit waits for its last bytes, as the owner ruled on 2026-10-17. A provider opens
/// a record into space for all that follows its header, and not only for its plaintext. RFC 9846
/// §5.2 bounds that space by `record_ciphertext_len_max`.
pub const plaintext_in_len: usize = partial_unit_len_max + tls_provider.constants.protocol.record_ciphertext_len_max;

/// The most bytes of a unit that is not whole yet: an h11 head or an h2 frame, whichever is
/// longer, one byte short of its limit. h11 reads a head again from its first byte until the head
/// ends (RFC 9112 §2.1), and h2 takes whole frames (RFC 9113 §4.1).
const partial_unit_len_max: usize = @max(h11.constants.limits.response_head_len_max, frame_len_max) - 1;

/// Bytes of the most the client's TLS handshake writes in one call: its largest ClientHello
/// record, which a HelloRetryRequest may ask for again, then the alert of a refused flight.
pub const flight_len_max: usize = tls.record.Client.handshake_output_len_min + tls.record.alert_record_len;

/// The flights a handshake writes at most before the caller sends: a ClientHello, a second one
/// after a HelloRetryRequest (RFC 9846 §4.2.4), and the Finished flight or an alert.
pub const flights_max: usize = 3;

/// Bytes a connection writes before `send` takes them: a request's field block cut into frames
/// and a DATA frame after it, or the TLS flight, whichever is larger.
pub const output_len: usize = @max(h2.constants.limits.send_block_len_max + frame_len_max, flight_len_max);

/// The most frames one `receive` reads past that mean nothing to the caller, such as a SETTINGS
/// acknowledgment. Each takes a frame header at least, so the plaintext a call holds bounds them.
pub const frames_per_receive_max: usize = plaintext_in_len / h2.constants.protocol.frame_header_len + 1;

/// The most records one `send` seals. chapulin seals what the output holds in one call, and a
/// provider that seals one record a call needs one pass per record the output holds.
pub const seals_per_send_max: usize = output_len / tls_provider.constants.protocol.record_header_len + 1;

/// Field lines the client adds to a request's own, beside one Trailer for each trailer field
/// (RFC 9110 §6.6.2): Host in h11 (RFC 9112 §3.2), Content-Length (RFC 9110 §8.6) or, for a
/// chunked body, Transfer-Encoding (RFC 9112 §6.1), TE and, in h11, Connection (RFC 9110
/// §10.1.4, decision 152), and Accept-Encoding (decision 101).
pub const added_fields_max: usize = 5;

/// Field lines a request may carry, the ones the client adds included.
pub const request_fields_max: usize = core.constants.limits.field_count_max;

/// Bytes of the decimal Content-Length the client writes: enough for any `usize`.
pub const content_length_digits_max: usize = 20;

/// Bytes of a request stream's frames the QUIC client keeps until the stream closes (decision
/// 79): the HEADERS frame, the longest field section h3 encodes behind a frame header, then the
/// DATA frame's header. The request's content follows them from the caller's memory.
pub const request_prefix_len_max: usize = h3.constants.limits.scratch_len + h3.constants.protocol.frame_header_len_max;

/// Bytes of the transport parameters the QUIC client sends, encoded (RFC 9000 §18): every
/// parameter RFC 9000 §18.2 defines fits.
pub const transport_parameters_len_max: usize = 1024;

/// Bytes of content h3 copies out of the receive pool in one event (decision 80).
pub const quic_read_len: usize = 16_384;

/// Events one read of h3 reports at most: one for each byte the receive pool holds, and a few
/// that consume none, such as a stream's end, for each exchange and for the connection.
pub const h3_events_per_read_max: usize = quic.constants.limits.receive_pool_len_default + @as(usize, connection_requests_max) * h3_events_per_exchange_max + 1;
const h3_events_per_exchange_max: usize = 4;

/// Times an exchange moves to another connection after one that takes no new exchange refused it
/// unprocessed (RFC 9113 §8.7, RFC 9114 §4.1.1), or closed before any of the response to an
/// idempotent request arrived (RFC 9110 §9.2.2, decision 124): once in all, so a second refusal or
/// close is the caller's to judge.
pub const moves_max: u8 = 1;

/// Bytes of content an h11 connection reads and drops of a response the caller no longer reads
/// (decision 146): Go 1.27's bound. When more is left, the connection fails instead, since a new
/// connection costs less than the bytes left.
pub const drop_len_max: u64 = 256 * 1024;

/// Events the pool reads from its connections in one call at most: each connection's version,
/// ticket, draining and close, and one `finished` event for each exchange it may hold.
pub const pool_events_per_poll_max: usize = transports_count * (@as(usize, connection_requests_max) + connection_events_max);
const transports_count: usize = 2;
const connection_events_max: usize = 4;

/// Bytes of the largest TLS record: its header and the most ciphertext RFC 9846 §5.2 lets a record
/// carry. A peer may send one, and a provider may write one.
const record_len_max: usize = tls_provider.constants.protocol.record_header_len + tls_provider.constants.protocol.record_ciphertext_len_max;

/// Bytes a program holds of what the TCP socket read, from the first byte `receive` did not take
/// (decision 124). With this many, the bytes hold a whole unit, and `receive` takes some of them
/// while `send_stream` has written what the connection has to send.
/// Each protocol takes some units whole, and this is the largest of them:
/// - h11 reads a head again from its first byte until the head ends (RFC 9112 §2.1), so it needs
///   the whole head, at most `h11.constants.limits.response_head_len_max` bytes. A trailer section and a
///   chunk-size line are shorter.
/// - h2 takes whole frames (RFC 9113 §4.1), at most `frame_len_max` bytes with the frame size
///   colibri advertises (RFC 9113 §4.2).
/// - Over TLS, the connection opens whole records, at most `record_len_max` bytes each (RFC 9846
///   §5.2). It holds an h11 head or an h2 frame that is not whole yet beside space for one more
///   record (`plaintext_in_len`), so a whole record always opens.
pub const stream_input_len_min: usize = @max(h11.constants.limits.response_head_len_max, @max(frame_len_max, record_len_max));

/// The least `output` with which `send_stream` writes some of what the TCP connection has to send,
/// when it has bytes to send (decision 124). In cleartext, one byte is enough: `send_stream` copies
/// any part of what h11 and h2 wrote. Over TLS, a provider writes whole records: the records that
/// hold the protocol's bytes, an alert, and the answer to a KeyUpdate. A provider never refuses an
/// output of `tls_provider.constants.protocol.record_write_len_min` bytes, which holds the largest
/// record (RFC 9846 §5.2). It may refuse a shorter output. chapulin seals a shorter record into a
/// shorter output, but the client keeps to what every provider promises.
pub const stream_output_len_min: usize = record_len_max;

/// The events of one transport in a run of `receive` calls that take no byte, at most: its `open`
/// and its `close`, its connection's `connected` and `ticket`, and over TCP one `send`, which
/// waits for the program's `send_stream`. A connection's `draining` and `closed` go to the pool
/// alone. `ConnectionPool.receive_events_without_input_max` counts it for each transport (decision 124 as
/// amended by decision 125).
pub const transport_events_max: usize = 5;

/// The events of one exchange in a run of `receive` calls that take no byte, at most: a streamed
/// exchange's `headers`, `body` and `body_taken`, and its `finished` (decision 153 ruling 7).
/// `ConnectionPool.receive_events_without_input_max` counts it for each exchange. A call of the
/// program ends the run: after a `release_body`, over TLS and h3, the next piece may come with no
/// byte, and a new run starts.
pub const exchange_events_max: usize = 4;

comptime {
    // A unit that waits for its last bytes never stops the next record from opening: an h11 head
    // (RFC 9112 §2.1) or an h2 frame (RFC 9113 §4.1), each one byte short of its limit, then space
    // for the most that follows a record's header (RFC 9846 §5.2).
    assert(plaintext_in_len >= h11.constants.limits.response_head_len_max - 1 + tls_provider.constants.protocol.record_ciphertext_len_max);
    assert(plaintext_in_len >= frame_len_max - 1 + tls_provider.constants.protocol.record_ciphertext_len_max);
    // The output holds every flight a handshake writes before a send, and a whole field block
    // with a frame after it.
    assert(output_len >= flights_max * flight_len_max);
    assert(output_len >= h2.constants.limits.send_block_len_max + frame_len_max);
    // The client adds its lines to at least one of the caller's.
    assert(request_fields_max > added_fields_max);
    // h11 queues every exchange the connection holds, or the rest wait for space (RFC 9112 §9.3.2).
    assert(requests_max > 0 and h11.constants.limits.pipeline_depth_max > 0);
    // `std.math.maxInt(usize)` has at most this many decimal digits.
    assert(std.fmt.count("{d}", .{std.math.maxInt(usize)}) <= content_length_digits_max);
    // The program holds each unit a TCP connection takes whole: an h11 head, trailer section or
    // chunk-size line, an h2 frame, and a TLS record.
    assert(stream_input_len_min >= h11.constants.limits.response_head_len_max);
    assert(stream_input_len_min >= h11.constants.limits.trailer_len_max);
    assert(stream_input_len_min > h11.constants.limits.chunk_line_len_max);
    assert(stream_input_len_min >= frame_len_max);
    assert(stream_input_len_min >= record_len_max);
    // An output a provider never refuses for its length holds an alert too.
    assert(stream_output_len_min >= tls_provider.constants.protocol.record_write_len_min);
    assert(stream_output_len_min >= tls.record.alert_record_len);
    // A pool of the default size holds the exchanges of one connection.
    assert(requests_max <= pool_requests_max);
    // Decision 186: a connection holds its default count, each of its requests has a stream of h2
    // (RFC 9113 §5.1.2) and of h3 (RFC 9114 §6.1), and a pool may hold the most of one connection.
    assert(requests_max <= connection_requests_max and connection_requests_max <= pool_requests_max);
    assert(connection_requests_max <= h2.constants.limits.concurrent_streams_max);
    assert(connection_requests_max <= h3.constants.limits.request_streams_max);
    assert(pool_tcp_connections_max > 0);
}

test "decision 137: each limit holds the value the owner ruled" {
    // A failure here is a changed limit, which the owner rules on before this test changes.
    const expectEqual = @import("std").testing.expectEqual;
    try expectEqual(16, requests_max);
    try expectEqual(100, connection_requests_max);
    try expectEqual(64, pool_tcp_connections_max);
    try expectEqual(1024, pool_requests_max);
    try expectEqual(16393, frame_len_max);
    try expectEqual(49407, plaintext_in_len);
    try expectEqual(2445, flight_len_max);
    try expectEqual(3, flights_max);
    try expectEqual(49161, output_len);
    try expectEqual(5490, frames_per_receive_max);
    try expectEqual(9833, seals_per_send_max);
    try expectEqual(5, added_fields_max);
    try expectEqual(128, request_fields_max);
    try expectEqual(20, content_length_digits_max);
    try expectEqual(16436, request_prefix_len_max);
    try expectEqual(1024, transport_parameters_len_max);
    try expectEqual(16384, quic_read_len);
    try expectEqual(1048977, h3_events_per_read_max);
    try expectEqual(1, moves_max);
    try expectEqual(262144, drop_len_max);
    try expectEqual(208, pool_events_per_poll_max);
    try expectEqual(32768, stream_input_len_min);
    try expectEqual(16645, stream_output_len_min);
    try expectEqual(5, transport_events_max);
    try expectEqual(4, exchange_events_max);
}
