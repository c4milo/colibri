//! The tests of the engine's TCP slots (`engine_state_tcp.zig`, decision 119): a connection the
//! program accepted speaks h11 or h2, in cleartext as its first bytes choose and over TLS as ALPN
//! does, every request ends once before its connection's `ended`, and a handle of a connection
//! that ended names nothing.
const std = @import("std");
const h2 = @import("h2");
const quic = @import("quic");
const tls = @import("tls");
const http = @import("http");
const event = @import("../event.zig");
const server_constants = @import("../constants.zig");
const support = @import("engine_tcp_test_support.zig");
const tcp_support = @import("../connection/connection_test_support.zig");
const h2_support = @import("../connection/connection_h2_test_support.zig");

const testing = std.testing;
const engine = &support.engine;

const ok: http.Status = .ok;
const get_h11 = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";

test "RFC 9112 §9.6: an h11 request in cleartext is answered, sent, done, closed, and ended" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    try testing.expectEqual(0, support.give(handle, get_h11));
    const request = support.nth(.request, 0).?;
    try testing.expectEqual(handle, request.connection);
    try engine.respond(support.id_of(handle, request.number), .{ .status = ok, .end = true });
    support.collect();
    try testing.expect(std.mem.startsWith(u8, support.sent_of(handle.slot), "HTTP/1.1 200"));
    // The response's bytes go out before the engine reads the connection again, then the
    // request ends, and INV-30: then the connection closes and ends.
    const done = support.index_of(.done).?;
    try testing.expect(support.index_of(.send).? < done);
    try testing.expect(done < support.index_of(.close).?);
    try testing.expect(support.index_of(.close).? < support.index_of(.ended).?);
    try testing.expect(!support.nth(.ended, 0).?.failed);
}

test "decision 119 as amended: an h11 head in cleartext that two reads carry is read once whole" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    // The engine polls the slot with no bytes between the program's two passes.
    const first = get_h11[0.."GET / HT".len];
    try testing.expectEqual(first.len, support.give(handle, first));
    try testing.expectEqual(null, support.nth(.request, 0));
    try testing.expectEqual(0, support.give(handle, get_h11));
    try testing.expectEqual(handle, support.nth(.request, 0).?.connection);
}

test "RFC 9113 §3.3: an h2 preface in cleartext chooses h2, and a request on stream 1 is answered" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, h2_support.client_preface);
    _ = support.give(handle, try h2_support.request_frame(1, "/", true));
    const request = support.nth(.request, 0).?;
    try testing.expectEqual(1, request.number);
    try engine.respond(support.id_of(handle, 1), .{ .status = ok, .end = true });
    support.collect();
    // RFC 9113 §3.4: the server's preface, a SETTINGS frame, goes first, then the response.
    try testing.expectEqual(h2.constants.protocol.frame_type_settings, support.sent_of(handle.slot)[h2_support.type_index]);
    try testing.expectEqual(1, support.nth(.done, 0).?.number);
    try testing.expectEqual(null, support.nth(.close, 0));
}

/// The increment of the first WINDOW_UPDATE on `stream_id` among the frames of `sent`, after the
/// client's preface is gone, or null for none.
fn increment_on(sent: []const u8, stream_id: u32) !?u32 {
    var reader = h2.core.Reader.init(sent);
    // Bounded: each frame takes its header of nine bytes at least.
    for (0..sent.len / h2.constants.protocol.frame_header_len + 1) |_| {
        const header = h2.frame.read_header(&reader) catch return null;
        const payload = try reader.take(header.length);
        if (header.type != .window_update or header.stream_id != stream_id) continue;
        // RFC 9113 §6.9: the increment is 31 bits after one reserved bit.
        return std.mem.readInt(u32, payload[0..h2.constants.protocol.window_update_len], .big) & h2.constants.protocol.window_max;
    }
    return null;
}

test "decision 179 as amended: expect_body widens an h2 stream's window, and the engine sends it" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, h2_support.client_preface);
    _ = support.give(handle, try h2_support.request_frame(1, "/", false));
    const taken: u64 = 1 << 20;
    engine.expect_body(support.id_of(handle, 1), taken);
    support.collect();
    const increment = (try increment_on(support.sent_of(handle.slot), 1)).?;
    try testing.expectEqual(taken - h2.constants.policy.window_initial, increment);
    // An id that names no request changes nothing.
    engine.expect_body(support.id_of(handle, 3), taken);
}

test "RFC 7301 §3.2: over TLS, ALPN chooses h2 by default, h11 with h2 turned off, and SNI is read" {
    for ([_]bool{ true, false }) |with_h2| {
        try support.start(support.identity(), .{ .h2 = with_h2 });
        const handle = engine.accept(.{}, support.now_ns).?;
        try support.start_client(&tcp_support.protocols_both);
        try testing.expect(try support.handshake(handle));
        const chosen = engine.tcp[handle.slot].protocol().?;
        const expected: @TypeOf(chosen) = if (with_h2) .h2 else .h11;
        try testing.expectEqual(expected, chosen);
        try testing.expectEqualStrings("localhost", engine.server_name(handle).?);
    }
}

test "RFC 9113 §3.3, decision 117: a TLS client that selects no protocol is refused with h11 off" {
    try support.start(support.identity(), .{ .h11 = false });
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&.{});
    _ = try support.handshake(handle);
    support.collect();
    // No request is read, and the connection closes, failed.
    try testing.expectEqual(null, support.nth(.request, 0));
    try testing.expect(support.index_of(.close).? < support.index_of(.ended).?);
    try testing.expect(support.nth(.ended, 0).?.failed);
}

test "decision 119: one engine holds a cleartext slot and a TLS slot, each read as it is" {
    try support.start(support.identity(), .{});
    const cleartext = engine.accept(.{ .tls = false }, support.now_ns).?;
    const secure = engine.accept(.{}, support.now_ns).?;
    try testing.expect(cleartext.slot != secure.slot);
    _ = support.give(cleartext, get_h11);
    try testing.expectEqual(cleartext, support.nth(.request, 0).?.connection);
    try testing.expectEqual(null, engine.server_name(cleartext));
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(secure));
    try testing.expectEqualStrings("localhost", engine.server_name(secure).?);
}

test "decision 110: a read with no octets at a later instant asks the connection again" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    // Half a head: the connection reads nothing of it at this instant, so a read with no bytes
    // at this instant is not made.
    const half = get_h11[0.."GET / HT".len];
    try testing.expectEqual(half.len, support.give(handle, half));
    try testing.expectEqual(@as(?u64, support.now_ns), engine.state.empty_read_ns[handle.slot]);
    // The head deadline passes, and the program passes no bytes and calls no `on_instant`. The
    // read at the new instant fires the deadline, and the connection answers 408.
    support.instant_ns = support.now_ns + server_constants.policy.head_timeout_ns;
    _ = support.give(handle, "");
    try testing.expect(std.mem.startsWith(u8, support.sent_of(handle.slot), "HTTP/1.1 408"));
}

test "decision 110: a read with no octets at the instant a linger passes reports close" {
    try support.start(null, .{});
    support.flushing = false;
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, get_h11[0.."GET / HT".len]);
    support.instant_ns = support.now_ns + server_constants.policy.head_timeout_ns;
    _ = support.give(handle, "");
    try testing.expect(support.nth(.send, 0) != null);
    // The program's socket takes 4 bytes of the 408, so the rest waits in the output, and the
    // linger starts.
    var small: [4]u8 = undefined;
    try testing.expectEqual(small.len, engine.send_stream(handle, &small, support.instant_ns));
    support.collect();
    try testing.expectEqual(null, support.nth(.close, 0));
    // Design §8 step 57: the linger passes, and the program reads with no bytes and calls no
    // `on_instant`. The read ends the linger, so the engine reports `close`.
    support.instant_ns += server_constants.policy.close_linger_ns;
    _ = support.give(handle, "");
    try testing.expect(support.nth(.close, 0) != null);
}

test "decision 119: the handle of a connection that ended names nothing once its slot is reused" {
    try support.start(null, .{});
    const first = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(first, get_h11);
    const id = support.id_of(first, support.nth(.request, 0).?.number);
    engine.transport_closed(first);
    support.collect();
    try testing.expectEqual(first, support.nth(.ended, 0).?.connection);
    // Both slots are free, and the next connection takes the one the first held.
    _ = engine.accept(.{ .tls = false }, support.now_ns).?;
    const second = engine.accept(.{ .tls = false }, support.now_ns).?;
    try testing.expect(second.slot == first.slot or second.generation != first.generation);
    const before = support.seen_len;
    try testing.expectEqual(0, support.give(first, get_h11));
    try testing.expectEqual(before, support.seen_len);
    var output: [16]u8 = undefined;
    try testing.expectEqual(0, engine.send_stream(first, &output, support.now_ns));
    try testing.expectError(error.RequestUnknown, engine.respond(id, .{ .status = ok, .end = true }));
    try testing.expectError(error.ConnectionUnknown, engine.set_timeouts(first, .{}));
    try testing.expectEqual(null, engine.server_name(first));
    engine.transport_closed(first);
}

test "decision 119: accept starts nothing with every TCP slot held, after shutdown, or with no TCP version" {
    try support.start(null, .{});
    for (0..support.tcp_slots) |_| _ = engine.accept(.{ .tls = false }, support.now_ns).?;
    try testing.expectEqual(null, engine.accept(.{ .tls = false }, support.now_ns));
    try support.start(null, .{});
    engine.shutdown(support.now_ns);
    try testing.expectEqual(null, engine.accept(.{ .tls = false }, support.now_ns));
    // RFC 9114 §3.1: h3 alone leaves a TCP connection nothing to speak, and with no identity the
    // QUIC slot serves nothing either.
    try testing.expectError(error.NoVersion, support.start(null, .{ .h11 = false, .h2 = false }));
}

test "decision 119: TCP slots have no datagram to send, and an engine that serves no QUIC drops datagrams" {
    try support.start(null, .{});
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    _ = support.give(handle, get_h11);
    var output: [@import("quic").constants.protocol.datagram_len_max]u8 = undefined;
    try testing.expectEqual(null, engine.send_datagram(&output, support.now_ns));
    // With no identity the QUIC slot serves nothing: a datagram is consumed, and starts nothing.
    var datagram: [@import("quic").constants.protocol.datagram_len_min]u8 = @splat(0xc0);
    const from = @import("quic").PeerAddress.init(&.{ 127, 0, 0, 1 }, 50_000);
    var received: event.ReceiveResult = undefined;
    engine.receive(.{ .datagram = .{ .bytes = &datagram, .from = from } }, support.now_ns, &received);
    try testing.expectEqual(datagram.len, received.consumed);
    try testing.expectEqual(null, engine.send_datagram(&output, support.now_ns));
    try testing.expect(!engine.live[support.tcp_slots]);
}

test "decision 119: a TCP connection borrows the engine's h11 decoders, its Alt-Svc and its codings" {
    try support.start(support.identity(), .{});
    support.config.decoded = &decoded_storage;
    support.config.h3_alternative = .{ .port = 443 };
    try support.engine.init(&support.config, .{ .unix_seconds = tcp_support.now_seconds, .monotonic_ns = support.now_ns });
    for ([_]*const @TypeOf(engine.tcp_configs.cleartext){ &engine.tcp_configs.cleartext, &engine.tcp_configs.secure }) |borrowed| {
        try testing.expectEqual(decoded_storage.len, borrowed.decoded.len);
        try testing.expectEqual(443, borrowed.h3_alternative.?.port);
        try testing.expectEqual(support.config.protocols, borrowed.protocols);
    }
    try testing.expect(engine.tcp_configs.secure.tls != null and engine.tcp_configs.cleartext.tls == null);
}

var decoded_storage: [decoded_len]u8 = undefined;
const decoded_len: usize = 16;

test "RFC 9846 §6.1: over TLS, h11's close sends the close_notify before the engine's close" {
    try support.start(support.identity(), .{ .h2 = false });
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(handle));
    _ = try support.give_sealed(handle, get_h11);
    try engine.respond(support.id_of(handle, support.nth(.request, 0).?.number), .{ .status = ok, .end = true });
    support.collect();
    try testing.expect(support.nth(.close, 0) != null);
    _ = try support.open_sent(handle.slot);
    try testing.expect(support.client_saw_alert);
}

test "RFC 9846 §5.2: a forged record over TLS sends the alert once, closes, and fails" {
    try support.start(support.identity(), .{});
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(handle));
    const sends_before = count(.send);
    _ = support.give(handle, forged_record);
    support.collect();
    try testing.expectEqual(sends_before + 1, count(.send));
    try testing.expect(support.index_of(.close).? < support.index_of(.ended).?);
    try testing.expect(support.nth(.ended, 0).?.failed);
}

fn count(kind: support.Kind) usize {
    var n: usize = 0;
    while (support.nth(kind, n) != null) n += 1;
    return n;
}

test "RFC 9846 §6.1: a TLS connection shut down with no request sends its close_notify, and closes" {
    try support.start(support.identity(), .{ .h2 = false });
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(handle));
    support.collect();
    engine.shutdown(support.now_ns);
    support.collect();
    try testing.expect(support.nth(.close, 0) != null);
    _ = try support.open_sent(handle.slot);
    try testing.expect(support.client_saw_alert);
}

/// h2's client preface with an empty SETTINGS frame, and a second empty SETTINGS frame, which a
/// receiver must acknowledge (RFC 9113 §3.4, §6.5.3). Test-only.
const settings_frame = "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
const h2_preface = h2.constants.protocol.client_preface ++ settings_frame;

test "RFC 9846 §6.1: a frame that arrives after a shutdown's close_notify is dropped, and the connection ends in order" {
    try support.start(support.identity(), .{});
    const handle = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_h2);
    try testing.expect(try support.handshake(handle));
    try testing.expectEqual(0, try support.give_sealed(handle, h2_preface));
    // The socket's send seals the GOAWAY and the close_notify, and takes one byte of them. The
    // engine reports no `close` while the others wait, so it reads a frame that the peer sent
    // before it read either.
    support.flushing = false;
    engine.shutdown(support.now_ns);
    const slot = handle.slot;
    support.sent_len[slot] += engine.send_stream(handle, support.sent[slot][support.sent_len[slot]..][0..1], support.now_ns);
    try testing.expect(engine.tcp[slot].close_sent);
    try testing.expectEqual(0, try support.give_sealed(handle, settings_frame));
    support.flush(handle);
    support.collect();
    try testing.expect(support.index_of(.close).? < support.index_of(.ended).?);
    // The acknowledgment had no key to seal it, and its seal would have failed the record layer.
    try testing.expect(!support.nth(.ended, 0).?.failed);
    _ = try support.open_sent(handle.slot);
    try testing.expect(support.client_saw_alert);
}

/// An application_data header over bytes no key sealed (RFC 9846 §5.2). Test-only.
const forged_record = "\x17\x03\x03\x00" ++ [_]u8{forged_len} ++ "\x00" ** forged_len;
const forged_len: u8 = 32;

/// Passes `octets` as what the socket of `handle` read, then reads the engine's events,
/// answering each `send` as a program does, until it reports a `close`. Returns whether it did,
/// with no call made after the `close`. Test-only.
fn close_follows(handle: @import("../event.zig").ConnectionHandle, octets: []u8) bool {
    var input: @import("engine.zig").Input = .{ .stream = .{ .connection = handle, .bytes = octets } };
    // Bounded: the fixture's log holds as many events.
    for (0..support.seen_max) |_| {
        var received_2: event.ReceiveResult = undefined;
        engine.receive(input, support.now_ns, &received_2);
        const reported = received_2.event;
        const first = input == .stream;
        input = .none;
        switch (reported orelse if (first) continue else return false) {
            .send => |send_handle| support.flush(send_handle),
            .close => return true,
            else => {},
        }
    }
    return false;
}

test "RFC 9846 §6: a TLS slot's session is wiped at the engine's close, and at the program's" {
    // The engine closes: a record that does not authenticate fails the record layer, which
    // sends its alert and no close_notify. The program hears `close` and makes no call before it
    // closes the socket, so the engine has wiped the session by then.
    try support.start(support.identity(), .{ .h2 = false });
    const closed = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(closed));
    try testing.expectEqual(.connected, engine.tcp[closed.slot].tls_session.?.server.session.state());
    var forged = forged_record.*;
    try testing.expect(close_follows(closed, &forged));
    try testing.expectEqual(.closed, engine.tcp[closed.slot].tls_session.?.server.session.state());
    // The program closes: the peer left first, and `transport_closed` wipes with no `close`.
    try support.start(support.identity(), .{ .h2 = false });
    const left = engine.accept(.{}, support.now_ns).?;
    try support.start_client(&tcp_support.protocols_both);
    try testing.expect(try support.handshake(left));
    try testing.expectEqual(.connected, engine.tcp[left.slot].tls_session.?.server.session.state());
    engine.transport_closed(left);
    try testing.expectEqual(.closed, engine.tcp[left.slot].tls_session.?.server.session.state());
    support.collect();
    try testing.expectEqual(null, support.nth(.close, 0));
    try testing.expectEqual(left, support.nth(.ended, 0).?.connection);
}

/// The deployment's Retry token key (decision 55). Test-only.
const retry_key: [tls.quic.token_key_len]u8 = @splat(retry_key_octet);
const retry_key_octet: u8 = 0x2e;
const retry_lifetime_seconds: u64 = 10;
threadlocal var retry: tls.quic.Retry align(@alignOf(tls.quic.Retry)) = undefined;
/// A client's first Initial, padded to RFC 9000 §14.1's 1,200 bytes, with a payload no key opens.
threadlocal var initial: [quic.constants.protocol.datagram_len_max]u8 = undefined;
const initial_id: [server_constants.policy.quic_id_len]u8 = @splat(initial_id_octet);
const initial_id_octet: u8 = 0x5a;
const other_id: [server_constants.policy.quic_id_len]u8 = @splat(other_id_octet);
const other_id_octet: u8 = 0x5b;
const client_port: u16 = 4433;
const loopback = [_]u8{ loopback_first, 0, 0, 1 };
const loopback_first: u8 = 127;

/// Gives the engine a client's first Initial for `id`, and returns whether it answers with a
/// Retry. Test-only.
fn answers_with_retry(id: *const [server_constants.policy.quic_id_len]u8) !bool {
    var writer = quic.core.Writer.init(&initial);
    try quic.packet.header_write.write_long(&writer, .{
        .version = .v1,
        .type = .initial,
        .dcid = id,
        .scid = id,
        .packet_number = try quic.packet.number.encode(0, null),
        .protected_payload_len = quic.constants.protocol.datagram_len_min,
    });
    const len = writer.written().len + quic.constants.protocol.datagram_len_min;
    @memset(initial[writer.written().len..len], 0);
    const from = quic.PeerAddress.init(&loopback, client_port);
    var received_result: event.ReceiveResult = undefined;
    engine.receive(.{ .datagram = .{ .bytes = initial[0..len], .from = from } }, support.now_ns, &received_result);
    var output: [quic.constants.protocol.datagram_len_max]u8 = undefined;
    const sent = engine.state.connections.replies.take(&output) orelse return false;
    return (try quic.packet.header.read(sent.bytes, server_constants.policy.quic_id_len)) == .retry;
}

test "decision 110 as amended: retry_from_percent is a share of the QUIC slots alone, not of the TCP ones" {
    try support.start(support.identity(), .{});
    retry = .{ .key = &retry_key, .lifetime_seconds = retry_lifetime_seconds };
    support.config.retry = &retry;
    support.config.retry_from_percent = 50;
    try engine.init(&support.config, .{ .unix_seconds = tcp_support.now_seconds, .monotonic_ns = support.now_ns });
    for (0..support.tcp_slots) |_| _ = engine.accept(.{ .tls = false }, support.now_ns).?;
    // Both TCP slots hold a connection and the one QUIC slot holds none, so no Retry is due,
    // and the Initial takes the QUIC slot.
    try testing.expect(!try answers_with_retry(&initial_id));
    // One QUIC slot of one holds a connection, which reaches 50 percent of the QUIC slots and not
    // of all three.
    try testing.expect(try answers_with_retry(&other_id));
}

/// The span of the first-request deadline that `init` takes, and the one the program writes into
/// its own `Config` after `init`. Test-only.
const first_request_at_init_ns: u64 = server_constants.policy.head_timeout_ns;
const first_request_after_ns: u64 = server_constants.policy.idle_timeout_ns;

test "decision 158 ruling 2: the engine serves as the Config of init said, after the program changes it" {
    try support.start(null, .{});
    support.config.timeouts.first_request_ns = first_request_at_init_ns;
    try engine.init(&support.config, .{ .unix_seconds = 0, .monotonic_ns = support.now_ns });
    // The program changes its own `Config` once `init` returned: other deadlines, and no
    // protocol at all. The engine reads its copy.
    support.config.timeouts.first_request_ns = first_request_after_ns;
    support.config.protocols = .{ .h11 = false, .h2 = false, .h3 = false };
    const handle = engine.accept(.{ .tls = false }, support.now_ns).?;
    try testing.expectEqual(@as(?u64, support.now_ns + first_request_at_init_ns), engine.deadline_ns());
    _ = support.give(handle, get_h11);
    try testing.expectEqual(support.Kind.request, support.seen[0].kind);
}
