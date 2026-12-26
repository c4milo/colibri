//! What the tests of the engine's TCP slots share (`engine_state_tcp.zig`, decision 119): an
//! engine with two TCP slots and one QUIC slot, the events it reported, and what each TCP
//! connection sent, which a program writes to its socket. The fixture answers each `send` with
//! `send_stream` and notes each `close`, as a program's loop does. Over TLS, `connection_test_support`'s
//! client runs the handshake and seals the requests. Test-only.
const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");
const tls_provider = @import("tls_provider");
const event = @import("../event.zig");
const engine_module = @import("engine.zig");
const protocols_module = @import("../protocols.zig");
const support = @import("../connection/connection_test_support.zig");

const Event = event.Event;
const ConnectionHandle = event.ConnectionHandle;

/// Two TCP slots and one QUIC slot. Test-only.
pub const TcpEngine = engine_module.Engine(.{ .tcp_connections = tcp_slots, .quic_connections = 1 });
pub const tcp_slots: usize = 2;
pub var engine: TcpEngine align(@alignOf(TcpEngine)) = undefined;
pub var config: engine_module.Config align(@alignOf(engine_module.Config)) = undefined;
/// A TLS session for each TCP slot (decision 167).
pub var tls_buffer: [engine_module.Config.tls_buffer_len(tcp_slots)]u8 = undefined;

/// The kind of what the engine reported. A request's `finished` counts as `done` when its
/// response was sent and as `cancelled` when it was not, so a test reads the two apart.
pub const Kind = enum { request, body, trailers, cancelled, done, writable, timer, wake, send, half_close, close, ended, closed };

fn kind_of(reported: Event) Kind {
    return switch (reported) {
        .finished => |finished| switch (finished.result) {
            .sent => .done,
            .cancelled => .cancelled,
        },
        inline else => |_, tag| @field(Kind, @tagName(tag)),
    };
}

/// What the engine reported, oldest first.
pub const Seen = struct {
    kind: Kind,
    connection: ConnectionHandle = .{ .slot = 0, .generation = 0 },
    number: u64 = 0,
    user_data: usize = 0,
    end: bool = false,
    reason: ?event.CancelReason = null,
    failed: bool = false,
};
pub const seen_max: usize = 256;
pub var seen: [seen_max]Seen align(@alignOf(Seen)) = undefined;
pub var seen_len: usize = 0;

/// What each TCP slot's connection sent, and how much of it the TLS client has read.
pub var sent: [tcp_slots][sent_len_max]u8 = undefined;
pub var sent_len: [tcp_slots]usize = @splat(0);
pub var client_read: [tcp_slots]usize = @splat(0);
const sent_len_max: usize = 262_144;
/// Whether the engine reported each slot's `close`.
pub var closed: [tcp_slots]bool = @splat(false);
/// Whether the fixture answers a `send` with `send_stream` at once, as a program whose socket
/// takes every byte does. A test that clears it calls `flush` itself.
pub var flushing: bool = true;
/// Whether the TLS client opened an alert, such as the connection's close_notify.
pub var client_saw_alert: bool = false;
/// A program that takes each request's event after the fixture keeps it, as a router does
/// (design §8 step 46), or none. `start` clears it.
pub var program: ?*const fn (Event) void = null;
/// Where a test's bytes wait for the engine, which may open records in place.
var input: [support.input_len]u8 = undefined;

pub const now_ns = support.now_ns;
/// The instant `give`, `collect` and `flush` pass the engine: `now_ns` from `start`, later in a
/// test that moves time.
pub var instant_ns: u64 = now_ns;
const rounds_max: usize = 64;

/// The server's identity, which names no protocol. Test-only.
pub fn identity() tls.Server {
    return .{
        .identities = &support.identities,
        .cookie_key = &support.cookie_key,
        .crypto = support.crypto,
    };
}

/// Starts the engine with `with` as its identity, or none, serving `versions`, with a TLS session
/// for each slot under an identity. Test-only.
pub fn start(with: ?tls.Server, versions: protocols_module.Protocols) !void {
    try start_held(with, versions, if (with == null) 0 else tcp_slots);
}

/// `start` with space for `sessions` TLS sessions alone (decision 167). Test-only.
pub fn start_held(with: ?tls.Server, versions: protocols_module.Protocols, sessions: usize) !void {
    config = .{ .cpu_features = .none(), .tls = with, .tls_buffer = tls_buffer[0..engine_module.Config.tls_buffer_len(sessions)], .protocols = versions };
    seen_len = 0;
    sent_len = @splat(0);
    client_read = @splat(0);
    closed = @splat(false);
    flushing = true;
    sending = .copy;
    in_flight = @splat(&.{});
    client_saw_alert = false;
    program = null;
    instant_ns = now_ns;
    try engine.init(&config, .{ .unix_seconds = support.now_seconds, .monotonic_ns = now_ns });
}

/// Passes `octets` as what the socket of `handle` read, again until the engine consumed them or
/// stopped consuming, keeping each event and answering each `send`. Returns the bytes left.
pub fn give(handle: ConnectionHandle, octets: []const u8) usize {
    @memcpy(input[0..octets.len], octets);
    var rest = input[0..octets.len];
    // Bounded: each pass consumes bytes or reports an event, or ends the loop.
    for (0..rounds_max) |_| {
        var received: event.ReceiveResult = undefined;
        engine.receive(.{ .stream = .{ .connection = handle, .bytes = rest } }, instant_ns, &received);
        check_deadline();
        rest = rest[received.consumed..];
        if (received.event) |reported| note(reported);
        collect();
        if (rest.len == 0 or (received.consumed == 0 and received.event == null)) break;
    }
    return rest.len;
}

/// Keeps every event the engine reports until it reports none.
pub fn collect() void {
    // Bounded: the log holds `seen_max` events.
    for (0..seen_max) |_| {
        var received_result: event.ReceiveResult = undefined;
        engine.receive(.none, instant_ns, &received_result);
        const reported = received_result.event;
        check_deadline();
        note(reported orelse return);
    }
}

/// INV-31: the engine's deadline is the soonest its slots hold, each read from its own
/// connection, after any call the fixture makes.
pub fn check_deadline() void {
    var soonest: ?u64 = null;
    for (0..engine.live.len) |slot| {
        const at_ns = engine.state.deadline_of(@intCast(slot)) orelse continue;
        soonest = @min(soonest orelse at_ns, at_ns);
    }
    assert(std.meta.eql(soonest, engine.deadline_ns()));
}

/// Keeps `reported`, answering a `send` with `send_stream` until a call leaves space, and noting a
/// `close`.
fn note(reported: Event) void {
    assert(seen_len < seen.len);
    const entry = &seen[seen_len];
    entry.* = .{ .kind = kind_of(reported) };
    seen_len += 1;
    switch (reported) {
        .request => |request| {
            entry.connection = request.id.connection;
            entry.number = request.id.number;
            entry.end = request.end;
        },
        .body => |body| entry.* = .{ .kind = kind_of(reported), .connection = body.id.connection, .number = body.id.number, .user_data = body.user_data, .end = body.end },
        .trailers => |trailers| entry.* = .{ .kind = kind_of(reported), .connection = trailers.id.connection, .number = trailers.id.number, .user_data = trailers.user_data },
        .finished => |finished| entry.* = .{
            .kind = kind_of(reported),
            .connection = finished.id.connection,
            .number = finished.id.number,
            .user_data = finished.user_data,
            .reason = if (finished.result == .cancelled) finished.result.cancelled else null,
        },
        .writable => |writable| entry.* = .{ .kind = kind_of(reported), .connection = writable.id.connection, .number = writable.id.number, .user_data = writable.user_data },
        .timer => |timer| entry.* = .{ .kind = kind_of(reported), .connection = timer.id.connection, .number = timer.id.number, .user_data = timer.user_data },
        .wake => |woken| entry.* = .{ .kind = kind_of(reported), .connection = woken.id.connection, .number = woken.id.number, .user_data = woken.user_data },
        .send => |handle| {
            entry.connection = handle;
            if (flushing) flush(handle);
        },
        .half_close => |handle| entry.connection = handle,
        .close => |handle| {
            entry.connection = handle;
            closed[handle.slot] = true;
        },
        .ended => |over| entry.* = .{ .kind = kind_of(reported), .connection = over.connection, .failed = over.failed },
        .closed => {},
    }
    switch (reported) {
        .request, .body, .trailers, .finished, .writable, .timer, .wake => if (program) |take| take(reported),
        .send, .half_close, .close, .ended, .closed => {},
    }
}

/// How `flush` hands the bytes to the socket: `send_stream`'s copy, or the bytes that
/// `output_stream` returns, as a socket that sends from the connection's output takes them
/// (decision 176). Those bytes stay in flight until `complete_send`, as a send's completion
/// comes in a later turn. With `.late`, `flush` begins no send, and `complete_all` begins one
/// at its instant, as a loop that begins one send a turn does.
pub const Sending = enum { copy, at_send, late };
pub var sending: Sending align(@alignOf(Sending)) = .copy;
/// The bytes each slot's last `output_stream` returned, which `complete_send` sends.
var in_flight: [tcp_slots][]const u8 = @splat(&.{});

/// Sends the bytes in flight of the connection `handle` names, as the completion of that send,
/// and hands back their count. A slot with nothing in flight changes nothing.
pub fn complete_send(handle: ConnectionHandle) void {
    const slot = handle.slot;
    const octets = in_flight[slot];
    if (octets.len == 0) return;
    @memcpy(sent[slot][sent_len[slot]..][0..octets.len], octets);
    sent_len[slot] += octets.len;
    in_flight[slot] = &.{};
    engine.sent_stream(handle, octets.len, instant_ns);
}

/// Completes the sends of the connection `handle` names, and keeps the events that follow,
/// until none is in flight at this instant.
pub fn complete_all(handle: ConnectionHandle) void {
    if (sending == .late and in_flight[handle.slot].len == 0) in_flight[handle.slot] = engine.output_stream(handle, instant_ns);
    // Bounded: each pass sends what one `output_stream` returned.
    for (0..rounds_max) |_| {
        if (in_flight[handle.slot].len == 0) return;
        complete_send(handle);
        collect();
    }
}

/// Writes the unsent bytes of the connection `handle` names into its slot's buffer, as a program
/// writes to the socket, until a call leaves space. With `sending` other than `.copy`, it completes
/// the slot's send in flight and begins one of the connection's unsent bytes now.
pub fn flush(handle: ConnectionHandle) void {
    switch (sending) {
        .copy => {},
        .at_send => {
            complete_send(handle);
            in_flight[handle.slot] = engine.output_stream(handle, instant_ns);
            return;
        },
        .late => return,
    }
    const slot = handle.slot;
    // Bounded: each pass fills the space it had, or ends the loop.
    for (0..rounds_max) |_| {
        const space = sent[slot][sent_len[slot]..];
        const written = engine.send_stream(handle, space, instant_ns);
        sent_len[slot] += written;
        if (written < space.len) return;
    }
}

/// The `n`th event of `kind` the engine reported, or null.
pub fn nth(kind: Kind, n: usize) ?*const Seen {
    var count: usize = 0;
    for (seen[0..seen_len]) |*entry| {
        if (entry.kind != kind) continue;
        if (count == n) return entry;
        count += 1;
    }
    return null;
}

/// Where the first event of `kind` is among those the engine reported, or null.
pub fn index_of(kind: Kind) ?usize {
    for (seen[0..seen_len], 0..) |entry, index| {
        if (entry.kind == kind) return index;
    }
    return null;
}

/// What the connection in `slot` sent, as the transport carried it.
pub fn sent_of(slot: u32) []const u8 {
    return sent[slot][0..sent_len[slot]];
}

/// The id of request `number` on the connection `handle` names.
pub fn id_of(handle: ConnectionHandle, number: u64) event.RequestId {
    return .{ .connection = handle, .number = number };
}

/// Starts `connection_test_support`'s TLS client, which offers `protocols`. Test-only.
pub fn start_client(protocols: []const []const u8) !void {
    support.set_timing();
    try support.client_config.init(.{
        .trust = .{ .web_pki = .{ .anchors = &support.anchors, .server_name = "localhost" } },
        .alpn = protocols,
        .crypto = support.crypto,
    });
    try support.client.start(&support.client_config, support.now_seconds, null);
}

/// Runs the TLS client's handshake against the connection `handle` names, until the client has
/// completed it. Returns false when the engine closed the connection first.
pub fn handshake(handle: ConnectionHandle) !bool {
    var flight: [support.input_len]u8 = undefined;
    // Bounded: a handshake takes a few flights each way.
    for (0..rounds_max) |_| {
        if (support.client.state.completed) return true;
        if (closed[handle.slot]) return false;
        const slot = handle.slot;
        const progress = try support.client.handshake(sent[slot][client_read[slot]..sent_len[slot]], &flight);
        client_read[slot] += progress.consumed;
        if (progress.written > 0) _ = give(handle, flight[0..progress.written]);
    }
    return error.TestUnexpectedResult;
}

/// Seals `plaintext` as the TLS client's records and passes them to the connection `handle` names.
pub fn give_sealed(handle: ConnectionHandle, plaintext: []const u8) !usize {
    var records: [support.input_len]u8 = undefined;
    const provider = support.client.provider();
    var sealed_len: usize = 0;
    var taken: usize = 0;
    // Bounded: each record takes at least one byte of plaintext.
    for (0..plaintext.len) |_| {
        if (taken == plaintext.len) break;
        // The provider seals the plaintext where it lies, after a record's header (decision 182).
        const space = records[sealed_len..];
        const chunk = @min(plaintext.len - taken, provider.writable_len(space.len));
        if (chunk == 0) return error.NoSpaceLeft;
        @memcpy(space[tls_provider.constants.protocol.record_header_len..][0..chunk], plaintext[taken..][0..chunk]);
        sealed_len += try provider.encrypt_record(space, chunk);
        taken += chunk;
    }
    return give(handle, records[0..sealed_len]);
}

/// Opens every whole record the connection in `slot` sent that the TLS client has not read, and
/// returns their plaintext.
pub fn open_sent(slot: u32) ![]const u8 {
    const provider = support.client.provider();
    var gathered: usize = 0;
    // Bounded: each record the client opens takes at least its header.
    for (0..sent_len_max) |_| {
        const record = provider.decrypt_record(sent[slot][client_read[slot]..sent_len[slot]], support.opened[gathered..]) catch |failure| {
            // The client reads a close_notify as the end of the data, and nothing after it.
            if (failure == error.TlsFailed) break;
            return failure;
        };
        if (record.content == .incomplete) break;
        client_read[slot] += record.consumed;
        gathered += record.plaintext_len;
        if (record.content == .alert) {
            client_saw_alert = true;
            break;
        }
    }
    return support.opened[0..gathered];
}
