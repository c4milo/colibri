//! The tests of `connection.zig`, split out because a hand-written source file stays at or under
//! 500 lines with its tests included (CLAUDE.md).
//!
//! What they pin is the joining, not the pieces: every module a connection holds was tested on
//! its own in steps 9a to 9d, and what is new is that one connection pairs them correctly and
//! starts in the state RFC 9000 §7.4 leaves an endpoint that has not received from its peer.
const std = @import("std");
const core = @import("core");
const constants = @import("../constants.zig");
const transport_parameters = @import("../transport_parameters.zig");
const connection_module = @import("connection.zig");
const path_module = @import("../path.zig");
const stateless_reset = @import("../stateless_reset.zig");
const identity_module = @import("connection_identity.zig");

const testing = std.testing;
const Level = core.Level;
const Connection = connection_module.Connection;
const Parameters = transport_parameters.Parameters;

/// The connection the tests drive, placed outside any stack frame: it carries three CRYPTO
/// windows and a stream table, which are larger than a stack frame should hold.
var test_connection: Connection align(@alignOf(Connection)) = undefined;

/// An instant the tests begin at. A constant, because no file under `src/` reads a clock.
const test_now_ns: u64 = 1_000_000;

/// What the tests grant a peer. Large enough that no test below is bounded by these rather than
/// by the rule it is checking.
const test_max_data: u64 = 1_048_576;
const test_max_streams_bidi: u64 = 8;
const test_max_streams_uni: u64 = 3;
const test_idle_timeout_ms: u64 = 30_000;

/// RFC 9000 §7.3's C1 and S1 as fixed bytes: §5.1 wants a connection ID unpredictable and
/// invariant 5 forbids colibri a random number, so a test states them rather than drawing them.
const local_id_octet: u8 = 0xc1;
const original_id_octet: u8 = 0x51;
const test_id_len: usize = 8;
const local_id: [test_id_len]u8 = @splat(local_id_octet);
const original_id: [test_id_len]u8 = @splat(original_id_octet);
const test_identity: identity_module.Options = .{
    .local_initial_source = &local_id,
    .original_destination = &original_id,
};

fn local_parameters() Parameters {
    var parameters = Parameters.initial();
    parameters.initial_max_data = test_max_data;
    parameters.initial_max_streams_bidi = test_max_streams_bidi;
    parameters.initial_max_streams_uni = test_max_streams_uni;
    parameters.max_idle_timeout_ms = test_idle_timeout_ms;
    return parameters;
}

test "a connection begins having received nothing from its peer" {
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(.client, test_connection.role);
    // RFC 9000 §7.4: the peer's parameters arrive during the handshake, so there are none yet.
    try testing.expectEqual(null, test_connection.peer_parameters);
    // RFC 9001 §4.1.2: confirmed is a later state than complete, and neither has happened.
    try testing.expect(!test_connection.handshake_confirmed);
}

test "RFC 9000 §12.3 and RFC 9001 Table 1: one packet number space per encryption level" {
    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    const levels = [_]Level{ .initial, .handshake, .application };
    const kinds = [_]@TypeOf(connection_module.space_at(&test_connection, .initial).kind){ .initial, .handshake, .application };
    for (levels, kinds) |level, kind| {
        // The space a level indexes is the space for that level, which is what `space_at` rests on.
        try testing.expectEqual(kind, connection_module.space_at(&test_connection, level).kind);
        // Nothing has been sent, so every space is at its first packet number (§12.3).
        try testing.expectEqual(0, connection_module.space_at(&test_connection, level).next_packet_number);
    }
}

test "RFC 9000 §19.6: each level carries its own CRYPTO stream" {
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try connection_module.crypto_at(&test_connection, .initial).receive(0, "client hello");
    try testing.expectEqualStrings("client hello", connection_module.crypto_at(&test_connection, .initial).readable());
    // The other two are untouched, because §19.6 makes each level a separate flow.
    try testing.expectEqual(0, connection_module.crypto_at(&test_connection, .handshake).readable().len);
    try testing.expectEqual(0, connection_module.crypto_at(&test_connection, .application).readable().len);
}

test "RFC 9000 §18.2: what colibri may spend starts at zero and the peer's parameters raise it" {
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    // Before the peer speaks, colibri may send no data and open no stream: §18.2 says a limit
    // that is absent or zero means the peer cannot open streams until a MAX_STREAMS frame.
    try testing.expectEqual(0, test_connection.send_flow.available());
    try testing.expect(test_connection.send_flow.is_blocked());
    // What colibri grants comes from its own parameters and is in force from the start.
    try testing.expectEqual(local_parameters().initial_max_data, test_connection.receive_flow.available());

    var peer = Parameters.initial();
    peer.initial_max_data = 1 << 18;
    peer.initial_max_streams_bidi = 5;
    peer.initial_max_streams_uni = 2;
    connection_module.apply_peer_parameters(&test_connection, peer);
    try testing.expectEqual(peer.initial_max_data, test_connection.send_flow.available());
    try testing.expect(!test_connection.send_flow.is_blocked());
    try testing.expectEqual(peer, test_connection.peer_parameters.?);
}

test "RFC 9000 §18.2, decision 189: the parameters name the stream counts that the table holds" {
    // Counts that fit the table stay as the caller wrote them.
    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(test_max_streams_bidi, test_connection.local_parameters.initial_max_streams_bidi);
    try testing.expectEqual(test_max_streams_uni, test_connection.local_parameters.initial_max_streams_uni);

    // Counts past the table: the peer reads the bidirectional count, and what it left.
    const slots = constants.limits.streams_per_connection_max;
    var past = local_parameters();
    past.initial_max_streams_bidi = slots - 1;
    past.initial_max_streams_uni = slots;
    test_connection.init(.{ .role = .server, .local_parameters = past, .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(slots - 1, test_connection.local_parameters.initial_max_streams_bidi);
    try testing.expectEqual(1, test_connection.local_parameters.initial_max_streams_uni);

    past.initial_max_streams_bidi = slots + 1;
    test_connection.init(.{ .role = .server, .local_parameters = past, .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(slots, test_connection.local_parameters.initial_max_streams_bidi);
    try testing.expectEqual(0, test_connection.local_parameters.initial_max_streams_uni);
}

test "RFC 9000 §10.1: an idle timeout of zero disables it, and any other value arms it" {
    var without = local_parameters();
    without.max_idle_timeout_ms = 0;
    test_connection.init(.{ .role = .server, .local_parameters = without, .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(null, test_connection.termination.idle_timeout_ns);

    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    // §18.2 states the parameter in milliseconds and colibri counts in nanoseconds.
    const expected = test_idle_timeout_ms * constants.nanoseconds_per_millisecond;
    try testing.expectEqual(expected, test_connection.termination.idle_timeout_ns.?);
}

test "RFC 9000 §10.1: the peer's parameters make the timeout the smaller of the two" {
    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    var peer = Parameters.initial();
    const shorter_ms = test_idle_timeout_ms / 2;
    peer.max_idle_timeout_ms = shorter_ms;
    connection_module.apply_peer_parameters(&test_connection, peer);
    try testing.expectEqual(shorter_ms * constants.nanoseconds_per_millisecond, test_connection.termination.idle_timeout_ns.?);
}

test "RFC 9001 §4.1.2: confirmed is a state of its own, reached after complete" {
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expect(!test_connection.handshake_confirmed);
    connection_module.confirm_handshake(&test_connection);
    try testing.expect(test_connection.handshake_confirmed);
}

test "a connection holds no key and no socket, which is what makes it the caller's to place" {
    // RFC 9001 §4.1.4's secrets are the suite's (decision 48) and the handshake is the provider's
    // (decision 8), so neither appears here. A field of either kind would fail this by name.
    inline for (@typeInfo(Connection).@"struct".fields) |field| {
        try testing.expect(!std.mem.containsAtLeast(u8, field.name, 1, "secret"));
        try testing.expect(!std.mem.containsAtLeast(u8, field.name, 1, "socket"));
        try testing.expect(!std.mem.containsAtLeast(u8, field.name, 1, "provider"));
        try testing.expect(!std.mem.containsAtLeast(u8, field.name, 1, "suite"));
    }
    // And the whole thing is one struct the caller places, whose size colibri states (decision 35).
    try testing.expect(@sizeOf(Connection) > 0);
    try testing.expect(constants.protocol.packet_number_spaces == core.levels_count);
}

test "RFC 9000 §8.1, §21.1.1.1: a client may send at once and a server may not" {
    // A client has received nothing and must still be able to send its first Initial, which
    // §14.1 makes 1,200 bytes. §21.1.1.1: the limit "does not apply to clients when
    // establishing a new connection".
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(0, test_connection.path.received);
    try testing.expect(!test_connection.path.is_amplification_limited(constants.protocol.datagram_len_min));

    // A server has received nothing either, and §8.1 is exactly the rule that stops it answering:
    // three times nothing is nothing.
    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectEqual(0, test_connection.path.send_allowance());
    try testing.expect(test_connection.path.is_amplification_limited(1));

    // And the server's exemption arrives with the client's bytes, not with its role.
    test_connection.path.on_datagram_received(constants.protocol.datagram_len_min);
    const allowance = constants.protocol.anti_amplification_factor * constants.protocol.datagram_len_min;
    try testing.expectEqual(allowance, test_connection.path.send_allowance());
}

test "RFC 9000 §8.2.3: a client's exemption is not a validated path MTU" {
    // §21.1.1.1 lifts §8's limit for a client; it says nothing about the path MTU, which §8.2.3
    // makes a separate question that only an expanded PATH_CHALLENGE settles.
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expect(!test_connection.path.mtu_validated);
}

test "RFC 9000 §19.16: a zero-length connection ID reaches the set that refuses a retirement" {
    // §5.1 lets an endpoint use a zero-length connection ID, and its own first Source Connection
    // ID is what says so. The connection must carry that answer through to `local_ids`, because
    // §19.16 makes a RETIRE_CONNECTION_ID frame a connection error for such an endpoint and
    // nothing else on the connection knows.
    const none: [0]u8 = @splat(0);
    test_connection.init(.{
        .role = .client,
        .local_parameters = local_parameters(),
        .now_ns = test_now_ns,
        .identity = .{ .local_initial_source = &none, .original_destination = &original_id },
    });
    try testing.expectEqual(0, test_connection.identity.local_len());
    try testing.expectError(
        error.ZeroLengthConnectionId,
        test_connection.local_ids.retire(0, null),
    );

    // An endpoint whose connection IDs have bytes answers the frame on its merits instead.
    // §5.1.1 makes its own Source Connection ID sequence number 0, so 1 is the unissued one.
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expectError(
        error.RetiredUnissued,
        test_connection.local_ids.retire(1, null),
    );
}

test "RFC 9000 §5.2: a packet belongs to the connection its Destination Connection ID names" {
    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    // §5.1: the server's own first ID, and one it issues later in a NEW_CONNECTION_ID frame.
    try testing.expect(test_connection.addressed_by(&local_id));
    const issued: [test_id_len]u8 = @splat(0x52);
    try testing.expect(!test_connection.addressed_by(&issued));
    // §10.3: every ID after the first carries a Stateless Reset Token.
    const token: [constants.protocol.stateless_reset_token_len]u8 = @splat(0x7e);
    try testing.expect(test_connection.local_ids.issue(&issued, &token) != null);
    try testing.expect(test_connection.addressed_by(&issued));
    // §7.2: the ID the client chose, which its Initial packets carry until the server answers.
    try testing.expect(test_connection.addressed_by(&original_id));
    // Another client's choice, which may arrive from the address this one used, and a shorter
    // run of the same bytes, which is a different ID.
    const other: [test_id_len]u8 = @splat(0x99);
    try testing.expect(!test_connection.addressed_by(&other));
    try testing.expect(!test_connection.addressed_by(local_id[0 .. test_id_len - 1]));
    try testing.expect(!test_connection.addressed_by(original_id[0 .. test_id_len - 1]));

    // RFC 9000 §17.2.5.2: after a Retry the client addresses the Retry's Source Connection ID,
    // and no longer the ID it chose first.
    const retry_id: [test_id_len]u8 = @splat(0x53);
    var after_retry = test_identity;
    after_retry.retry_source = &retry_id;
    test_connection.init(.{ .role = .server, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = after_retry });
    try testing.expect(test_connection.addressed_by(&retry_id));
    try testing.expect(!test_connection.addressed_by(&original_id));
    try testing.expect(test_connection.addressed_by(&local_id));

    // A client chose the server's first ID, and is never addressed by it.
    test_connection.init(.{ .role = .client, .local_parameters = local_parameters(), .now_ns = test_now_ns, .identity = test_identity });
    try testing.expect(test_connection.addressed_by(&local_id));
    try testing.expect(!test_connection.addressed_by(&original_id));
}

test "invariant 20: a connection holds one path and cannot name a second" {
    // Decision 21 refuses migration, so a connection has one path for its life and a send has no
    // other to choose. RFC 9000 §9's rules all turn on observing an address, which non-negotiable
    // 1 leaves colibri unable to do, so this is what the invariant can actually rest on.
    var paths: usize = 0;
    inline for (@typeInfo(Connection).@"struct".fields) |field| {
        if (field.type == path_module.Path) paths += 1;
    }
    try testing.expectEqual(1, paths);
}

/// Invariant 20's rule, as a predicate so a canary can be held to the same one: no function in
/// `namespace` may take a `Connection`.
fn takes_no_connection(comptime namespace: type) bool {
    inline for (@typeInfo(namespace).@"struct".decls) |decl| {
        const held = @field(namespace, decl.name);
        const info = @typeInfo(@TypeOf(held));
        if (info != .@"fn") continue;
        inline for (info.@"fn".params) |param| {
            const kind = param.type orelse continue;
            if (kind == *Connection or kind == *const Connection) return false;
        }
    }
    return true;
}

/// A namespace shaped the way RFC 9000 §9 forbids, which is what proves the rule above can fail.
const ConnectionReset = struct {
    pub fn write(connection: *Connection) void {
        _ = connection;
    }
};

test "invariant 20: a Stateless Reset cannot be sent from a connection" {
    // RFC 9000 §9: "Generating a Stateless Reset or closing the connection would allow third
    // parties in the network to cause connections to close by spoofing or otherwise manipulating
    // observed traffic." A migration is something that happens to a connection, and RFC 9000
    // §10.3's answer goes to a datagram no connection could be found for, so the rule holds by
    // shape: nothing in `stateless_reset` can see a `Connection`, so nothing there can be reached
    // from the path that refuses a migration.
    try testing.expect(takes_no_connection(stateless_reset));
    // The canary, which `build/lint.zig` does for the lint rules: a namespace shaped the way §9
    // forbids fails the same rule, so the line above is evidence rather than a tautology.
    try testing.expect(!takes_no_connection(ConnectionReset));
}
