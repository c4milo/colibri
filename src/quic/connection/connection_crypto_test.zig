//! The tests of `connection_crypto.zig`, split out because a hand-written source file stays at or
//! under 500 lines with its tests included (CLAUDE.md).
const std = @import("std");
const core = @import("core");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");
const error_code = @import("../error_code.zig");
const transport_parameters = @import("../transport_parameters.zig");
const connection_module = @import("connection.zig");
const identity_module = @import("connection_identity.zig");
const connection_crypto = @import("connection_crypto.zig");

const testing = std.testing;
const Level = core.Level;
const Connection = connection_module.Connection;
const Parameters = transport_parameters.Parameters;

var test_connection: Connection align(@alignOf(Connection)) = undefined;
const test_now_ns: u64 = 1_000_000;

/// RFC 9000 §7.3's C1 and S1 as fixed bytes: §5.1 wants a connection ID unpredictable and
/// invariant 5 forbids colibri a random number, so a test states them rather than drawing them.
const local_id_octet: u8 = 0xc1;
const original_id_octet: u8 = 0x51;
const test_id_len: usize = 8;
const local_id: [test_id_len]u8 = @splat(local_id_octet);
const original_id: [test_id_len]u8 = @splat(original_id_octet);
/// RFC 9000 §7.3's S3: the Source Connection ID the peer put in its own first Initial.
const peer_id_octet: u8 = 0x53;
const peer_id: [test_id_len]u8 = @splat(peer_id_octet);
const test_identity: identity_module.Options = .{
    .local_initial_source = &local_id,
    .original_destination = &original_id,
};

/// Parameters that pass RFC 9000 §7.3, as a server's look to this client: its own first Source
/// Connection ID, and the Destination Connection ID the client's first Initial carried.
fn authentic_parameters() Parameters {
    var peer = Parameters.initial();
    peer.initial_source_connection_id = transport_parameters.ConnectionId.init(&peer_id);
    peer.original_destination_connection_id = transport_parameters.ConnectionId.init(&original_id);
    return peer;
}
/// Bytes a test writes a CRYPTO frame into. Larger than any payload below.
const test_output_len: usize = 512;
var test_output: [test_output_len]u8 = undefined;

/// Bytes the fake provider remembers of what it was handed. Larger than any test hands it.
const fake_taken_len: usize = 64;

/// The connection-level window the tests grant, large enough that no test is bounded by it.
const test_local_max_data: u64 = 65_536;

/// A provider the tests drive, which runs no handshake and answers what the test sets.
const Fake = struct {
    /// What the last `provide_handshake` was given, and at which level. Test-only.
    taken: [fake_taken_len]u8 = @splat(0),
    taken_len: usize = 0,
    taken_level: ?Level = null,
    /// What the next `write_handshake` produces at `unsent_handshake_level`. Test-only.
    unsent_handshake: []const u8 = "",
    unsent_handshake_level: Level = .initial,
    /// The peer's transport parameters body, or null before they arrive. Test-only.
    peer_body: ?[]const u8 = null,
    /// What the next call fails with, or null. Test-only.
    failure: ?anyerror = null,
    /// What `take_alert` reports once. Test-only.
    alert_held: ?tls_provider.Alert = null,

    fn provider(self: *Fake) tls_provider.QuicProvider {
        return .{ .context = @ptrCast(self), .vtable = &table };
    }

    fn set_params(context: *anyopaque, body: []const u8) tls_provider.quic_provider.TransportParamsError!void {
        _ = .{ context, body };
    }
    fn peer_params(context: *const anyopaque) ?[]const u8 {
        const self: *const Fake = @ptrCast(@alignCast(context));
        return self.peer_body;
    }
    fn provide(context: *anyopaque, level: Level, data: []const u8) tls_provider.quic_provider.ProvideError!void {
        const self: *Fake = @ptrCast(@alignCast(context));
        if (self.failure) |held| return @errorCast(held);
        @memcpy(self.taken[0..data.len], data);
        self.taken_len = data.len;
        self.taken_level = level;
    }
    fn write(context: *anyopaque, level: Level, output: []u8) tls_provider.quic_provider.WriteError!usize {
        const self: *Fake = @ptrCast(@alignCast(context));
        if (self.failure) |held| return @errorCast(held);
        if (level != self.unsent_handshake_level or self.unsent_handshake.len == 0) return 0;
        if (self.unsent_handshake.len > output.len) return error.NoSpaceLeft;
        @memcpy(output[0..self.unsent_handshake.len], self.unsent_handshake);
        return self.unsent_handshake.len;
    }
    fn alpn(context: *const anyopaque) ?[]const u8 {
        _ = context;
        return &tls_provider.constants.protocol.alpn_h3;
    }
    fn complete(context: *const anyopaque) bool {
        _ = context;
        return false;
    }
    fn alert_of(context: *anyopaque) ?tls_provider.Alert {
        const self: *Fake = @ptrCast(@alignCast(context));
        defer self.alert_held = null;
        return self.alert_held;
    }
    fn exported(context: *anyopaque, label: []const u8, value: ?[]const u8, output: []u8) tls_provider.quic_provider.ExportError!void {
        _ = .{ context, label, value, output };
        // RFC 9846 §7.5 standardises the exporter without obliging a stack to offer it, and no
        // test below needs one.
        return error.Unsupported;
    }

    const table: tls_provider.QuicVTable = .{
        .set_transport_params = set_params,
        .peer_transport_params = peer_params,
        .provide_handshake = provide,
        .write_handshake = write,
        .negotiated_alpn = alpn,
        .handshake_complete = complete,
        .take_alert = alert_of,
        .export_keying_material = exported,
    };
};

fn fresh(role: connection_module.Role) void {
    var parameters = Parameters.initial();
    parameters.initial_max_data = test_local_max_data;
    test_connection.init(.{ .role = role, .local_parameters = parameters, .now_ns = test_now_ns, .identity = test_identity });
}

test "RFC 9001 §4.1.3: a CRYPTO frame's octets reach the provider at their own level" {
    fresh(.client);
    var state: Fake = .{};
    try connection_crypto.receive_crypto(&test_connection, .handshake, .{ .offset = 0, .data = "EE" });
    try connection_crypto.provide_handshake(&test_connection, state.provider());
    try testing.expectEqualStrings("EE", state.taken[0..state.taken_len]);
    try testing.expectEqual(Level.handshake, state.taken_level.?);
    // What the provider took is forgotten, so a second pass hands over nothing.
    state.taken_len = 0;
    try connection_crypto.provide_handshake(&test_connection, state.provider());
    try testing.expectEqual(0, state.taken_len);
}

test "RFC 9000 §19.6: frames out of order reach the provider once the gap fills" {
    fresh(.server);
    var state: Fake = .{};
    try connection_crypto.receive_crypto(&test_connection, .initial, .{ .offset = 5, .data = "world" });
    try connection_crypto.provide_handshake(&test_connection, state.provider());
    // Nothing is in order yet, so the provider was handed nothing.
    try testing.expectEqual(0, state.taken_len);
    try connection_crypto.receive_crypto(&test_connection, .initial, .{ .offset = 0, .data = "hello" });
    try connection_crypto.provide_handshake(&test_connection, state.provider());
    try testing.expectEqualStrings("helloworld", state.taken[0..state.taken_len]);
}

test "RFC 9000 §19.6: what the provider has to send becomes a frame at the level's own offset" {
    fresh(.client);
    var state: Fake = .{ .unsent_handshake = "CH", .unsent_handshake_level = .initial };
    const first = try connection_crypto.write_crypto(&test_connection, state.provider(), .initial, &test_output);
    try testing.expect(first.len > 0);
    // RFC 9000 §13.3: the payload's place in the flow, which a lost packet sends again from.
    try testing.expectEqual(0, first.offset);
    try testing.expectEqual(2, first.payload_len);
    // The frame is readable as the one colibri wrote, at offset 0.
    var reader = core.Reader.init(test_output[0..first.len]);
    const read = try @import("../frame/frame.zig").read(&reader);
    try testing.expectEqual(0, read.crypto.offset);
    try testing.expectEqualStrings("CH", read.crypto.data);
    // The next frame continues where that one ended, which is what §19.6's Offset means.
    state.unsent_handshake = "FIN";
    const second = try connection_crypto.write_crypto(&test_connection, state.provider(), .initial, &test_output);
    try testing.expectEqual(2, second.offset);
    var next = core.Reader.init(test_output[0..second.len]);
    const after = try @import("../frame/frame.zig").read(&next);
    try testing.expectEqual(2, after.crypto.offset);
    try testing.expectEqualStrings("FIN", after.crypto.data);
    // A level where the provider has nothing to send writes no frame.
    const none = try connection_crypto.write_crypto(&test_connection, state.provider(), .handshake, &test_output);
    try testing.expectEqual(0, none.len);
    try testing.expectEqual(0, none.payload_len);
}

test "RFC 9001 §8.2: the peer's parameters arrive through the provider and raise the limits" {
    fresh(.client);
    // RFC 9000 §7.2: the client addresses what the server's first Initial carried, and §7.3 then
    // holds the server's parameters to it.
    test_connection.identity.on_peer_initial(&peer_id);
    var peer = authentic_parameters();
    peer.initial_max_data = 4096;
    // A server-only parameter (RFC 9000 §18.2), so the read must be told the sender is the peer
    // and not colibri: reading it as a client's own would refuse this and the test would say so.
    peer.stateless_reset_token = @splat(7);
    var body: [test_output_len]u8 = undefined;
    var writer = core.Writer.init(&body);
    try transport_parameters.write(&writer, &peer, .server);
    var state: Fake = .{};
    // Before they arrive there is nothing to take, and that is not an error yet.
    try testing.expect(!try connection_crypto.take_peer_parameters(&test_connection, state.provider()));
    try testing.expectEqual(0, test_connection.send_flow.available());
    state.peer_body = writer.written();
    try testing.expect(try connection_crypto.take_peer_parameters(&test_connection, state.provider()));
    try testing.expectEqual(peer.initial_max_data, test_connection.send_flow.available());
    try testing.expectEqualSlices(u8, &peer.stateless_reset_token.?, &test_connection.peer_parameters.?.stateless_reset_token.?);
    // RFC 9000 §7.4: a peer sends them once, so a second call is a no-op rather than a reapply.
    try testing.expect(try connection_crypto.take_peer_parameters(&test_connection, state.provider()));
}

test "RFC 9000 §7.3: parameters that do not match the headers close the connection" {
    fresh(.client);
    test_connection.identity.on_peer_initial(&peer_id);
    var peer = authentic_parameters();
    // The server claims a Source Connection ID its packets never carried.
    peer.initial_source_connection_id = transport_parameters.ConnectionId.init(&local_id);
    var body: [test_output_len]u8 = undefined;
    var writer = core.Writer.init(&body);
    try transport_parameters.write(&writer, &peer, .server);
    var state: Fake = .{ .peer_body = writer.written() };

    try testing.expectError(
        error.ConnectionIdsUnauthenticated,
        connection_crypto.take_peer_parameters(&test_connection, state.provider()),
    );
    // §7.3 names TRANSPORT_PARAMETER_ERROR, which RFC 9000 §20.1 numbers 0x08.
    try testing.expectEqual(
        error_code.transport_parameter_error,
        connection_crypto.connection_error_code(error.ConnectionIdsUnauthenticated),
    );
    // The limits are untouched: the check runs before they are raised.
    try testing.expectEqual(0, test_connection.send_flow.available());
    try testing.expectEqual(null, test_connection.peer_parameters);
}

/// RFC 9369 §3.1's version 2, which no connection here runs.
const version_2: u32 = 0x6b33_43cf;

/// Hands `test_connection` the parameters `peer` wrote as `sender`.
fn take_written(peer: *const Parameters, sender: connection_module.Role, body: []u8) !bool {
    var writer = core.Writer.init(body);
    try transport_parameters.write(&writer, peer, sender);
    var state: Fake = .{ .peer_body = writer.written() };
    return connection_crypto.take_peer_parameters(&test_connection, state.provider());
}

test "RFC 9368 §4: a Chosen Version the endpoint cannot accept closes the connection" {
    var body: [test_output_len]u8 = undefined;
    // A server that says it chose version 2, which the client listed, over packets of version 1:
    // the Chosen Version is not the Negotiated Version.
    fresh(.client);
    test_connection.identity.on_peer_initial(&peer_id);
    var server = authentic_parameters();
    server.version_information = .init(version_2, &.{version_2});
    try testing.expectError(error.VersionNegotiationFailed, take_written(&server, .server, &body));
    // The limits are untouched: the check runs before they are raised.
    try testing.expectEqual(0, test_connection.send_flow.available());
    try testing.expectEqual(null, test_connection.peer_parameters);
    // A client that says it chose version 2 over packets of version 1.
    fresh(.server);
    test_connection.identity.on_peer_initial(&peer_id);
    var client = Parameters.initial();
    client.initial_source_connection_id = transport_parameters.ConnectionId.init(&peer_id);
    client.version_information = .init(version_2, &.{ version_2, constants.protocol.version_1 });
    try testing.expectError(error.VersionNegotiationFailed, take_written(&client, .client, &body));
    // §4 closes with a version negotiation error, which §10.2 numbers 0x11.
    try testing.expectEqual(0x11, connection_crypto.connection_error_code(error.VersionNegotiationFailed));
    // The Chosen Version the connection runs is accepted.
    fresh(.client);
    test_connection.identity.on_peer_initial(&peer_id);
    server.version_information = .init(constants.protocol.version_1, &.{ constants.protocol.version_1, version_2 });
    try testing.expect(try take_written(&server, .server, &body));
    try testing.expectEqual(constants.protocol.version_1, test_connection.peer_parameters.?.version_information.?.chosen_version);
}

test "RFC 9368 §4: a client holds the server to the Negotiated Version, a server the client to the first flight's" {
    var body: [test_output_len]u8 = undefined;
    // A client the server switched to version 2 (RFC 9369 §4.1).
    fresh(.client);
    test_connection.identity.on_peer_initial(&peer_id);
    test_connection.versions = .{ .original = .v1, .negotiated = .v2, .settled = true };
    var server = authentic_parameters();
    server.version_information = .init(version_2, &.{ constants.protocol.version_1, version_2 });
    try testing.expect(try take_written(&server, .server, &body));
    // A server that chose version 2 for a first flight of version 1 holds the client's Chosen
    // Version to version 1.
    fresh(.server);
    test_connection.identity.on_peer_initial(&peer_id);
    test_connection.versions = .{ .original = .v1, .negotiated = .v2, .settled = true };
    var client = Parameters.initial();
    client.initial_source_connection_id = transport_parameters.ConnectionId.init(&peer_id);
    client.version_information = .init(constants.protocol.version_1, &.{ version_2, constants.protocol.version_1 });
    try testing.expect(try take_written(&client, .client, &body));
}

test "RFC 9369 §4.1: a client's first CRYPTO octet from the server settles the negotiated version" {
    fresh(.client);
    try testing.expect(!test_connection.versions.settled);
    try connection_crypto.receive_crypto(&test_connection, .initial, .{ .offset = 0, .data = "SH" });
    try testing.expect(test_connection.versions.settled);
    try testing.expectEqual(.v1, test_connection.versions.negotiated);
}

test "RFC 9368 §3: a connection states version 1 as its Chosen Version, and lists what it accepts" {
    // A client starts in version 1 and lists version 2 first (RFC 9368 §2.5), so a server may
    // switch it; a server lists the versions it accepts.
    fresh(.client);
    const offered = test_connection.local_parameters.version_information.?;
    try testing.expectEqual(0x0000_0001, offered.chosen_version);
    try testing.expectEqualSlices(u32, &.{ version_2, 0x0000_0001 }, offered.available_slice());
    fresh(.server);
    const deployed = test_connection.local_parameters.version_information.?;
    try testing.expectEqual(0x0000_0001, deployed.chosen_version);
    try testing.expectEqualSlices(u32, &.{ 0x0000_0001, version_2 }, deployed.available_slice());
}

test "RFC 9001 §8.2: a handshake that carried no parameters is a connection error" {
    fresh(.server);
    try testing.expectError(error.ParametersMissing, connection_crypto.require_peer_parameters(&test_connection));
    try testing.expectEqual(
        error_code.transport_parameter_error,
        connection_crypto.connection_error_code(error.ParametersMissing),
    );
}

test "RFC 9001 §4.8: an alert becomes a CRYPTO_ERROR code, and each failure names its own" {
    fresh(.client);
    var state: Fake = .{ .failure = error.TlsFailed, .alert_held = .handshake_failure };
    try connection_crypto.receive_crypto(&test_connection, .initial, .{ .offset = 0, .data = "x" });
    try testing.expectError(
        error.TlsAlert,
        connection_crypto.provide_handshake(&test_connection, state.provider()),
    );
    // §4.8: the description is added to 0x0100, which is 0x0128 for handshake_failure (40).
    try testing.expectEqual(0x0128, connection_crypto.alert_error_code(.handshake_failure));
    // The connection kept the description the provider raised, so the close carries its code.
    try testing.expectEqual(0x0128, connection_crypto.close_code(&test_connection, error.TlsAlert));
    // Decision 84: from here the suite says which levels still seal the close.
    try testing.expect(test_connection.tls_failed);
    // A provider that fails and names no description is still a connection error.
    var silent: Fake = .{ .failure = error.TlsFailed };
    fresh(.client);
    try connection_crypto.receive_crypto(&test_connection, .initial, .{ .offset = 0, .data = "x" });
    try testing.expectError(
        error.TlsFailed,
        connection_crypto.provide_handshake(&test_connection, silent.provider()),
    );
    try testing.expectEqual(error_code.internal_error, connection_crypto.close_code(&test_connection, error.TlsFailed));
    try testing.expect(test_connection.tls_failed);
}

test "each failure carries the code RFC 9000 §20.1 gives it" {
    try testing.expectEqual(error_code.crypto_buffer_exceeded, connection_crypto.connection_error_code(error.CryptoBufferExceeded));
    try testing.expectEqual(error_code.protocol_violation, connection_crypto.connection_error_code(error.WrongLevel));
    try testing.expectEqual(error_code.transport_parameter_error, connection_crypto.connection_error_code(error.ParametersRefused));
    try testing.expectEqual(error_code.internal_error, connection_crypto.connection_error_code(error.NoSpaceLeft));
}

/// A frame's Offset is a variable-length integer, so how wide it is depends on the number. These
/// sizes make the receiving mark need two bytes and the sending one need a single byte, which
/// is what separates the two numbers when one is used for the other (RFC 9000 §16, §19.6).
const wide_offset_len: usize = 4096;
const narrow_output_len: usize = 100;
/// 100 bytes less a CRYPTO frame's type, its Offset of 0 and a two-byte Length.
const exact_payload_len: usize = 96;
const sent_octet: u8 = 0x7a;
const received_octet: u8 = 0x2b;
const wide_received: [wide_offset_len]u8 = @splat(received_octet);
const exact_payload: [exact_payload_len]u8 = @splat(sent_octet);

test "RFC 9000 §19.6: the capacity a frame leaves is measured from the offset it will write" {
    // The asymmetric case: colibri has read a long flight from the peer at this level and sent
    // nothing back on it yet. §19.6 gives each direction of a level its own flow, so the Offset
    // this frame carries is the sending one and it is still 0, while the receiving mark is 4096.
    fresh(.server);
    const stream = connection_module.crypto_at(&test_connection, .handshake);
    try stream.receive(0, &wide_received);
    stream.consume(wide_offset_len);
    try testing.expectEqual(wide_offset_len, stream.consumed_len());
    try testing.expectEqual(0, stream.sent_len);

    // The provider has to send exactly what fits once the type, an Offset of 0 and the Length are
    // paid for. Reserving capacity for the receiving mark instead would cost one byte more and refuse
    // it.
    var fake: Fake = .{ .unsent_handshake = &exact_payload, .unsent_handshake_level = .handshake };
    var output: [narrow_output_len]u8 = undefined;
    const written = try connection_crypto.write_crypto(
        &test_connection,
        fake.provider(),
        .handshake,
        &output,
    );
    try testing.expectEqual(narrow_output_len, written.len);
    // And the Offset that went out is the sending flow's, which was 0, not 4096.
    try testing.expectEqual(exact_payload_len, stream.sent_len);
}
