//! The opening handshake of the `--routes websocket` mode (`server_websocket.zig`, design §8
//! step 127): the answer to a WebSocket upgrade over h11 (RFC 6455 §4.2.2), and the
//! connection that the 101 starts.
//!
//! The answer takes the client's offer of permessage-deflate (RFC 7692 §5), and selects the
//! subprotocol `colibri.echo` when the client offers it. A GET that asks no upgrade gets 426.
const std = @import("std");
const server = @import("server");
const websocket = @import("websocket");
const constants = @import("../constants.zig");
const cpu = @import("../cpu.zig");

const names = websocket.handshake.names;

/// The subprotocol each route selects when a handshake offers it (RFC 6455 §4.2.2 item 5).
pub const subprotocol = "colibri.echo";

/// What a handshake got: a refusal, or a 101 that agreed permessage-deflate or did not.
pub const Answer = enum { refused, plain, deflate };

/// A decoder for each tunnel a worker holds: a connection takes one while it reads a compressed
/// message.
const Decoders = websocket.deflate.Pool(.{ .count = constants.websocket.requests_max });

// One worker's decoders. Each worker runs on a thread of its own, and the router's context is
// `void`, so the decoders are the thread's.
threadlocal var decoders: Decoders align(@alignOf(Decoders)) = .{};
threadlocal var decoders_ready: bool = false;

/// Answers the handshake with 101 and starts `connection`, or refuses it.
pub fn answer(connection: *websocket.Connection, request: *const server.Request, response: *server.Response) !Answer {
    // RFC 9110 §15.5.22: the routes serve the upgrade alone.
    if (!request.websocket) {
        response.status = .upgrade_required;
        try response.end();
        return .refused;
    }
    // RFC 6455 §4.2.1: the key and the version of the handshake.
    const opening = websocket.handshake.read_request(request.headers) catch |failure| {
        response.status = websocket.handshake.status_of(failure);
        // RFC 6455 §4.2.2 item 4: the answer to another version names the one the server speaks.
        if (failure == error.VersionUnsupported) try response.header(names.version, websocket.handshake.version);
        try response.end();
        return .refused;
    };
    // RFC 7692 §5: the first offer of the extension that colibri takes, or none.
    const agreed = websocket.deflate.accept(request.headers);
    response.status = .switching_protocols;
    try response.header(names.accept, &websocket.handshake.accept_of(opening.key));
    if (agreed) |extension| {
        var value: [websocket.deflate.response_len_max]u8 = undefined;
        try response.header(names.extensions, try websocket.deflate.write_response(extension, &value));
    }
    // RFC 6455 §4.2.2 item 5: the server selects one of the subprotocols the client offered.
    if (offers_subprotocol(request)) try response.header(names.protocol, subprotocol);
    if (!decoders_ready) {
        decoders.init();
        decoders_ready = true;
    }
    connection.init(.{
        .role = .server,
        .message_len_max = constants.websocket.message_len_max,
        .deflate = agreed,
        .decoders = if (agreed != null) decoders.storage() else null,
        .cpu_features = cpu.features(),
    });
    return if (agreed != null) .deflate else .plain;
}

/// Whether the handshake offers `subprotocol` (RFC 6455 §4.1 item 10).
fn offers_subprotocol(request: *const server.Request) bool {
    var offered = websocket.handshake.protocols(request.headers);
    // Bounded: a section's bytes hold fewer members than `passes_max`.
    for (0..constants.websocket.passes_max) |_| {
        const member = offered.next() orelse return false;
        if (std.mem.eql(u8, member, subprotocol)) return true;
    }
    return false;
}
