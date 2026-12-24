//! Record-mode TLS sessions for h2 and h11 (decisions 94 and 97, design §8 step 16b): chapulin's
//! `TRANSPORT=tcp-nonblocking` client and server, driven from bytes the caller read and into
//! buffers the caller owns, with no descriptor touched and no call that waits (decision 46).
//!
//! A program converts its values once into a `ClientConfig` or `ServerConfig`, then for each
//! connection places a session, calls `start` with the connection's clock, passes what it reads
//! to `handshake` until the handshake completes, and hands `provider()` to the connection's
//! `attach_tls`. The caller places each session and does not move it after `start`: chapulin keeps
//! pointers into it, and a connected session refuses every call at another address (chapulin's
//! decision 251).
const std = @import("std");
const assert = std.debug.assert;
const tls_provider = @import("tls_provider");
const chapulin = @import("stdx").crypto.tls;
const constants = @import("../constants.zig");
const values = @import("../values.zig");
const config_module = @import("../config.zig");
const ticket = @import("../ticket.zig");
const record_provider = @import("record_provider.zig");

pub const ClientConfig = config_module.ClientConfig(chapulin);
pub const ServerConfig = config_module.ServerConfig(chapulin);
pub const ConfigError = config_module.Error;
pub const IdentityError = config_module.IdentityError;
pub const State = record_provider.State;

/// Bytes of a sealed alert record, chapulin's `alert_record_len` (RFC 9846 §5.2, §6). A client's
/// `handshake` reads the server's flight only into an output with this much room left, so the
/// alert of a refused flight fits the call that fails.
pub const alert_record_len: usize = chapulin.alert_record_len;

/// Why `Client.fail` or `Server.fail` sent no alert.
pub const FailError = record_provider.FailError;

pub const Error = error{
    /// chapulin refused the values: a configuration it does not accept, a ticket past its
    /// lifetime or seven days old (RFC 9846 §4.7.1), or a ticket a QUIC connection issued, which
    /// chapulin's decision 79 keeps to QUIC. Nothing was sent.
    Refused,
    /// The handshake did not complete (RFC 9846 §6). `alert` names what chapulin chose, and
    /// `failure_written` counts the bytes of the output to send before closing.
    HandshakeFailed,
    /// The output could not hold a record of a server's flight, which fails the handshake.
    /// `failure_written` counts the bytes of the output to send before closing.
    OutputTooSmall,
};

/// Gives each session of `config` an identity to present when its server asks for a certificate
/// (RFC 9846 §4.4.2), at most one for each scheme. Call it after `init` and before a session
/// starts. A client without one answers with an empty list. The caller keeps the chain and the key
/// in place while a session uses them. QUIC has no such call (decision 202).
pub fn present(config: *ClientConfig, identity: values.Identity) IdentityError!void {
    return config_module.identity_into(chapulin, &config.values, identity);
}

/// Makes each session of `config` ask its client for a certificate, and admit only a client that
/// proves it holds the key one of `pins` names (RFC 9846 §4.4.2 and §4.5.2). Nothing else of the
/// certificate is judged: no name, no date and no issuer. `Server.client_pin_index` then says
/// which key it was. Such a server issues and accepts no ticket, so each connection proves the key
/// again. Call it after `init` and before a session starts, and keep `pins` in place while a
/// session uses them. QUIC has no such call (decision 202).
pub fn require_client(config: *ServerConfig, pins: []const values.Pin) error{NoPins}!void {
    // RFC 9846 §4.4.2, and decision 202: an empty list would admit no client.
    if (pins.len == 0) return error.NoPins;
    config.values.client_auth = .required;
    config.values.client_pins = pins;
}

/// What one call to `handshake` did.
pub const Progress = struct {
    /// Bytes of the input taken: whole records only, and a partial one is left for the next call.
    consumed: usize,
    /// Bytes written into the output, to be sent in order.
    written: usize,
    /// Whether the handshake completed, so `provider()` is ready for `attach_tls`.
    complete: bool,
};

pub const Client = struct {
    session: chapulin.Client(config_module.limits_of(chapulin)),
    /// chapulin's handshake buffer, `cfg.buf`, while the handshake runs. The session wipes it and
    /// gives it back when it connects, fails or closes (chapulin's decision 247). The provider
    /// then opens each record in the caller's input (decision 182), and nothing reads it.
    receive_buffer: [constants.limits.receive_len]u8,
    /// The ticket this connection offers, in chapulin's form; the session points at its PSK.
    offered: chapulin.Ticket,
    /// The instant `start` was given, which the session's clock answers (`config.clock_at`).
    instant: u64,
    state: State,
    /// Whether the configuration holds an identity, so chapulin writes the client's last flight
    /// through `record_in_flight` (decision 202).
    presents: bool,
    /// Whether chapulin may still hold handshake bytes for the server. chapulin reads no record
    /// while it does (`tcp_nonblocking.h`), and it cannot say so, so `handshake` asks by
    /// collecting.
    handshake_unsent: bool,

    /// Bytes of the largest record a client's `handshake` writes: a ClientHello, the first or the
    /// one a HelloRetryRequest asks for, chapulin's `REC_HDR + CH_TX_HELLO`. The Finished flight
    /// and a refused flight's alert are shorter. An output this long takes all the client has to
    /// send in one call, so nothing stays with chapulin for the next. A client that presents a
    /// certificate needs more: `handshake` says how much.
    pub const handshake_output_len_min: usize = chapulin.c.REC_HDR + chapulin.c.CH_TX_HELLO;

    const Provider = record_provider.Provider(Client);

    /// Stages the ClientHello, which the first `handshake` call writes. Every draw the session
    /// makes comes from the random source of the configuration's context (decision 175).
    /// `now_seconds` is the clock a Web PKI chain is judged at, which the caller read
    /// (non-negotiable 3).
    pub fn start(client: *Client, config: *const ClientConfig, now_seconds: u64, resumption: ?values.Resumption) Error!void {
        client.state = .{};
        client.handshake_unsent = true;
        client.presents = config.values.ecdsa_p256 != null or config.values.rsa_pss != null;
        var chosen = config.values;
        client.instant = now_seconds;
        switch (chosen.trust) {
            .web_pki => |*judged| judged.clock = config_module.clock_at(chapulin, &client.instant),
            .pins => {},
        }
        if (resumption) |offer| {
            // chapulin's decision 79: a ticket a QUIC connection issued resumes no TCP one, whose
            // version is 0 (RFC 9369 §5).
            if (!ticket.fits(offer.ticket, 0)) return error.Refused;
            // RFC 9846 §4.7.1: a ticket's PSK is a hash length, which chapulin checks here.
            client.offered = ticket.offered(chapulin, offer) catch return error.Refused;
            chosen.ticket = &client.offered;
            chosen.ticket_age_ms = offer.age_ms;
        }
        // RFC 9846 §4.7.1: chapulin refuses a ticket past its ticket_lifetime or seven days old,
        // and any configuration it cannot run.
        client.session.init(config.crypto, &chosen, &client.receive_buffer) catch return error.Refused;
    }

    /// Writes what the client has to send into `output`, then passes what the caller read to
    /// chapulin and writes what that gave the client to send. chapulin takes whole records and
    /// opens each in place, so the input is mutable. The bytes past `consumed` are the caller's to
    /// pass again: with what it reads next, or, once the handshake completes, to the provider's
    /// `decrypt_record`.
    ///
    /// A client with an identity, whose server asks for it, sends its whole chain in the call that
    /// reads the server's Finished. An `output` that cannot hold it fails the handshake with
    /// `error.OutputTooSmall`, and sends no alert. The server judges the certificate after this side completes, so a
    /// refusal arrives as an alert from the provider's `decrypt_record`.
    pub fn handshake(client: *Client, input: []u8, output: []u8) Error!Progress {
        assert(!client.state.completed);
        var written = try client.collect(output);
        var consumed: usize = 0;
        // RFC 9846 §4.2.4: a client whose second ClientHello is unsent reads nothing before sending
        // it, and chapulin refuses the records until it is collected. RFC 9846 §6.2: nor does it
        // read before the output has room for the alert it sends the server for a refused flight,
        // whole.
        if (!client.handshake_unsent and input.len > 0 and output.len - written >= alert_record_len) {
            const progress = try client.read_flight(input, output, written);
            consumed = progress.consumed;
            written += progress.written;
            client.handshake_unsent = true;
            written += try client.collect(output[written..]);
        }
        client.state.completed = client.session.state() == .connected;
        return .{ .consumed = consumed, .written = written, .complete = client.state.completed };
    }

    /// Passes `input` to chapulin, and writes the records of a presented certificate into `output`
    /// after the `written` bytes this call wrote before.
    fn read_flight(client: *Client, input: []u8, output: []u8, written: usize) Error!chapulin.Progress {
        if (!client.presents) {
            const consumed = client.session.record_in(input) catch return client.fail_flight(output, written);
            return .{ .consumed = consumed, .written = 0 };
        }
        return client.session.record_in_flight(input, output[written..]) catch |failure| {
            const sent = written + client.session.output_len();
            assert(sent <= output.len);
            // What fitted goes out with no alert: chapulin sealed the record that did not fit, so the
            // alert's sequence number is one past the number that the server opens it with.
            if (failure == error.Io) {
                client.state.failure_written = sent;
                // RFC 9846 §4.5.1 and §5.3: the client's Certificate did not fit the output.
                return error.OutputTooSmall;
            }
            return client.fail_flight(output, sent);
        };
    }

    /// Ends a handshake whose flight chapulin refused (RFC 9846 §6.2). The alert that says why goes
    /// out after the `sent` bytes this call wrote. `alert` names it.
    fn fail_flight(client: *Client, output: []u8, sent: usize) Error {
        client.state.failure_written = sent + client.failure_alert(output[sent..]);
        // RFC 9846 §6.2: a flight chapulin refuses ends the handshake.
        return error.HandshakeFailed;
    }

    /// The alert record a failed read staged, sealed once the client's write key is installed.
    /// None follows the server's own fatal alert (RFC 9846 §6.2).
    fn failure_alert(client: *Client, output: []u8) usize {
        // The records of a presented certificate may have taken the room. The peer then reads the end
        // of the connection alone.
        if (output.len < alert_record_len) return 0;
        const alert_len = client.session.record_out(output) catch return 0;
        assert(alert_len > 0 and alert_len <= alert_record_len);
        return alert_len;
    }

    /// After `handshake` failed, the bytes it wrote at the front of its output, which the caller
    /// sends before it closes the connection: what the client had to send, then the alert
    /// (RFC 9846 §6.2).
    pub fn failure_written(client: *const Client) usize {
        return client.state.failure_written;
    }

    /// What chapulin has staged, as much as `output` holds; the rest stays staged for the next call.
    fn collect(client: *Client, output: []u8) Error!usize {
        // chapulin refuses a capacity of 0.
        if (!client.handshake_unsent or output.len == 0) return 0;
        // RFC 9846 §6.2: a session that failed has nothing more to send, and chapulin says so here.
        const written = client.session.record_out(output) catch return error.HandshakeFailed;
        assert(written <= output.len);
        // chapulin copies all it has staged or all that fits, so a short answer left none staged.
        if (written < output.len) client.handshake_unsent = false;
        return written;
    }

    pub fn provider(client: *Client) tls_provider.Provider {
        return .{ .context = @ptrCast(client), .vtable = &Provider.vtable };
    }

    /// The latest ticket the server sent, which the call hands over and clears (RFC 9846 §4.7.1).
    /// A program keeps it, offers it through `start` on a later connection, and wipes it when it
    /// drops it.
    pub fn take_ticket(client: *Client) ?values.Ticket {
        var taken = client.session.take_ticket() orelse return null;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&taken));
        return ticket.value_of(chapulin, &taken);
    }

    /// Whether a ticket this client offered authenticated the handshake (RFC 9846 §2.2).
    pub fn resumed(client: *const Client) bool {
        return client.session.psk_selected();
    }

    /// The alert a failure chose (RFC 9846 §6), or null: chapulin's `ch_alert_sent`, as the
    /// description it names (decision 158 ruling 11).
    pub fn alert(client: *const Client) ?tls_provider.Alert {
        const description = client.session.alert_sent() orelse return null;
        return @enumFromInt(@intFromEnum(description));
    }

    /// Sends the fatal alert `description` names into `output`, at most `alert_record_len` bytes, and
    /// fails the session, for an error the caller found itself, such as a record longer than RFC
    /// 9846 §5.2 allows. The caller sends the bytes, then closes the connection. Only the error
    /// alerts of RFC 9846 §6.2 are taken, on a connected session.
    pub fn fail(client: *Client, description: tls_provider.Alert, output: []u8) FailError!usize {
        return record_provider.fail(client, description, output);
    }

    /// Wipes every secret the session holds, the offered ticket's copy included, and ends it.
    /// A connected caller sends its close_notify through the provider first.
    pub fn close(client: *Client) void {
        client.session.close();
        std.crypto.secureZero(u8, std.mem.asBytes(&client.offered));
    }
};

pub const Server = struct {
    session: chapulin.Server(config_module.server_limits_of(chapulin)),
    /// chapulin's handshake buffer while the handshake runs, as the client's is.
    receive_buffer: [constants.limits.receive_len]u8,
    /// The server_name the client sent, which chapulin copies here (RFC 9846 §9.2).
    server_name: [constants.limits.server_name_len_max]u8,
    /// The instant `start` was given, which the session's clock answers (`config.clock_at`).
    instant: u64,
    state: State,

    const Provider = record_provider.Provider(Server);

    /// Prepares the session to read a ClientHello. A server speaks second, so nothing is written.
    /// Every draw the session makes comes from the random source of the configuration's context
    /// (decision 175). `now_seconds` is the clock its tickets are issued and judged at, or 0 for
    /// none.
    pub fn start(server: *Server, config: *const ServerConfig, now_seconds: u64) Error!void {
        server.state = .{};
        var chosen = config.values;
        server.instant = now_seconds;
        chosen.clock = config_module.clock_at(chapulin, &server.instant);
        // RFC 9846 §9.2: chapulin refuses values it cannot serve from, such as a cookie key missing
        // for the cookie extension that section makes mandatory.
        server.session.init(config.crypto, &chosen, &server.server_name, &server.receive_buffer) catch return error.Refused;
    }

    /// Runs the handshake over what the caller read, and writes the server's flight into
    /// `output`, which must hold all of it.
    pub fn handshake(server: *Server, input: []u8, output: []u8) Error!Progress {
        assert(!server.state.completed);
        const progress = server.session.record_in(input, output) catch |failure| {
            // RFC 9846 §6.2: chapulin wrote the alert that says why after the flight's records.
            server.state.failure_written = server.session.output_len();
            assert(server.state.failure_written <= output.len);
            return switch (failure) {
                // chapulin writes a flight record by record and fails the handshake on one that
                // does not fit (`srv_cfg.h`).
                error.Io => error.OutputTooSmall,
                else => error.HandshakeFailed,
            };
        };
        server.state.completed = server.session.state() == .connected;
        return .{ .consumed = progress.consumed, .written = progress.written, .complete = server.state.completed };
    }

    /// After `handshake` failed, the bytes it wrote at the front of its output, which the caller
    /// sends before it closes the connection: the records of the flight that went out, then the
    /// alert (RFC 9846 §6.2), as much of it as the output held.
    pub fn failure_written(server: *const Server) usize {
        return server.state.failure_written;
    }

    pub fn provider(server: *Server) tls_provider.Provider {
        return .{ .context = @ptrCast(server), .vtable = &Provider.vtable };
    }

    /// The server_name the client sent, or null when it sent none or a longer one.
    pub fn sni(server: *const Server) ?[]const u8 {
        return server.session.sni();
    }

    /// Whether a ticket this server issued authenticated the handshake (RFC 9846 §2.2).
    pub fn resumed(server: *const Server) bool {
        return server.session.psk_selected();
    }

    /// The index in `require_client`'s `pins` of the pin that names the client's key, once the
    /// client proved that it holds the key (RFC 9846 §4.5.2). Null before the handshake completes,
    /// and for a server that asks for no certificate (decision 202).
    pub fn client_pin_index(server: *const Server) ?usize {
        const client = server.session.client_auth() orelse return null;
        // colibri gives chapulin no anchor and no CA key of clients, so only a pin matches.
        assert(client.matched == .pin);
        return client.pin_index;
    }

    /// The alert a failure chose (RFC 9846 §6), or null: chapulin's `ch_alert_sent`.
    pub fn alert(server: *const Server) ?tls_provider.Alert {
        const description = server.session.alert_sent() orelse return null;
        return @enumFromInt(@intFromEnum(description));
    }

    /// Sends the fatal alert `description` names into `output` and fails the session, as `Client.fail`
    /// does.
    pub fn fail(server: *Server, description: tls_provider.Alert, output: []u8) FailError!usize {
        return record_provider.fail(server, description, output);
    }

    /// Wipes every secret the session holds and ends it.
    pub fn close(server: *Server) void {
        server.session.close();
    }
};

test "design §8 step 63: a server session takes the server's limits, and a client the client's" {
    // A server's limits hold no trust anchors, which only a client fills.
    const server_limits = comptime config_module.server_limits_of(chapulin);
    try std.testing.expectEqual(0, server_limits.anchors_max);
    try std.testing.expect(@FieldType(Server, "session") == chapulin.Server(server_limits));
    try std.testing.expect(@FieldType(Client, "session") == chapulin.Client(config_module.limits_of(chapulin)));
}

test "design §8 step 115: no session holds a certificate revocation list" {
    // chapulin's default is 16 lists. Only a server that judges a client's chain reads one.
    try std.testing.expectEqual(0, comptime config_module.limits_of(chapulin).crls_max);
    try std.testing.expectEqual(0, comptime config_module.server_limits_of(chapulin).crls_max);
}

test "decision 115: a client's and a server's public calls are these" {
    const public_names = @import("crypto").core.public_names;
    try public_names.expect(Client, &.{
        "handshake_output_len_min", "start",   "handshake", "failure_written", "provider",
        "take_ticket",              "resumed", "alert",     "fail",            "close",
    });
    try public_names.expect(Server, &.{
        "start", "handshake", "failure_written", "provider", "sni", "resumed", "client_pin_index", "alert", "fail", "close",
    });
}

test {
    _ = @import("record_test.zig");
    _ = @import("record_aes_test.zig");
    _ = @import("record_failure_test.zig");
    _ = @import("record_fail_test.zig");
    _ = @import("record_client_certificate_test.zig");
    _ = @import("record_ticket_test.zig");
    _ = @import("record_parts_test.zig");
    _ = @import("record_room_test.zig");
    // Sealing a peer's KeyUpdate needs the traffic secrets, which only a `KEYLOG=on` object logs.
    if (@hasDecl(chapulin.c, "ch_keylog")) _ = @import("record_keylog_test.zig");
}
