//! The tests of `connection_tls.zig`, split out because a hand-written source file stays at or
//! under 500 lines with its tests included (CLAUDE.md).
const std = @import("std");
const core = @import("core");
const tls_provider = @import("tls_provider");
const connection = @import("connection.zig");
const connection_tls = @import("connection_tls.zig");

const attach = connection_tls.attach;
const check = connection_tls.check;
const decrypt = connection_tls.decrypt;
const encrypt = connection_tls.encrypt;
const close_notify = connection_tls.close_notify;
const Connection = connection.Connection;

const testing = std.testing;

/// Where a record's plaintext starts in the output it is sealed in (decision 182).
const record_header_len = tls_provider.constants.protocol.record_header_len;

/// Writes `text` where a record's plaintext goes in `output`, and seals it through `encrypt`.
fn encrypt_text(target: *Connection, text: []const u8, output: []u8) Connection.RecordError!usize {
    @memcpy(output[record_header_len..][0..text.len], text);
    return encrypt(target, output, text.len, 0);
}

/// A provider the tests drive, which performs no cryptography and answers what the test sets.
/// Test-only.
const Fake = struct {
    complete: bool = true,
    selected: ?[]const u8 = tls_provider.constants.protocol.alpn_http_1_1,
    parameters: ?tls_provider.Negotiated = .{
        .version = tls_provider.constants.protocol.version_tls_1_3,
        .cipher_suite = tls_provider.constants.protocol.cipher_suite_aes_128_gcm_sha256,
        .group = tls_provider.constants.protocol.group_x25519,
    },
    /// What the next `decrypt_record` reports. Test-only.
    content: tls_provider.Content = .application_data,
    /// What the next `take_alert` reports, or null. Test-only.
    alert_held: ?tls_provider.AlertReport = null,
    /// The plaintext the next `decrypt_record` writes. Test-only.
    body: []const u8 = "",
    /// The handshake bytes the provider has to send, which `handshake_write` hands over whole once.
    /// Test-only.
    unsent_handshake: []const u8 = "",
    /// The error that the next `decrypt_record` returns, or null. The provider then has
    /// `refusal_alert` to send, as chapulin has an alert to send for a record it could not open.
    /// Test-only.
    refusal: ?tls_provider.provider.OpenError = null,
    /// Whether `encrypt_record` refuses to seal. Test-only.
    refuse_seal: bool = false,
    /// Calls to `encrypt_record` and to `send_close_notify`. Test-only.
    seals: u32 = 0,
    closes: u32 = 0,

    /// A sealed alert record's length in bytes, as a provider has one to send. Test-only.
    const refusal_alert = "a sealed alert, 24 octets";

    fn alpn(context: *const anyopaque) ?[]const u8 {
        const self: *const Fake = @ptrCast(@alignCast(context));
        return self.selected;
    }
    fn done(context: *const anyopaque) bool {
        const self: *const Fake = @ptrCast(@alignCast(context));
        return self.complete;
    }
    fn parameters_of(context: *const anyopaque) ?tls_provider.Negotiated {
        const self: *const Fake = @ptrCast(@alignCast(context));
        return self.parameters;
    }

    fn provider(self: *Fake) tls_provider.Provider {
        return .{ .context = @ptrCast(self), .vtable = &table };
    }

    fn open(context: *anyopaque, input: []const u8, plaintext: []u8) tls_provider.provider.OpenError!tls_provider.provider.Opened {
        const self: *Fake = @ptrCast(@alignCast(context));
        if (self.refusal) |failure| {
            self.unsent_handshake = refusal_alert;
            // RFC 9846 §5.2: a record that does not authenticate fails, and its alert waits to be
            // sent.
            return failure;
        }
        if (self.body.len > plaintext.len) return error.NoSpaceLeft;
        @memcpy(plaintext[0..self.body.len], self.body);
        // The plaintext length is reported whatever the content is, so a test can see that
        // colibri, and not this provider, is what keeps a non-application record out of h2.
        return .{ .consumed = input.len, .plaintext_len = self.body.len, .content = self.content };
    }

    /// Protects nothing: the record is the plaintext the caller wrote after a record's header,
    /// moved to the front of `output`.
    fn seal(context: *anyopaque, output: []u8, plaintext_len: usize) tls_provider.provider.SealError!usize {
        const self: *Fake = @ptrCast(@alignCast(context));
        self.seals += 1;
        // RFC 9846 §6: a session that failed seals nothing more.
        if (self.refuse_seal) return error.TlsFailed;
        if (output.len < record_header_len + plaintext_len) return error.NoSpaceLeft;
        @memmove(output[0..plaintext_len], output[record_header_len..][0..plaintext_len]);
        return plaintext_len;
    }

    fn write_unsent_handshake(context: *anyopaque, output: []u8, now_ns: u64) tls_provider.provider.HandshakeWriteError!usize {
        _ = now_ns;
        const self: *Fake = @ptrCast(@alignCast(context));
        if (self.unsent_handshake.len > output.len) return error.NoSpaceLeft;
        @memcpy(output[0..self.unsent_handshake.len], self.unsent_handshake);
        defer self.unsent_handshake = "";
        return self.unsent_handshake.len;
    }

    fn alert_of(context: *anyopaque) ?tls_provider.AlertReport {
        const self: *Fake = @ptrCast(@alignCast(context));
        defer self.alert_held = null;
        return self.alert_held;
    }

    fn close(context: *anyopaque, output: []u8) tls_provider.provider.CloseError!usize {
        const self: *Fake = @ptrCast(@alignCast(context));
        self.closes += 1;
        if (output.len == 0) return error.NoSpaceLeft;
        output[0] = 0;
        return 1;
    }

    var table: tls_provider.VTable align(@alignOf(tls_provider.VTable)) = undefined;

    fn init_table() void {
        table.negotiated_alpn = alpn;
        table.handshake_complete = done;
        table.negotiated_parameters = parameters_of;
        table.decrypt_record = open;
        table.encrypt_record = seal;
        table.take_alert = alert_of;
        table.send_close_notify = close;
        table.handshake_write = write_unsent_handshake;
    }
};

/// The connection and buffers the tests use, outside any stack frame. Test-only.
var test_connection: Connection align(@alignOf(Connection)) = undefined;
var test_plaintext: [test_buffer_len]u8 = undefined;
var test_output: [test_buffer_len]u8 = undefined;
/// The bytes of a record, which the fake provider reads none of. A provider opens a record where
/// it lies (decision 182), so they are mutable.
const record_text = "record";
var record_octets: [record_text.len]u8 = record_text.*;
const test_buffer_len = 64;

/// A connection of `role` with `state` attached as its provider. Test-only.
fn attached(role: connection.Role, state: *Fake) !*Connection {
    Fake.init_table();
    test_connection.init(.{ .cpu_features = .none(), .role = role });
    try attach(&test_connection, state.provider());
    return &test_connection;
}

test "decision 88: h11 runs on a finished TLS 1.3 handshake that selected http/1.1 or nothing" {
    Fake.init_table();
    var state: Fake = .{};
    try check(state.provider());
    // RFC 9846 §4.2.2: a server that ignores ALPN selects nothing, and h11 still runs.
    state = .{ .selected = null };
    try check(state.provider());
    // RFC 7301 §3.2: any other selection is definitive, and it is not h11.
    state = .{ .selected = &tls_provider.constants.protocol.alpn_h2 };
    try testing.expectEqual(error.AlpnNotHttp11, check(state.provider()));
    state = .{ .selected = "http/1.0" };
    try testing.expectEqual(error.AlpnNotHttp11, check(state.provider()));
    // RFC 9846 Appendix E.5: nothing is decided before the handshake completes.
    state = .{ .complete = false };
    try testing.expectEqual(error.HandshakeIncomplete, check(state.provider()));
    state = .{ .parameters = null };
    try testing.expectEqual(error.ParametersUnknown, check(state.provider()));
}

test "decision 45: TLS 1.3 alone, and the three suites of RFC 9846 §9.1" {
    Fake.init_table();
    var state: Fake = .{ .parameters = .{ .version = tls_provider.constants.protocol.version_tls_1_2, .cipher_suite = tls_provider.constants.protocol.cipher_suite_aes_128_gcm_sha256, .group = tls_provider.constants.protocol.group_x25519 } };
    try testing.expectEqual(error.TlsVersionRefused, check(state.provider()));
    state = .{ .parameters = .{ .version = tls_provider.constants.protocol.version_tls_1_3, .cipher_suite = tls_provider.constants.protocol.cipher_suite_aes_128_ccm_8_sha256, .group = tls_provider.constants.protocol.group_x25519 } };
    try testing.expectEqual(error.CipherSuiteRefused, check(state.provider()));
    state = .{ .parameters = .{ .version = tls_provider.constants.protocol.version_tls_1_3, .cipher_suite = tls_provider.constants.protocol.cipher_suite_chacha20_poly1305_sha256, .group = tls_provider.constants.protocol.group_x25519 } };
    try check(state.provider());
}

test "application data reaches the caller's buffer, and a cleartext connection has no record path" {
    var state: Fake = .{ .body = "GET / HTTP/1.1\r\n" };
    const target = try attached(.server, &state);
    const opened = try decrypt(target, &record_octets, &test_plaintext);
    try testing.expectEqualStrings("GET / HTTP/1.1\r\n", test_plaintext[0..opened.plaintext_len]);
    try testing.expectEqual(1, try close_notify(target, &test_output));
    test_connection.init(.{ .cpu_features = .none(), .role = .client });
    try testing.expectEqual(error.NoProvider, decrypt(&test_connection, &record_octets, &test_plaintext));
    try testing.expectEqual(error.NoProvider, encrypt_text(&test_connection, "x", &test_output));
    try testing.expectEqual(error.NoProvider, close_notify(&test_connection, &test_output));
}

test "RFC 9846 §4.7.3: a record without data yields nothing, and colibri asks for no handshake bytes" {
    // The provider says it has bytes to send, and no failure happened: the answer to a KeyUpdate is
    // the provider's, which `encrypt_record` writes.
    var state: Fake = .{ .content = .without_data, .body = "ignored", .unsent_handshake = "stray" };
    const target = try attached(.client, &state);
    const opened = try decrypt(target, &record_octets, &test_plaintext);
    try testing.expectEqual(0, opened.plaintext_len);
    try testing.expect(!target.alert_unsent);
    const sealed = try encrypt_text(target, "data", &test_output);
    try testing.expectEqualStrings("data", test_output[0..sealed]);
    try testing.expectEqualStrings("stray", state.unsent_handshake);
}

test "RFC 9846 §6.1: close_notify ends the data, user_canceled does not, and other alerts are fatal" {
    var state: Fake = .{ .content = .alert, .alert_held = .{ .description = .user_canceled, .origin = .peer } };
    const target = try attached(.client, &state);
    const kept = try decrypt(target, &record_octets, &test_plaintext);
    try testing.expect(!kept.end_of_data);
    try testing.expectEqual(1, target.records_without_data);
    state.alert_held = .{ .description = .close_notify, .origin = .peer };
    const closed = try decrypt(target, &record_octets, &test_plaintext);
    try testing.expect(closed.end_of_data and target.close_notify_received);
    state.alert_held = .{ .description = .bad_record_mac, .origin = .local };
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
    // RFC 9846 §4.7.2: colibri offers no post-handshake authentication.
    state = .{ .content = .certificate_request };
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
}

test "a run of records carrying no data is bounded, and one carrying data resets it" {
    var state: Fake = .{ .content = .without_data };
    const target = try attached(.server, &state);
    for (0..core.constants.limits.records_without_data_max) |_| _ = try decrypt(target, &record_octets, &test_plaintext);
    state.content = .application_data;
    _ = try decrypt(target, &record_octets, &test_plaintext);
    try testing.expectEqual(0, target.records_without_data);
    state.content = .without_data;
    for (0..core.constants.limits.records_without_data_max) |_| _ = try decrypt(target, &record_octets, &test_plaintext);
    try testing.expectEqual(error.ConnectionFailed, decrypt(target, &record_octets, &test_plaintext));
    try testing.expectEqual(error.RecordsWithoutData, target.failure.?);
    // The failure is the transport's: a server has no response to send for it.
    try testing.expect(!target.has_pending() and target.should_close());
}

test "RFC 9112 §9.8: over TLS, a body that runs until the close ends only at a close_notify" {
    var state: Fake = .{};
    var target = try attached(.client, &state);
    const input = "HTTP/1.1 200 OK\r\n\r\nrest";
    _ = try target.write_request(&test_output, "GET", "/", &.{.{ .name = "Host", .value = "a" }});
    const head = try target.receive(input, &.{});
    _ = try target.receive(input[head.consumed..], &.{});
    // The transport closed with no closure alert: the body may be truncated.
    const cut = target.transport_closed();
    try testing.expect(!cut.ended_body and cut.incomplete);
    try testing.expectEqual(1, cut.unanswered);
    target = try attached(.client, &state);
    _ = try target.write_request(&test_output, "GET", "/", &.{.{ .name = "Host", .value = "a" }});
    const again = try target.receive(input, &.{});
    _ = try target.receive(input[again.consumed..], &.{});
    state.content = .alert;
    state.alert_held = .{ .description = .close_notify, .origin = .peer };
    _ = try decrypt(target, &record_octets, &test_plaintext);
    const whole = target.transport_closed();
    try testing.expect(whole.ended_body and !whole.incomplete);
    try testing.expectEqual(0, whole.unanswered);
}

/// Checks what a connection whose record layer failed still does. It is closed and has no
/// response to send, it reads no record, `encrypt` writes `alert` once and seals nothing, and no
/// close_notify follows. Test-only.
fn expect_ended(target: *Connection, state: *Fake, alert: []const u8) !void {
    try testing.expect(target.should_close());
    try testing.expect(!target.has_pending());
    // A record that would open is not read.
    state.* = .{ .body = "late", .unsent_handshake = state.unsent_handshake, .seals = state.seals, .closes = state.closes };
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
    const first = try encrypt_text(target, "data", &test_output);
    try testing.expectEqualStrings(alert, test_output[0..first]);
    // Once the alert is out, the connection does not ask the provider again, whatever it has to
    // send.
    state.unsent_handshake = "stray";
    const second = try encrypt_text(target, "data", &test_output);
    try testing.expectEqual(0, second);
    try testing.expectEqual(0, try close_notify(target, &test_output));
    try testing.expectEqual(0, state.closes);
}

test "RFC 9846 §5.2: a record the provider refuses ends the connection, and only its alert goes out" {
    var state: Fake = .{ .refusal = error.TlsFailed };
    const target = try attached(.client, &state);
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
    try expect_ended(target, &state, Fake.refusal_alert);
    try testing.expectEqual(0, state.seals);
}

test "a run of KeyUpdates past the provider's limit ends the connection with its alert, and the failure names the limit" {
    var state: Fake = .{ .refusal = error.KeyUpdates };
    const target = try attached(.server, &state);
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
    try testing.expectEqual(error.KeyUpdates, target.failure.?);
    try expect_ended(target, &state, Fake.refusal_alert);
}

test "RFC 9846 §6.2: an error alert from the peer ends the connection, and colibri has nothing to send" {
    var state: Fake = .{ .content = .alert, .alert_held = .{ .description = .bad_record_mac, .origin = .peer } };
    const target = try attached(.client, &state);
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
    try expect_ended(target, &state, "");
    try testing.expectEqual(0, state.seals);
}

test "RFC 9846 §6: a record the provider will not seal ends the connection too" {
    var state: Fake = .{ .refuse_seal = true };
    const target = try attached(.client, &state);
    try testing.expectEqual(error.TlsFailed, encrypt_text(target, "data", &test_output));
    try expect_ended(target, &state, "");
    try testing.expectEqual(1, state.seals);
}

test "RFC 9846 §6: a server whose record layer failed has no error response to send" {
    var state: Fake = .{ .refusal = error.TlsFailed };
    const target = try attached(.server, &state);
    // RFC 9112 §2.2: a request that broke the framing leaves the server a 400 to send.
    try testing.expectEqual(error.ConnectionFailed, target.fail(error.StartLineInvalid, .bad_request));
    try testing.expect(target.has_pending());
    try testing.expectEqual(error.TlsFailed, decrypt(target, &record_octets, &test_plaintext));
    try expect_ended(target, &state, Fake.refusal_alert);
}
