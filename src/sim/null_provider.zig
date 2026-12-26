//! A `tls_provider.Provider` that performs no cryptography (decisions 8 and 10, design §8 step 5). It is
//! test-only, lives in `src/sim/` and is never packaged: colibri's library carries no
//! implementation of either vtable and never will (CLAUDE.md non-negotiable 2).
//!
//! What it is for is the shape, not the secrecy. It frames records exactly as RFC 9846 §5.1 sizes
//! them — a five-byte header, the body, and a tag of the length an AEAD would add — so record
//! boundaries fall in different places from h2 frame boundaries and a check sees colibri reassemble
//! across them. The body is copied, not protected.
//!
//! Everything it answers is set by the test before the run: how many handshake flights it has to
//! send, which protocol it reports, which version and suite, and what each record holds. It reads
//! no clock, draws no random number and allocates nothing, so one seed replays byte for byte
//! (invariants 4, 5 and 6).
const std = @import("std");
const assert = std.debug.assert;
const tls_provider = @import("tls_provider");
const constants = @import("constants.zig");

/// RFC 9846 §5.1: the ContentType of a record.
pub const ContentType = enum(u8) {
    alert = 21,
    handshake = 22,
    application_data = 23,
};

/// RFC 9846 §4: the HandshakeType of the messages a check scripts after the handshake.
pub const HandshakeType = enum(u8) {
    new_session_ticket = 4,
    certificate_request = 13,
    key_update = 24,
};

/// What one endpoint of the null provider answers. A test fills it before the run and never during
/// one.
pub const NullProvider = struct {
    /// Handshake flights left to send before the handshake completes. A flight is one record.
    flights_unsent: u8 = 0,
    /// Flights left for the peer to send, counted down as `handshake_read` consumes them.
    flights_expected: u8 = 0,
    /// What `negotiated_alpn` reports. Null reports no selection at all.
    alpn: ?[]const u8 = &tls_provider.constants.protocol.alpn_h2,
    /// What `negotiated_parameters` reports.
    parameters: ?tls_provider.Negotiated = .{
        .version = tls_provider.constants.protocol.version_tls_1_3,
        .cipher_suite = tls_provider.constants.protocol.cipher_suite_aes_128_gcm_sha256,
        .group = tls_provider.constants.protocol.group_x25519,
    },
    /// The alert held for the next `take_alert`, which the call clears (RFC 9846 §6).
    alert_held: ?tls_provider.AlertReport = null,
    /// Whether `send_close_notify` has already written its record (RFC 9846 §6.1).
    close_sent: bool = false,
    /// Key updates `initiate_key_update` has written, which RFC 9846 §4.7.3 caps.
    key_updates_sent: u64 = 0,

    /// The vtable, filled once and shared. Every connection in a run uses the same one, which is
    /// what `Provider.vtable` being read-only is for.
    var table: tls_provider.VTable align(@alignOf(tls_provider.VTable)) = undefined;

    /// Fills the shared vtable. Called once before any provider is handed out.
    pub fn install() void {
        table = .{
            .handshake_read = handshake_read,
            .handshake_write = handshake_write,
            .encrypt_record = encrypt_record,
            .writable_len = writable_len,
            .encrypt_parts = encrypt_parts,
            .decrypt_record = decrypt_record,
            .negotiated_alpn = negotiated_alpn,
            .handshake_complete = handshake_complete,
            .negotiated_parameters = negotiated_parameters,
            .take_alert = take_alert,
            .send_close_notify = send_close_notify,
            .initiate_key_update = initiate_key_update,
            .export_keying_material = export_keying_material,
        };
    }

    /// The vtable-shaped view colibri holds.
    pub fn provider(self: *NullProvider) tls_provider.Provider {
        return .{ .context = @ptrCast(self), .vtable = &table };
    }

    fn of(context: *anyopaque) *NullProvider {
        return @ptrCast(@alignCast(context));
    }

    fn of_const(context: *const anyopaque) *const NullProvider {
        return @ptrCast(@alignCast(context));
    }

    fn handshake_read(context: *anyopaque, input: []const u8, now_ns: u64) tls_provider.provider.HandshakeReadError!usize {
        // The instant is a parameter because a provider that checked a certificate would need one;
        // this one reads no clock and needs nothing (CLAUDE.md non-negotiable 3).
        _ = now_ns;
        const self = of(context);
        if (self.flights_expected == 0) return 0;
        const record = read_record(input) orelse return 0;
        self.flights_expected -= 1;
        return record.total_len;
    }

    fn handshake_write(context: *anyopaque, output: []u8, now_ns: u64) tls_provider.provider.HandshakeWriteError!usize {
        _ = now_ns;
        const self = of(context);
        if (self.flights_unsent == 0) return 0;
        const written = write_record(output, .handshake, &.{}) catch return error.NoSpaceLeft;
        self.flights_unsent -= 1;
        return written;
    }

    /// Cuts the plaintext the caller wrote at `output[header_len..]` into records where it lies,
    /// all of them or none (decision 182).
    fn encrypt_record(context: *anyopaque, output: []u8, plaintext_len: usize) tls_provider.provider.SealError!usize {
        _ = context;
        if (plaintext_len == 0) return 0;
        if (plaintext_len > plaintext_fitting(output.len)) return error.NoSpaceLeft;
        return seal_in_place(output, plaintext_len);
    }

    fn writable_len(context: *const anyopaque, output_len: usize) usize {
        _ = context;
        return plaintext_fitting(output_len);
    }

    /// Writes `head` and then `data` in the records `encrypt_record` would write for the two
    /// joined, whole or not at all (decision 139).
    fn encrypt_parts(context: *anyopaque, head: []const u8, data: []const u8, output: []u8) tls_provider.provider.SealError!usize {
        _ = context;
        const total = head.len + data.len;
        if (total > plaintext_fitting(output.len)) return error.NoSpaceLeft;
        var taken: usize = 0;
        var written: usize = 0;
        // Bounded: each pass writes one record of at least one byte.
        for (0..total + 1) |_| {
            if (taken == total) return written;
            const body_len = @min(total - taken, tls_provider.constants.protocol.record_plaintext_len_max);
            const first = head[@min(taken, head.len)..@min(taken + body_len, head.len)];
            // The data starts where the head ends, so its offset is what the run took past the head.
            const second = data[(taken + first.len) -| head.len..][0 .. body_len - first.len];
            written += write_record_parts(output[written..], first, second) catch unreachable;
            taken += body_len;
        }
        unreachable;
    }

    fn decrypt_record(context: *anyopaque, input: []u8, plaintext: []u8) tls_provider.provider.OpenError!tls_provider.provider.Opened {
        _ = context;
        const record = read_record(input) orelse
            return .{ .consumed = 0, .plaintext_len = 0, .content = .incomplete };
        const body = input[header_len .. header_len + record.body_len];
        if (body.len > plaintext.len) return error.NoSpaceLeft;
        @memcpy(plaintext[0..body.len], body);
        return .{
            .consumed = record.total_len,
            .plaintext_len = body.len,
            .content = classify(record.content, body),
        };
    }

    fn negotiated_alpn(context: *const anyopaque) ?[]const u8 {
        const self = of_const(context);
        // RFC 7301 §3.1: the selected protocol is known only once the handshake has chosen it.
        if (self.flights_unsent != 0 or self.flights_expected != 0) return null;
        return self.alpn;
    }

    fn handshake_complete(context: *const anyopaque) bool {
        const self = of_const(context);
        return self.flights_unsent == 0 and self.flights_expected == 0;
    }

    fn negotiated_parameters(context: *const anyopaque) ?tls_provider.Negotiated {
        const self = of_const(context);
        if (!handshake_complete(context)) return null;
        return self.parameters;
    }

    fn take_alert(context: *anyopaque) ?tls_provider.AlertReport {
        const self = of(context);
        defer self.alert_held = null;
        return self.alert_held;
    }

    fn send_close_notify(context: *anyopaque, output: []u8) tls_provider.provider.CloseError!usize {
        const self = of(context);
        // RFC 9846 §6.1: each party sends it before closing its write side, and once is enough.
        if (self.close_sent) return 0;
        const written = write_record(output, .alert, &.{@intFromEnum(tls_provider.Alert.close_notify)}) catch
            return error.NoSpaceLeft;
        self.close_sent = true;
        return written;
    }

    fn initiate_key_update(
        context: *anyopaque,
        request: tls_provider.provider.KeyUpdateRequest,
        output: []u8,
    ) tls_provider.provider.KeyUpdateError!usize {
        const self = of(context);
        assert(self.key_updates_sent <= tls_provider.constants.protocol.key_updates_max);
        // RFC 9846 §4.7.3: a sender MUST NOT let its count of key updates exceed 2^48-1.
        if (self.key_updates_sent == tls_provider.constants.protocol.key_updates_max) return error.EpochExhausted;
        // RFC 9846 §4.7.3: the KeyUpdate message carries the request as its one byte.
        const body = [_]u8{ @intFromEnum(HandshakeType.key_update), @intFromEnum(request) };
        const written = write_record(output, .handshake, &body) catch return error.NoSpaceLeft;
        self.key_updates_sent += 1;
        return written;
    }

    fn export_keying_material(
        context: *anyopaque,
        label: []const u8,
        context_value: ?[]const u8,
        output: []u8,
    ) tls_provider.provider.ExportError!void {
        _ = context;
        _ = label;
        _ = context_value;
        // The null provider derives nothing: it holds no secret, so there is nothing to export.
        // A provider without an exporter answers this, which is what the member is for.
        _ = output;
        return error.Unsupported;
    }
};

/// The ContentType, the legacy version and the length (RFC 9846 §5.1).
const header_len: usize = tls_provider.constants.protocol.record_header_len;

/// What `read_record` found.
const Record = struct {
    content: ContentType,
    body_len: usize,
    total_len: usize,
};

/// The ContentType a byte names, or null when RFC 9846 §5.1 gives it none.
fn content_type_of(octet: u8) ?ContentType {
    return switch (octet) {
        @intFromEnum(ContentType.alert) => .alert,
        @intFromEnum(ContentType.handshake) => .handshake,
        @intFromEnum(ContentType.application_data) => .application_data,
        else => null,
    };
}

/// Reads one record's header, or null when `input` holds no whole record.
fn read_record(input: []const u8) ?Record {
    if (input.len < header_len) return null;
    const content = content_type_of(input[constants.record_content_type_offset]) orelse return null;
    // RFC 9846 §5.1: the length is the two bytes after the version, in network byte order.
    const high: usize = input[constants.record_length_offset];
    const low: usize = input[constants.record_length_offset + 1];
    const declared: usize = (high << @bitSizeOf(u8)) | low;
    if (declared < constants.record_tag_len) return null;
    const total = header_len + declared;
    if (input.len < total) return null;
    return .{ .content = content, .body_len = declared - constants.record_tag_len, .total_len = total };
}

/// Writes one record: the header RFC 9846 §5.1 sizes, the body, and the tag an AEAD would add.
fn write_record(output: []u8, content: ContentType, body: []const u8) error{NoSpaceLeft}!usize {
    const total = header_len + body.len + constants.record_tag_len;
    if (output.len < total or total - header_len > tls_provider.constants.protocol.record_ciphertext_len_max) return error.NoSpaceLeft;
    @memcpy(output[header_len .. header_len + body.len], body);
    return frame(output, content, body.len);
}

/// Moves each record's body to its place among the records, the last record first, so no body is
/// written over before it moves. Each record but the last carries the most plaintext.
fn seal_in_place(output: []u8, plaintext_len: usize) usize {
    const limit = tls_provider.constants.protocol.record_plaintext_len_max;
    const stride = header_len + limit + constants.record_tag_len;
    const count = (plaintext_len - 1) / limit + 1;
    var written: usize = 0;
    // Bounded: one pass for each record.
    for (0..count) |back| {
        const index = count - 1 - back;
        const body_len = if (back == 0) plaintext_len - index * limit else limit;
        const record = output[index * stride ..];
        @memmove(record[header_len..][0..body_len], output[header_len + index * limit ..][0..body_len]);
        written += frame(record, .application_data, body_len);
    }
    return written;
}

/// Writes the header and the tag of a record whose body lies at `output[header_len..]`.
fn frame(output: []u8, content: ContentType, body_len: usize) usize {
    const declared = body_len + constants.record_tag_len;
    const total = header_len + declared;
    output[constants.record_content_type_offset] = @intFromEnum(content);
    // RFC 9846 §5.1: legacy_record_version is 0x0303 on every record after the first flight.
    output[constants.record_version_offset] = constants.record_legacy_version_octet;
    output[constants.record_version_offset + 1] = constants.record_legacy_version_octet;
    output[constants.record_length_offset] = @intCast(declared >> @bitSizeOf(u8));
    output[constants.record_length_offset + 1] = @truncate(declared);
    @memset(output[header_len + body_len .. total], 0);
    return total;
}

/// The plaintext that records of the most plaintext, and one shorter record after them, carry in
/// `output_len` bytes.
fn plaintext_fitting(output_len: usize) usize {
    const overhead = header_len + constants.record_tag_len;
    const full_len = tls_provider.constants.protocol.record_plaintext_len_max + overhead;
    return output_len / full_len * tls_provider.constants.protocol.record_plaintext_len_max + (output_len % full_len) -| overhead;
}

/// Writes one application-data record whose body is `first` and then `second`.
fn write_record_parts(output: []u8, first: []const u8, second: []const u8) error{NoSpaceLeft}!usize {
    const body_len = first.len + second.len;
    if (output.len < header_len + body_len + constants.record_tag_len) return error.NoSpaceLeft;
    @memcpy(output[header_len..][0..first.len], first);
    @memcpy(output[header_len + first.len ..][0..second.len], second);
    return frame(output, .application_data, body_len);
}

/// Writes one application-data record around `body`, for a check that builds a stream by hand.
pub fn write_application_record(output: []u8, body: []const u8) error{NoSpaceLeft}!usize {
    return write_record(output, .application_data, body);
}

/// What a record holds, in the terms colibri's vtable reports (RFC 9846 §5.1, §4).
fn classify(content: ContentType, body: []const u8) tls_provider.Content {
    return switch (content) {
        // RFC 9846 §5.1 permits an empty record of application data, which carries no data.
        .application_data => if (body.len == 0) .without_data else .application_data,
        .alert => .alert,
        .handshake => classify_handshake(body),
    };
}

/// The handshake message a post-handshake record holds (RFC 9846 §4).
fn classify_handshake(body: []const u8) tls_provider.Content {
    if (body.len == 0) return .without_data;
    // RFC 9113 §9.2.3 names the three a post-handshake record may hold, and CertificateRequest is
    // the one an HTTP/2 client must refuse. A NewSessionTicket and a KeyUpdate carry no data.
    return switch (body[0]) {
        @intFromEnum(HandshakeType.certificate_request) => .certificate_request,
        else => .without_data,
    };
}

const testing = std.testing;

test "a record carries the sizes RFC 9846 §5.1 gives it, and round-trips its body" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    var output: [64]u8 = undefined;
    @memcpy(output[header_len..][0..5], "hello");
    const written = try NullProvider.encrypt_record(@ptrCast(&endpoint), &output, 5);
    // Five bytes of header, five of body, sixteen of tag.
    try testing.expectEqual(header_len + 5 + constants.record_tag_len, written);
    var plaintext: [64]u8 = undefined;
    const opened = try NullProvider.decrypt_record(@ptrCast(&endpoint), output[0..written], &plaintext);
    try testing.expectEqual(written, opened.consumed);
    try testing.expectEqualStrings("hello", plaintext[0..opened.plaintext_len]);
    try testing.expectEqual(tls_provider.Content.application_data, opened.content);
}

test "§5.1: an empty record of application data carries no data" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    var output: [64]u8 = undefined;
    const written = try write_application_record(&output, "");
    var plaintext: [64]u8 = undefined;
    const opened = try NullProvider.decrypt_record(@ptrCast(&endpoint), output[0..written], &plaintext);
    try testing.expectEqual(written, opened.consumed);
    try testing.expectEqual(0, opened.plaintext_len);
    try testing.expectEqual(tls_provider.Content.without_data, opened.content);
}

test "a record that is not whole yet is incomplete, not an error" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    var output: [64]u8 = undefined;
    const written = try write_application_record(&output, "hello");
    var plaintext: [64]u8 = undefined;
    for (0..written) |cut| {
        const opened = try NullProvider.decrypt_record(@ptrCast(&endpoint), output[0..cut], &plaintext);
        try testing.expectEqual(tls_provider.Content.incomplete, opened.content);
        try testing.expectEqual(0, opened.consumed);
    }
}

test "§4: the handshake message type decides what a post-handshake record holds" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    var output: [64]u8 = undefined;
    var plaintext: [64]u8 = undefined;
    const cases = [_]struct { HandshakeType, tls_provider.Content }{
        .{ .new_session_ticket, .without_data },
        .{ .key_update, .without_data },
        .{ .certificate_request, .certificate_request },
    };
    for (cases) |case| {
        const body = [_]u8{@intFromEnum(case[0])};
        const written = try write_record(&output, .handshake, &body);
        const opened = try NullProvider.decrypt_record(@ptrCast(&endpoint), output[0..written], &plaintext);
        try testing.expectEqual(case[1], opened.content);
    }
}

test "the handshake completes after the scripted flights, and nothing is negotiated before" {
    NullProvider.install();
    var endpoint: NullProvider = .{ .flights_unsent = 1, .flights_expected = 1 };
    const view = endpoint.provider();
    // RFC 7301 §3.1: in TLS 1.3 the selected protocol arrives in EncryptedExtensions, so there is
    // no answer before the handshake finishes.
    try testing.expect(!view.handshake_complete());
    try testing.expect(!view.negotiated_h2());
    try testing.expectEqual(null, view.negotiated_parameters());
    var output: [64]u8 = undefined;
    const written = try view.handshake_write(&output, 0);
    try testing.expect(written > 0);
    try testing.expectEqual(written, try view.handshake_read(output[0..written], 0));
    try testing.expect(view.handshake_complete());
    try testing.expect(view.negotiated_h2());
    try testing.expectEqual(
        tls_provider.constants.protocol.version_tls_1_3,
        view.negotiated_parameters().?.version,
    );
}

test "§6.1: close_notify is written once and reports itself as the peer's alert" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    const view = endpoint.provider();
    var output: [64]u8 = undefined;
    const written = try view.send_close_notify(&output);
    try testing.expect(written > 0);
    // RFC 9846 §6.1: sending it twice is not required, and the second call writes nothing.
    try testing.expectEqual(0, try view.send_close_notify(&output));
    var plaintext: [64]u8 = undefined;
    const opened = try view.decrypt_record(output[0..written], &plaintext);
    try testing.expectEqual(tls_provider.Content.alert, opened.content);
    try testing.expectEqual(@intFromEnum(tls_provider.Alert.close_notify), plaintext[0]);
}

test "the exporter is the member a provider without one refuses" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    const view = endpoint.provider();
    var secret: [32]u8 = undefined;
    // RFC 9846 §7.5 standardises the interface without obliging a stack to offer it.
    try testing.expectEqual(
        error.Unsupported,
        view.export_keying_material("label", null, &secret),
    );
}

test "§4.7.3: the last key update is written, and the one past the cap is refused" {
    NullProvider.install();
    var endpoint: NullProvider = .{ .key_updates_sent = tls_provider.constants.protocol.key_updates_max - 1 };
    const view = endpoint.provider();
    var output: [tls_provider.constants.protocol.record_write_len_min]u8 = undefined;
    const written = try view.initiate_key_update(.update_not_requested, &output);
    try testing.expect(written > 0);
    try testing.expectEqual(tls_provider.constants.protocol.key_updates_max, endpoint.key_updates_sent);
    try testing.expectError(
        error.EpochExhausted,
        view.initiate_key_update(.update_requested, &output),
    );
    // The refusal leaves the count and the connection as they were: records still go out.
    try testing.expectEqual(tls_provider.constants.protocol.key_updates_max, endpoint.key_updates_sent);
    @memcpy(output[header_len..][0.."after".len], "after");
    try testing.expect(try view.encrypt_record(&output, "after".len) > "after".len);
}

test "§4.7.3: a key update that does not fit counts nothing" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    const view = endpoint.provider();
    var output: [header_len]u8 = undefined;
    try testing.expectError(
        error.NoSpaceLeft,
        view.initiate_key_update(.update_not_requested, &output),
    );
    try testing.expectEqual(0, endpoint.key_updates_sent);
}

test "decision 139: two parts go out in the records encrypt_record writes for the two joined" {
    NullProvider.install();
    var endpoint: NullProvider = .{};
    const provider = endpoint.provider();
    const head = "HEAD";
    const data: [tls_provider.constants.protocol.record_plaintext_len_max]u8 = @splat('x');
    var output: [2 * (tls_provider.constants.protocol.record_plaintext_len_max + header_len + constants.record_tag_len)]u8 = undefined;
    const written = try provider.encrypt_parts(head, &data, &output);
    // The first record is full, so the head's bytes push the data's last four into a second.
    const first = read_record(output[0..written]).?;
    try testing.expectEqual(tls_provider.constants.protocol.record_plaintext_len_max, first.body_len);
    try testing.expectEqualStrings(head, output[header_len..][0..head.len]);
    const second = read_record(output[first.total_len..written]).?;
    try testing.expectEqual(head.len, second.body_len);
    try testing.expectEqual(written, first.total_len + second.total_len);
    // An output one byte short of the two seals nothing.
    const fits = provider.writable_len(written);
    try testing.expectEqual(head.len + data.len, fits);
    try testing.expectError(error.NoSpaceLeft, provider.encrypt_parts(head, &data, output[0 .. written - 1]));
}
