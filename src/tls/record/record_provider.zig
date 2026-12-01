//! A record-mode chapulin session behind colibri's `tls_provider.Provider` (decision 94): the calls
//! h2 and h11 make on a connection's records, written once for both roles, because chapulin's
//! client and server sessions answer the same record calls (`read`, `seal`, `end`).
//!
//! chapulin opens and seals a record where it lies (chapulin's decisions 247 and 248). `open`
//! opens a record in the caller's input and copies its plaintext out, and `seal` seals the
//! plaintext where the caller wrote it in the output (decision 182).
//!
//! chapulin's `read` opens one whole record. A KeyUpdate that asks for an answer leaves the answer
//! owed in chapulin's session. chapulin's `seal` writes it beside the next records of data, and
//! `seal_in_place` moves it in front of them. RFC 9846 §4.7.3 requires the keys that the answer
//! replaces to protect it. One answer serves every KeyUpdate that asked, read since the last
//! answer (chapulin's decision 138). A NewSessionTicket and a KeyUpdate produce no plaintext, and
//! RFC 9113 §9.2.3 permits both after the handshake.
//!
//! Each vtable member is a one-line call into a function below that takes the role's session
//! as `anytype`: a `Client` or a `Server` of `record.zig`, each with `session` and `state`.
const std = @import("std");
const assert = std.debug.assert;
const tls_provider = @import("tls_provider");
const chapulin = @import("stdx").crypto.tls;

const c = chapulin.c;
const provider_module = tls_provider.provider;

/// Room for what a `read` sends: the alert a failed read raises (RFC 9846 §6). chapulin's `seal`
/// writes the answer to a KeyUpdate, so a `read` sends nothing else.
pub const owed_len_max = chapulin.alert_record_len;

/// RFC 9846 §4.3.1: chapulin speaks TLS 1.3 and nothing else.
const tls_1_3 = tls_provider.constants.protocol.version_tls_1_3;

/// What the provider keeps beside chapulin's session.
pub const State = struct {
    /// The alert chapulin sent from inside a failed `read`, which `handshake_write` writes whole.
    owed: [owed_len_max]u8 = undefined,
    owed_len: usize = 0,
    /// The peer's close_notify, which `take_alert` reports once (RFC 9846 §6.1).
    pending_alert: ?tls_provider.AlertReport = null,
    /// Whether `take_alert` has reported the fatal alert the peer sent, and the one this side sent.
    received_taken: bool = false,
    sent_taken: bool = false,
    /// Whether this side's close_notify has gone out (RFC 9846 §6.1).
    closed: bool = false,
    /// Whether the handshake completed, which a closed session still did.
    completed: bool = false,
    /// The bytes a failed `handshake` wrote at the front of its output (RFC 9846 §6.2).
    failure_written: usize = 0,
    /// Whether chapulin may owe the peer a KeyUpdate, which its next `seal` writes (RFC 9846
    /// §4.7.3). `open` sets it on a record that carries no data, as a KeyUpdate's is, and a seal
    /// clears it. Every record after the handshake reaches `open` (chapulin's decision 247).
    key_update_may_be_owed: bool = false,
    /// Records sealed under the current write key. chapulin changes an AES-GCM key before a write
    /// whose records would pass `REC_AES_GCM_RECORDS_MAX` (RFC 9846 §5.5).
    records_sealed: u64 = 0,
};

/// Records sealed under one AES-GCM write key past which `writable` keeps room for the KeyUpdate
/// of the key's change: half of chapulin's `REC_AES_GCM_RECORDS_MAX` (RFC 9846 §5.5). The other
/// half holds the records of any one output, and the few that chapulin seals outside `seal`,
/// such as a server's tickets.
const records_before_key_change: u64 = aes_gcm_records_max >> 1;
/// The records one AES-GCM write key seals at most (chapulin's `public_sizes.h`).
const aes_gcm_records_max: u64 = c.REC_AES_GCM_RECORDS_MAX;
/// The bytes chapulin adds to each record's plaintext: its header, its content type and its tag
/// (RFC 9846 §5.2). chapulin pads no record.
const record_overhead: usize = c.REC_OVERHEAD;
/// The fewest bytes a sealed record takes: chapulin's overhead of a record, and one byte of
/// plaintext.
const record_len_min: usize = record_overhead + 1;

comptime {
    // Decision 182: the caller writes the plaintext after a record's header, where chapulin seals it.
    assert(chapulin.plaintext_offset == tls_provider.constants.protocol.record_header_len);
    // RFC 9846 §4.7.3: the KeyUpdate chapulin writes is the record colibri keeps room for.
    assert(chapulin.key_update_record_len == tls_provider.constants.protocol.key_update_record_len);
}

/// The vtable for a role's session type `Held`.
pub fn Provider(comptime Held: type) type {
    return struct {
        pub const vtable: tls_provider.VTable = .{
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

        fn held(context: *anyopaque) *Held {
            return @ptrCast(@alignCast(context));
        }

        fn held_const(context: *const anyopaque) *const Held {
            return @ptrCast(@alignCast(context));
        }

        fn handshake_write(context: *anyopaque, output: []u8, now_ns: u64) provider_module.HandshakeWriteError!usize {
            _ = now_ns;
            return hand_over(&held(context).state, output);
        }

        fn encrypt_record(context: *anyopaque, output: []u8, plaintext_len: usize) provider_module.SealError!usize {
            return seal(held(context), output, plaintext_len);
        }

        fn writable_len(context: *const anyopaque, output_len: usize) usize {
            return writable(held_const(context), output_len);
        }

        fn encrypt_parts(context: *anyopaque, head: []const u8, data: []const u8, output: []u8) provider_module.SealError!usize {
            return seal_parts(held(context), head, data, output);
        }

        fn decrypt_record(context: *anyopaque, input: []u8, plaintext: []u8) provider_module.OpenError!provider_module.Opened {
            return open(held(context), input, plaintext);
        }

        fn negotiated_alpn(context: *const anyopaque) ?[]const u8 {
            return selected_protocol(held_const(context));
        }

        fn handshake_complete(context: *const anyopaque) bool {
            return held_const(context).state.completed;
        }

        fn negotiated_parameters(context: *const anyopaque) ?tls_provider.Negotiated {
            return parameters(held_const(context));
        }

        fn take_alert(context: *anyopaque) ?tls_provider.AlertReport {
            return next_alert(held(context));
        }

        fn send_close_notify(context: *anyopaque, output: []u8) provider_module.CloseError!usize {
            return close_notify(held(context), output);
        }

        fn export_keying_material(context: *anyopaque, label: []const u8, context_value: ?[]const u8, output: []u8) provider_module.ExportError!void {
            return export_material(held(context), label, context_value, output);
        }
    };
}

/// RFC 9846 §4.7: after the handshake, tickets and KeyUpdates ride records, which `read` opens, so
/// colibri hands over no handshake bytes.
fn handshake_read(context: *anyopaque, input: []const u8, now_ns: u64) provider_module.HandshakeReadError!usize {
    _ = .{ context, input, now_ns };
    return 0;
}

/// chapulin has no call that starts a record-mode KeyUpdate. Its `seal` answers the peer's.
fn initiate_key_update(context: *anyopaque, request: provider_module.KeyUpdateRequest, output: []u8) provider_module.KeyUpdateError!usize {
    _ = .{ context, request, output };
    // RFC 9846 §4.7.3: a KeyUpdate this side starts, which chapulin's record mode sends none of.
    return error.Unsupported;
}

/// The alert chapulin sent from inside a failed `read`, whole, or nothing when `output` cannot
/// hold it.
fn hand_over(state: *State, output: []u8) provider_module.HandshakeWriteError!usize {
    if (state.owed_len > output.len) return error.NoSpaceLeft;
    const written = state.owed_len;
    @memcpy(output[0..written], state.owed[0..written]);
    state.owed_len = 0;
    return written;
}

/// The most plaintext `seal_in_place` seals into `output_len` bytes. chapulin's `writable_len`
/// counts no KeyUpdate, which its `seal` writes beside the records (chapulin's decision 248), so
/// the room for one comes off first when a seal may write one. A seal asks once, and
/// `seal_in_place` takes the answer.
fn writable(role: anytype, output_len: usize) usize {
    // One output holds fewer records than a key has left once `records_before_key_change` passed.
    assert(output_len / record_len_min < aes_gcm_records_max - records_before_key_change);
    if (!key_update_possible(role)) return role.session.writable_len(output_len);
    if (output_len <= chapulin.key_update_record_len) return 0;
    return role.session.writable_len(output_len - chapulin.key_update_record_len);
}

/// Whether the next seal may write a KeyUpdate: the answer to a request the peer may have sent
/// (RFC 9846 §4.7.3), or the change of an AES-GCM write key near its limit (RFC 9846 §5.5).
fn key_update_possible(role: anytype) bool {
    if (role.state.key_update_may_be_owed) return true;
    // ChaCha20-Poly1305's key has no such limit here (chapulin's `public_sizes.h`).
    const suite = role.session.suite() orelse return false;
    if (suite == .chacha20_poly1305_sha256) return false;
    return role.state.records_sealed >= records_before_key_change;
}

/// Seals the `pt_len` bytes the caller wrote at `output[plaintext_offset..]`, all or none (RFC 9846
/// §5.2). `writable` sized them with room for the KeyUpdate chapulin may owe the peer. Empty
/// plaintext writes nothing, and the answer stays owed.
fn seal(role: anytype, output: []u8, pt_len: usize) provider_module.SealError!usize {
    if (pt_len == 0) return 0;
    const writable_len = writable(role, output.len);
    // RFC 9846 §5.2: the records do not fit, and a later call seals them whole.
    if (pt_len > writable_len) return error.NoSpaceLeft;
    return seal_in_place(role, output, pt_len, writable_len);
}

/// Seals `head` and then `data` as one run of plaintext, whole or not at all (decision 139):
/// `seal`'s records for the two joined. Each part is copied once, into the output where its
/// records go, as chapulin's `seal` takes it (chapulin's decision 248).
fn seal_parts(role: anytype, head: []const u8, data: []const u8, output: []u8) provider_module.SealError!usize {
    assert(head.len > 0);
    const writable_len = writable(role, output.len);
    // RFC 9846 §5.2: what does not fit `output` is sealed whole by a later call.
    if (head.len + data.len > writable_len) return error.NoSpaceLeft;
    const run = output[chapulin.plaintext_offset..];
    @memcpy(run[0..head.len], head);
    @memcpy(run[head.len..][0..data.len], data);
    return seal_in_place(role, output, head.len + data.len, writable_len);
}

/// Seals the `pt_len` bytes of plaintext at `output[plaintext_offset..]` where they lie, and
/// returns the bytes written. A KeyUpdate that chapulin's `seal` writes beside the records goes
/// in front of them: the answer a peer's request owes (RFC 9846 §4.7.3), or the change of an
/// AES-GCM write key at its limit (RFC 9846 §5.5). `writable_len`, which `writable` gave for
/// `output`, left room for it: the records take `pt_len` and each record's overhead, whatever
/// room chapulin is given.
fn seal_in_place(role: anytype, output: []u8, pt_len: usize, writable_len: usize) provider_module.SealError!usize {
    const key_update_len = chapulin.key_update_record_len;
    assert(pt_len > 0 and pt_len <= writable_len);
    var key_update: [key_update_len]u8 = undefined;
    // RFC 9846 §6.1: a session that closed or failed seals nothing more.
    const sealed = role.session.seal(output, pt_len, &key_update) catch return error.TlsFailed;
    assert(sealed.records.ptr == output.ptr and sealed.records.len > pt_len);
    const state = &role.state;
    // The seal wrote the answer a request owed, or the peer asked for none.
    state.key_update_may_be_owed = false;
    const records = record_count(sealed.records.len, pt_len);
    if (sealed.side.len == 0) {
        state.records_sealed += records;
        return sealed.records.len;
    }
    // The KeyUpdate changed the write key, and the records went out under the next one.
    state.records_sealed = records;
    // `writable` kept room for it, since `key_update_possible` answered true.
    assert(sealed.side.len + sealed.records.len <= output.len);
    @memmove(output[sealed.side.len..][0..sealed.records.len], sealed.records);
    @memcpy(output[0..sealed.side.len], sealed.side);
    return sealed.side.len + sealed.records.len;
}

/// The records that chapulin sealed of `pt_len` bytes of plaintext, in `records_len` bytes. Each
/// record adds `record_overhead` bytes to its plaintext, so the records take `pt_len` bytes and
/// `record_overhead` for each record (chapulin's `ch_seal_in_place`).
fn record_count(records_len: usize, pt_len: usize) u64 {
    assert(records_len > pt_len);
    const overhead_len = records_len - pt_len;
    assert(overhead_len % record_overhead == 0);
    return overhead_len / record_overhead;
}

/// Opens the record at the front of `input` where it lies, and says what it held. Its plaintext is
/// copied into `plaintext`, and its bytes in `input` are the caller's to drop (decision 182).
fn open(role: anytype, input: []u8, plaintext: []u8) provider_module.OpenError!provider_module.Opened {
    const whole = c.ch_tcp_whole_len(input.ptr, input.len);
    // RFC 9846 §5.1: a record not yet whole is incomplete, and chapulin never reads it.
    if (whole == 0) return .{ .consumed = 0, .plaintext_len = 0, .content = .incomplete };
    // RFC 9846 §5.2: a record's plaintext is shorter than what follows its header, so a buffer
    // that long holds all of it and chapulin keeps none back.
    if (plaintext.len < whole - tls_provider.constants.protocol.record_header_len) return error.NoSpaceLeft;
    const state = &role.state;
    // A failed read ends the session, and h2 and h11 read no record after one, so nothing is owed.
    assert(state.owed_len == 0);
    // chapulin reads one record a call, and a record of the handshake before it completes not at
    // all (RFC 9846 §4): `handshake` reads those, and this read then fails with nothing changed.
    const read = role.session.read(input, &state.owed) catch |failure| {
        // The alert a failed read raised is owed to the peer (RFC 9846 §6).
        state.owed_len = role.session.reply_len();
        // RFC 9846 §4.7.3 sets no limit on a run of KeyUpdates. chapulin's decision 138 fails the
        // KeyUpdate past `CH_KEY_UPDATE_RUN_MAX` with unexpected_message, and this error names it.
        if (failure == error.KeyUpdateLimit) return error.KeyUpdates;
        // RFC 9846 §6.2: an error alert ends the connection.
        return error.TlsFailed;
    };
    // chapulin's `read` sends nothing into `reply` when it succeeds: the answer to a KeyUpdate
    // waits for `seal`. It takes at most the one record it was given (chapulin's decision 250).
    assert(read.reply_len == 0 and read.consumed <= whole);
    // RFC 9846 §6.1: chapulin answers so for the peer's close_notify, which it takes, and for any
    // record after it or after this side's own, which it does not take.
    if (read.peer_closed) {
        state.pending_alert = .{ .description = .close_notify, .origin = .peer };
        return .{ .consumed = read.consumed, .plaintext_len = 0, .content = .alert };
    }
    // A record that carries data, or none, is taken whole.
    assert(read.consumed == whole);
    if (read.plaintext.len > 0) {
        @memcpy(plaintext[0..read.plaintext.len], read.plaintext);
        return .{ .consumed = read.consumed, .plaintext_len = read.plaintext.len, .content = .application_data };
    }
    // RFC 9846 §4.7.1 and §4.7.3: a NewSessionTicket or a KeyUpdate, or an empty record of
    // application data (§5.1). A KeyUpdate may ask for an answer, which the next seal writes.
    state.key_update_may_be_owed = true;
    return .{ .consumed = read.consumed, .plaintext_len = 0, .content = .without_data };
}

/// RFC 7301 §3.1: what the handshake selected, from the list the configuration offered.
fn selected_protocol(role: anytype) ?[]const u8 {
    if (!role.state.completed) return null;
    return role.session.alpn_selected();
}

/// RFC 9846 §4.3.1 and Appendix B.4: the version and the suite the handshake selected. A client
/// of an object without AES-GCM offers ChaCha20 alone and records no suite (chapulin's
/// `ch_tls.suite`), so that is the suite it reports.
fn parameters(role: anytype) ?tls_provider.Negotiated {
    if (!role.state.completed) return null;
    const suite = role.session.suite() orelse if (aes_gcm) return null else chapulin.Suite.chacha20_poly1305_sha256;
    // RFC 9846 §4.3.8: the server's KeyShareEntry names the group, which chapulin holds once the
    // handshake completed.
    const group = role.session.group() orelse return null;
    return .{ .version = tls_1_3, .cipher_suite = @intFromEnum(suite), .group = @intFromEnum(group) };
}

/// Whether the object holds the AES-GCM suites beside ChaCha20: a server's suite order exists in
/// such a build alone (chapulin's `srv_cfg.h`).
pub const aes_gcm = @hasField(c.ch_srv_cfg, "cipher_suites");

/// The peer's close_notify, then what a failure left (RFC 9846 §6): the fatal alert the peer sent,
/// then the one this side sent, each once. chapulin sends its own alert from inside a read or a
/// write, and names both (`ch_alert_sent`, `ch_alert_received`).
fn next_alert(role: anytype) ?tls_provider.AlertReport {
    const state = &role.state;
    if (state.pending_alert) |report| {
        state.pending_alert = null;
        return report;
    }
    if (role.session.state() != .failed) return null;
    if (!state.received_taken) {
        state.received_taken = true;
        if (role.session.alert_received()) |description| return .{ .description = @enumFromInt(@intFromEnum(description)), .origin = .peer };
    }
    if (!state.sent_taken) {
        state.sent_taken = true;
        if (role.session.alert_sent()) |description| return .{ .description = @enumFromInt(@intFromEnum(description)), .origin = .local };
    }
    return null;
}

/// RFC 9846 §6.1's close_notify, once. chapulin's `end` wipes the keys whether or not the alert
/// fits, so an output too short for it is refused before chapulin is called.
fn close_notify(role: anytype, output: []u8) provider_module.CloseError!usize {
    if (role.state.closed) return 0;
    if (output.len < chapulin.alert_record_len) return error.NoSpaceLeft;
    const written = role.session.end(output) catch unreachable;
    role.state.closed = true;
    return written;
}

/// Why `fail` sent no alert.
pub const FailError = error{
    /// The alert is not one of RFC 9846 §6.2's error alerts: close_notify and user_canceled end a
    /// connection in order (§6.1), and no other value names an alert. The session is as it was.
    NotErrorAlert,
    /// The handshake has not completed, or the session already closed or failed, and chapulin
    /// sends an alert on a connected session alone. The session is as it was.
    NotConnected,
    /// `output` holds fewer than `alert_record_len` bytes. The session is as it was.
    NoSpaceLeft,
    /// The write key seals no more records (RFC 9846 §5.5), so no alert went out. The session
    /// failed all the same.
    KeyExhausted,
};

/// RFC 9846 §6.2's fatal alert `description` names, for an error the caller found itself, and then the
/// session fails. chapulin wipes the keys once it is called, so an output too short for the alert
/// is refused before chapulin is called, as `close_notify` refuses one.
pub fn fail(role: anytype, description: tls_provider.Alert, output: []u8) FailError!usize {
    if (output.len < chapulin.alert_record_len) return error.NoSpaceLeft;
    const written = role.session.fail(@enumFromInt(@intFromEnum(description)), output) catch |failure| return switch (failure) {
        // RFC 9846 §6.2: chapulin takes the error alerts alone, and the session stays as it was.
        error.Invalid => error.NotErrorAlert,
        // RFC 9846 §6: no alert is sent on a session that is not connected.
        error.Proto => error.NotConnected,
        // RFC 9846 §5.5: a key past its limit seals nothing more.
        error.Cap => error.KeyExhausted,
    };
    assert(written > 0 and written <= chapulin.alert_record_len);
    return written;
}

/// RFC 9846 §7.5's exporter, which the TCP object offers (`EXPORTER=on`).
fn export_material(role: anytype, label: []const u8, context_value: ?[]const u8, output: []u8) provider_module.ExportError!void {
    // RFC 9846 §7.5: the exporter secret exists once the handshake completes.
    if (role.session.state() != .connected) return error.HandshakeIncomplete;
    // RFC 9846 §7.5: the exporter's output, which chapulin bounds at `CH_EXPORT_MAX` bytes.
    if (output.len > c.CH_EXPORT_MAX) return error.OutputTooLong;
    if (output.len == 0) return;
    var storage: [c.CH_EXPORT_LABEL_MAX + 1]u8 = undefined;
    // RFC 9846 §7.5: a label chapulin cannot take as a C string has no exporter here.
    const terminated = label_string(label, &storage) orelse return error.Unsupported;
    // RFC 9846 §7.5: chapulin refuses what its exporter cannot derive.
    role.session.export_keying_material(terminated, context_value orelse &.{}, output) catch return error.Unsupported;
}

/// chapulin takes an exporter label as a C string of at most `CH_EXPORT_LABEL_MAX` bytes. A longer
/// label, or one holding a zero byte, which C would end early, is one this provider has no
/// exporter for.
fn label_string(label: []const u8, storage: *[c.CH_EXPORT_LABEL_MAX + 1]u8) ?[:0]const u8 {
    if (label.len > c.CH_EXPORT_LABEL_MAX) return null;
    if (std.mem.indexOfScalar(u8, label, 0) != null) return null;
    @memcpy(storage[0..label.len], label);
    storage[label.len] = 0;
    return storage[0..label.len :0];
}
