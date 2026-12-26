//! The TLS provider vtable in record mode, which serves h2 (decision 8). No production
//! implementation is in this tree and none ever will be: colibri never links a TLS stack, never
//! holds a private key and never chooses a cipher suite (CLAUDE.md non-negotiable 2).
//!
//! The shape is a context pointer and a read-only table of function pointers. Two words per
//! connection, and the table sits in read-only data however many connections share it. The
//! alternative, a comptime interface parameterised on the implementation, was rejected: it would
//! make `h2.Connection` generic, and decision 35 requires one connection size to pin with a
//! comptime assert.
//!
//! Every member is mandatory, so colibri never compares a function pointer against null and
//! invariant 6's rule that no branch reads a pointer value stays intact. A provider without an
//! exporter supplies one that answers `error.Unsupported`.
//!
//! Every byte lives in a slice the caller owns. colibri declares no TLS buffer of its own and
//! names only the smallest sizes that never refuse (`constants.zig`). Both handshake members take
//! the instant as a parameter, because a certificate's validity period needs one and no source
//! file in this repository may read a clock (non-negotiable 3).
const std = @import("std");
const constants = @import("constants.zig");
const alert = @import("alert.zig");

const Alert = alert.Alert;
const AlertReport = alert.AlertReport;

/// Why a provider refused the peer's handshake bytes. One error, because there is one recovery:
/// RFC 9846 §6 forbids sending or receiving data after an error alert, so colibri closes.
pub const HandshakeReadError = error{TlsFailed};

/// Why a provider did not write the handshake bytes it has to send.
pub const HandshakeWriteError = error{
    /// The provider gave up while producing its flight (RFC 9846 §6).
    TlsFailed,
    /// The output is shorter than `constants.protocol.record_write_len_min`. Nothing was written and no
    /// provider state moved.
    NoSpaceLeft,
};

/// Why a provider did not protect a record.
pub const SealError = error{
    TlsFailed,
    /// The plaintext is longer than `writable_len(output.len)`: the output cannot hold its records
    /// and the KeyUpdate the provider has to send, if any (RFC 9846 §5.2). Nothing was written, and
    /// the answer stays unsent.
    NoSpaceLeft,
    /// There are no application traffic keys yet: RFC 9846 §7.1 derives them from the transcript
    /// through the Finished. colibri asserts `handshake_complete` before it calls, so a provider
    /// answering this is failing closed on a defect of colibri's.
    HandshakeIncomplete,
    /// RFC 9846 §5.5's usage limit for the AEAD is reached. §5.5 requires the provider to close
    /// or update before this, so it is a backstop: the recovery is `initiate_key_update` and a
    /// retry, which is why it is not `TlsFailed`. When that call answers `EpochExhausted`, no
    /// update is left and the connection has to close.
    KeyExhausted,
};

/// Why a provider did not open a record.
pub const OpenError = error{
    /// RFC 9846 §5.2: the record failed to decrypt or its length is past what §5.1 permits, or
    /// the provider refused what the record held. The provider has raised the alert and
    /// `take_alert` names it.
    TlsFailed,
    /// The plaintext buffer cannot hold the record's fragment (RFC 9846 §5.1).
    NoSpaceLeft,
    /// A protected record arrived before the keys that open it exist (RFC 9846 §7.1).
    HandshakeIncomplete,
    /// The peer sent more KeyUpdates in a row than the provider reads, with no record of data
    /// between them. RFC 9846 §4.7.3 sets no such limit. The provider raised an alert,
    /// `take_alert` names it, and `handshake_write` writes it. The connection ends, as for
    /// `TlsFailed`.
    KeyUpdates,
};

/// Why a provider did not write a `close_notify` (RFC 9846 §6.1).
pub const CloseError = error{NoSpaceLeft};

/// Why a provider did not update its keys (RFC 9846 §4.7.3).
pub const KeyUpdateError = error{
    TlsFailed,
    NoSpaceLeft,
    /// RFC 9846 §4.7.3 permits KeyUpdate only after the sender's Finished.
    HandshakeIncomplete,
    /// The provider does not offer key updates.
    Unsupported,
    /// RFC 9846 §4.7.3: this sender has made `constants.protocol.key_updates_max` key updates, and one more
    /// would pass the cap. Nothing was written and the sending keys did not change, so the
    /// connection goes on under them. It is not `TlsFailed`, which ends the connection, and not
    /// `Unsupported`, which says the provider offers no key updates at all.
    EpochExhausted,
};

/// Why a provider did not export keying material (RFC 9846 §7.5).
pub const ExportError = error{
    /// The exporter derives from `exporter_master_secret`, which exists after the server's
    /// Finished (RFC 9846 §7.5).
    HandshakeIncomplete,
    /// RFC 9846 §7.5 standardises the interface without obliging a stack to offer it, and every
    /// member of this vtable is mandatory, so a provider without an exporter answers this.
    Unsupported,
    /// The output is longer than one HKDF-Expand produces, 255 hash lengths (RFC 5869 §2.3). The
    /// provider enforces it, because the negotiated hash is private to it.
    OutputTooLong,
};

/// What a seal of bytes the caller holds took and wrote, as the client's `seal_content` reports it.
pub const Sealed = struct {
    /// Bytes of the plaintext that went into records, at most
    /// `constants.protocol.record_plaintext_len_max` per record (RFC 9846 §5.1).
    consumed: usize,
    /// Bytes of the output the records occupy.
    written: usize,
};

/// What one record held, which only the provider can see once the record is protected. This is
/// what makes RFC 9113 §9.2.3 enforceable without colibri owning any TLS.
pub const Content = enum {
    /// No whole record was present: nothing was consumed and nothing was written.
    incomplete,
    /// The h2 byte stream. colibri reads the plaintext only for this one.
    application_data,
    /// A whole record that held no application data and no alert: a NewSessionTicket, a
    /// KeyUpdate, or an empty record of application data. RFC 9113 §9.2.3 permits the first two,
    /// and RFC 9846 §5.1 permits the third. h2 and h11 count each against
    /// `core.constants.limits.records_without_data_max`.
    ///
    /// A KeyUpdate may ask for an answer (RFC 9846 §4.7.3), which the next `encrypt_record` writes
    /// in front of its records. A provider at §4.7.3's cap ignores the request and writes no
    /// answer, as that section says it SHOULD, and the connection continues.
    without_data,
    /// RFC 9113 §9.2.3: an HTTP/2 client MUST treat a post-handshake CertificateRequest as a
    /// connection error of type PROTOCOL_ERROR.
    certificate_request,
    /// `take_alert` names it. RFC 9846 §6 forbids data after an error alert.
    alert,
};

/// What `decrypt_record` opened.
pub const Opened = struct {
    /// Bytes of the input the record occupied, its header and tag included. 0 when no whole
    /// record was present, and `content` is then `.incomplete`.
    consumed: usize,
    /// Bytes written into the plaintext buffer.
    plaintext_len: usize,
    /// What the record held.
    content: Content,
};

/// What the handshake selected (RFC 9846 §4.3.1, Appendix B.1 and B.4). RFC 9113 §9.2 puts rules
/// on both, and no other member reports them (decision 43).
pub const Negotiated = struct {
    /// The version codepoint: 0x0304 for TLS 1.3, 0x0303 for TLS 1.2 (RFC 9846 Appendix B.1).
    version: u16,
    /// The cipher suite codepoint (RFC 9846 Appendix B.4).
    cipher_suite: u16,
    /// The NamedGroup codepoint of the key exchange: the group of the server's KeyShareEntry (RFC
    /// 9846 §4.3.8), such as 0x11EC for X25519MLKEM768, 0x001D for x25519 and 0x0017 for
    /// secp256r1 (RFC 9846 §4.3.7).
    group: u16,
};

/// Whether `suite` is one of the three colibri admits (RFC 9846 Appendix B.4, decision 45).
pub fn cipher_suite_admitted(suite: u16) bool {
    for (constants.policy.cipher_suites_admitted) |admitted| {
        if (suite == admitted) return true;
    }
    return false;
}

/// Whether the peer is asked to update its own keys in turn (RFC 9846 §4.7.3). The values are
/// the RFC's.
pub const KeyUpdateRequest = enum(u8) {
    update_not_requested = 0,
    update_requested = 1,
};

/// The calls colibri makes on a TLS stack it does not own. Decision 8 fixes this list.
pub const VTable = struct {
    /// Gives the provider the peer's bytes and returns how many it consumed. It consumes whole
    /// records only, so input holding no whole record returns 0, which is not an error.
    handshake_read: *const fn (context: *anyopaque, input: []const u8, now_ns: u64) HandshakeReadError!usize,

    /// Writes the handshake bytes the provider has to send and returns how many. 0 means it has
    /// nothing to send. After the handshake the only bytes it has to send are the alert of a record
    /// that failed (RFC 9846 §6). `encrypt_record` writes the answer to a peer's KeyUpdate
    /// (§4.7.3).
    handshake_write: *const fn (context: *anyopaque, output: []u8, now_ns: u64) HandshakeWriteError!usize,

    /// Protects the `plaintext_len` bytes the caller wrote at
    /// `output[constants.protocol.record_header_len..]` where they lie, as one or more records
    /// from `output[0]` (RFC 9846 §5.2, decision 182). It seals all of them or none: the caller
    /// sizes them by `writable_len(output.len)` first. It returns the bytes written, so a whole
    /// pass of output crosses the boundary once rather than once per record.
    ///
    /// When the peer asked for a KeyUpdate, the output starts with this side's KeyUpdate,
    /// `update_not_requested`, under the keys it replaces (RFC 9846 §4.7.3), and the records move
    /// after it. They use the new keys. One KeyUpdate answers every request read since this side's
    /// last one, and the bytes written count it. Empty plaintext writes nothing, and the answer
    /// stays unsent.
    encrypt_record: *const fn (context: *anyopaque, output: []u8, plaintext_len: usize) SealError!usize,

    /// The most plaintext one `encrypt_record` or `encrypt_parts` seals into `output_len` bytes:
    /// the records' headers and tags, and a KeyUpdate the provider has to send (RFC 9846 §4.7.3),
    /// take the rest.
    writable_len: *const fn (context: *const anyopaque, output_len: usize) usize,

    /// Protects `head` and then `data` as one run of plaintext, in the records `encrypt_record`
    /// would write for the two joined, with no copy of them into one buffer (decision 139). It
    /// seals both whole or nothing: `error.NoSpaceLeft` when their lengths together pass
    /// `writable_len(output.len)`. It returns the bytes written, a KeyUpdate's answer included,
    /// as `encrypt_record` does.
    encrypt_parts: *const fn (context: *anyopaque, head: []const u8, data: []const u8, output: []u8) SealError!usize,

    /// Opens the record at the front of `input` where it lies, and copies its plaintext into
    /// `plaintext` (decision 182). The record's bytes then hold no ciphertext, and `consumed` gives
    /// them back to the caller. A record not yet whole, or one `plaintext` cannot hold, stays as
    /// it was. The input and the plaintext buffer never overlap, which colibri asserts at the call
    /// site.
    decrypt_record: *const fn (context: *anyopaque, input: []u8, plaintext: []u8) OpenError!Opened,

    /// The protocol the handshake selected (RFC 7301 §3.1), or null before it has one. In TLS 1.3
    /// the selection arrives in EncryptedExtensions, so null is the correct answer until the
    /// provider has decrypted that message, not an error.
    negotiated_alpn: *const fn (context: *const anyopaque) ?[]const u8,

    /// Whether the handshake has completed. RFC 9846 Appendix E.5 requires that an application be
    /// able to tell.
    handshake_complete: *const fn (context: *const anyopaque) bool,

    /// The version and cipher suite the handshake selected, or null before it has them. RFC 9113
    /// §9.2 puts a MUST on an HTTP/2 implementation to use TLS 1.2 or higher, and §9.2.2 lets an
    /// endpoint refuse a suite Appendix A prohibits, so colibri needs both codepoints
    /// (decision 43).
    negotiated_parameters: *const fn (context: *const anyopaque) ?Negotiated,

    /// The alert the provider raised or received, which the call clears, so a second call returns
    /// null. The optional is not a style choice: `close_notify` is description 0 and is the
    /// commonest alert on a healthy connection, so a zero sentinel would report every orderly
    /// close as no alert at all.
    take_alert: *const fn (context: *anyopaque) ?AlertReport,

    /// Writes the `close_notify` RFC 9846 §6.1 requires before closing the write side, and
    /// returns how many bytes. A second call returns 0, which is unambiguous because a short
    /// buffer is an error and not a count. It writes no unsent KeyUpdate first, because RFC 9846
    /// §4.7.3 requires the answer only before application data.
    send_close_notify: *const fn (context: *anyopaque, output: []u8) CloseError!usize,

    /// Writes a KeyUpdate and switches the sending keys (RFC 9846 §4.7.3). colibri never starts
    /// one on its own: RFC 9846 §5.5 puts the MUST on the sender to close or update before the
    /// AEAD limit, and only the provider counts records, so a counter here would put a branch on
    /// the per-record path.
    initiate_key_update: *const fn (context: *anyopaque, request: KeyUpdateRequest, output: []u8) KeyUpdateError!usize,

    /// RFC 9846 §7.5's exporter. The output's length is the RFC's `key_length`, so there is no
    /// separate length parameter. The context value is optional because §7.5 keeps RFC 5705's
    /// interface, which distinguishes no context from an empty one.
    export_keying_material: *const fn (
        context: *anyopaque,
        label: []const u8,
        context_value: ?[]const u8,
        output: []u8,
    ) ExportError!void,
};

/// One TLS session, as colibri sees it: state colibri never reads, and the calls it makes on it.
pub const Provider = struct {
    /// The provider's own state. colibri passes it back unchanged on every call and never
    /// dereferences it.
    context: *anyopaque,
    /// Read-only, so one table serves every connection a provider holds.
    vtable: *const VTable,

    /// True when the handshake has selected exactly the "h2" identifier RFC 9113 §3.1 defines.
    /// Anything else, a missing selection included, is the same answer: h2 does not run here.
    pub fn negotiated_h2(provider: Provider) bool {
        const selected = provider.negotiated_alpn() orelse return false;
        // RFC 9113 §3.1: "h2" is the two-byte sequence 0x68, 0x32.
        return std.mem.eql(u8, selected, &constants.protocol.alpn_h2);
    }

    // One method for each member of `VTable`, in its order, so a program never writes the context
    // (decision 158 ruling 14). Each member's comment in `VTable` says what it does.

    pub fn handshake_read(provider: Provider, input: []const u8, now_ns: u64) HandshakeReadError!usize {
        return provider.vtable.handshake_read(provider.context, input, now_ns);
    }

    pub fn handshake_write(provider: Provider, output: []u8, now_ns: u64) HandshakeWriteError!usize {
        return provider.vtable.handshake_write(provider.context, output, now_ns);
    }

    pub fn encrypt_record(provider: Provider, output: []u8, plaintext_len: usize) SealError!usize {
        return provider.vtable.encrypt_record(provider.context, output, plaintext_len);
    }

    pub fn writable_len(provider: Provider, output_len: usize) usize {
        return provider.vtable.writable_len(provider.context, output_len);
    }

    pub fn encrypt_parts(provider: Provider, head: []const u8, data: []const u8, output: []u8) SealError!usize {
        return provider.vtable.encrypt_parts(provider.context, head, data, output);
    }

    pub fn decrypt_record(provider: Provider, input: []u8, plaintext: []u8) OpenError!Opened {
        return provider.vtable.decrypt_record(provider.context, input, plaintext);
    }

    pub fn negotiated_alpn(provider: Provider) ?[]const u8 {
        return provider.vtable.negotiated_alpn(provider.context);
    }

    /// Whether the handshake has completed (RFC 9846 Appendix E.5).
    pub fn handshake_complete(provider: Provider) bool {
        return provider.vtable.handshake_complete(provider.context);
    }

    pub fn negotiated_parameters(provider: Provider) ?Negotiated {
        return provider.vtable.negotiated_parameters(provider.context);
    }

    pub fn take_alert(provider: Provider) ?AlertReport {
        return provider.vtable.take_alert(provider.context);
    }

    pub fn send_close_notify(provider: Provider, output: []u8) CloseError!usize {
        return provider.vtable.send_close_notify(provider.context, output);
    }

    pub fn initiate_key_update(provider: Provider, request: KeyUpdateRequest, output: []u8) KeyUpdateError!usize {
        return provider.vtable.initiate_key_update(provider.context, request, output);
    }

    pub fn export_keying_material(provider: Provider, label: []const u8, context_value: ?[]const u8, output: []u8) ExportError!void {
        return provider.vtable.export_keying_material(provider.context, label, context_value, output);
    }
};

test "a provider that selects h2 speaks h2, and every other answer does not" {
    const testing = std.testing;
    const Fake = struct {
        selected: ?[]const u8,
        complete: bool,

        fn alpn(context: *const anyopaque) ?[]const u8 {
            const self: *const @This() = @ptrCast(@alignCast(context));
            return self.selected;
        }
        fn done(context: *const anyopaque) bool {
            const self: *const @This() = @ptrCast(@alignCast(context));
            return self.complete;
        }
    };
    var state: Fake = .{ .selected = null, .complete = false };
    var table: VTable = undefined;
    table.negotiated_alpn = Fake.alpn;
    table.handshake_complete = Fake.done;
    const provider: Provider = .{ .context = @ptrCast(&state), .vtable = &table };
    // RFC 9113 §3.1: nothing is selected yet, so h2 does not run.
    try testing.expect(!provider.negotiated_h2());
    try testing.expect(!provider.handshake_complete());
    state.selected = "http/1.1";
    try testing.expect(!provider.negotiated_h2());
    // RFC 9113 §3.2: the "h2c" identifier is never selected.
    state.selected = "h2c";
    try testing.expect(!provider.negotiated_h2());
    state.selected = &constants.protocol.alpn_h2;
    state.complete = true;
    try testing.expect(provider.negotiated_h2());
    try testing.expect(provider.handshake_complete());
}
