//! The packet-protection vtable colibri drives for QUIC (decisions 9 and 48). No production
//! implementation is in this tree and none ever will be (CLAUDE.md non-negotiable 2).
//!
//! The suite holds every key of a connection and colibri holds none. So no member takes or returns
//! a key, a secret or an IV, and every member is about a whole packet at an encryption level
//! (RFC 9001 §4.1.4). The secrets TLS produces go from the caller's TLS provider to the caller's
//! suite where colibri cannot see them, and what colibri is told is that a level is ready.
//!
//! colibri frames and the suite protects. For `seal` colibri writes the header with the packet
//! number encoded (RFC 9000 §17.1) and the Key Phase bit taken from `key_phase`, and pads the
//! payload so the header protection sample exists (RFC 9001 §5.4.2). `open` removes header
//! protection, recovers the packet number and removes packet protection in one call, because
//! §9.5 requires the three applied together with no side channel between them, and only the code
//! that holds the key can promise that. Every rule about when is colibri's: when a level's keys
//! are discarded (§4.9), when a key update may start (§6.1) and must be answered (§6.2), when
//! the previous keys go (§6.5).
//!
//! The shape is a context pointer and a read-only table, as in `tls.Provider`, for the same
//! reasons. Every member is mandatory, so colibri never compares a function pointer against null;
//! a suite that cannot do something answers `error.Unsupported`.
const std = @import("std");
const core = @import("core");
const assert = std.debug.assert;
const constants = @import("constants.zig");

/// Which end of the connection the suite protects packets for. RFC 9001 §5.2 derives a client's
/// and a server's Initial keys from the same connection ID under different labels, so a suite
/// must know which it writes with.
pub const Role = enum {
    client,
    server,

    pub fn peer(role: Role) Role {
        return if (role == .client) .server else .client;
    }
};

/// The encryption levels colibri uses (RFC 9001 §4.1.4). 0-RTT is not one: decision 20.
///
/// The type is `core`'s, because `tls`'s QUIC mode moves handshake bytes at a level too and
/// design §3 makes `tls` and `crypto` siblings with no edge between them. These two are aliases,
/// not copies: there is one `Level` in the tree.
pub const Level = core.Level;
pub const levels_count = core.levels_count;

pub const Direction = enum(u1) { read = 0, write = 1 };

pub const directions_count = @typeInfo(Direction).@"enum".fields.len;

/// Which keys opened a 1-RTT packet (RFC 9001 §6.5). At every other level it is `current`.
pub const KeySet = enum {
    /// The keys of the phase before, kept for packets the network delayed.
    previous,
    current,
    /// The keys of the phase after: the peer has updated, and RFC 9001 §6.2 has colibri call
    /// `update_keys` before it sends the acknowledgment.
    next,
};

/// A QUIC version whose packets a suite protects (decision 108). Version 2 changes the Initial
/// salt, the HKDF labels and the Retry key and nonce of version 1 (RFC 9369 §3.3), so every packet
/// call names the version of its packet. Each value is the version's Version field (RFC 9000 §15,
/// RFC 9369 §3.1).
pub const Version = enum(u32) {
    v1 = 0x0000_0001,
    v2 = 0x6b33_43cf,
};

/// Why a suite did not install the Initial keys. It is a configuration error and never the
/// peer's fault (invariant 25).
pub const InstallError = error{
    /// The suite cannot protect Initial packets for this role, or at all. RFC 9001 §5 fixes them to
    /// AEAD_AES_128_GCM whatever TLS negotiates.
    Unsupported,
};

pub const SealError = error{
    /// The output cannot hold the header, the payload and the tag (RFC 9001 §5.3).
    NoSpaceLeft,
    /// The level's write keys were never installed, or were discarded (RFC 9001 §4.9). colibri
    /// asserts `keys_available` first, so a suite answering this is failing closed on a defect of
    /// colibri's (invariant 21).
    KeysUnavailable,
    /// RFC 9001 §6.6: the keys have protected as many packets as the AEAD's confidentiality limit
    /// permits. colibri updates the keys, or closes the connection when it cannot. A suite also
    /// answers it for a packet number that is not above the last one it sealed at the level,
    /// which RFC 9000 §12.3 forbids and no connection passes.
    ConfidentialityLimitReached,
};

pub const OpenError = error{
    /// The packet is too short to hold the sample (RFC 9001 §5.4.2), or its tag does not match.
    /// §5.5 says neither necessarily indicates a protocol error or an attack: colibri drops the
    /// packet and the connection goes on.
    Discarded,
    /// The level's read keys are not installed yet, or were discarded. RFC 9001 §5.7 lets an
    /// endpoint buffer such a packet, and forbids a client from processing a 1-RTT packet before
    /// the handshake completes even when it holds the keys.
    KeysUnavailable,
    /// RFC 9001 §6.6: more packets have failed authentication than the AEAD's integrity limit
    /// permits. colibri closes the connection with AEAD_LIMIT_REACHED.
    IntegrityLimitReached,
};

/// Why a suite did not write an address validation token (RFC 9000 §8.1.1).
pub const TokenError = error{
    /// The suite mints no Retry token, so the endpoint over it sends no Retry. A suite written
    /// for clients alone answers this, as `retry_tag_write` does.
    Unsupported,
    /// `output` is shorter than the token this suite writes.
    NoSpaceLeft,
};

/// The two connection IDs a Retry token carries (decision 55, amended). A server that sent a Retry
/// puts both in its transport parameters (RFC 9000 §7.3) and keeps no state that holds them, so
/// they travel in the token.
pub const RetryConnectionIds = struct {
    /// The Destination Connection ID of the client's first Initial, which the server sends back as
    /// original_destination_connection_id.
    original_destination: [constants.protocol.connection_id_len_max]u8 = undefined,
    original_destination_len: u8 = 0,
    /// The Source Connection ID of the Retry, which the client addresses next (§17.2.5.2) and the
    /// server sends back as retry_source_connection_id.
    retry_source: [constants.protocol.connection_id_len_max]u8 = undefined,
    retry_source_len: u8 = 0,

    pub fn init(original_destination: []const u8, retry_source: []const u8) RetryConnectionIds {
        assert(original_destination.len <= constants.protocol.connection_id_len_max);
        assert(retry_source.len <= constants.protocol.connection_id_len_max);
        var ids: RetryConnectionIds = .{
            .original_destination_len = @intCast(original_destination.len),
            .retry_source_len = @intCast(retry_source.len),
        };
        @memcpy(ids.original_destination[0..original_destination.len], original_destination);
        @memcpy(ids.retry_source[0..retry_source.len], retry_source);
        return ids;
    }

    pub fn original_destination_slice(ids: *const RetryConnectionIds) []const u8 {
        return ids.original_destination[0..ids.original_destination_len];
    }

    pub fn retry_source_slice(ids: *const RetryConnectionIds) []const u8 {
        return ids.retry_source[0..ids.retry_source_len];
    }
};

/// What the token a client's Initial returned turned out to be (RFC 9000 §8.1.2, §8.1.3).
pub const TokenCheck = union(enum) {
    /// A Retry token this suite wrote for this address, still in its lifetime, and the two
    /// connection IDs it carries.
    retry: RetryConnectionIds,
    /// A Retry token that fails: another address, a changed byte, or an expired lifetime. §8.1.2
    /// has the server close with INVALID_TOKEN.
    invalid,
    /// Not a Retry token at all. §8.1.3 has the server "proceed as if the client did not have a
    /// validated address", so it may send a Retry.
    not_retry,
};

pub const RetryTagError = error{
    /// The suite does not compute the Retry Integrity Tag. A suite written for clients alone
    /// answers this, and a server over it sends no Retry packet.
    Unsupported,
};

pub const UpdateError = error{
    /// RFC 9001 §6.1: only 1-RTT keys are ever updated, and they are not installed.
    KeysUnavailable,
    Unsupported,
};

/// Why a suite did not switch the negotiated version (RFC 9369 §4.1). colibri drops the packet
/// whose version asked for the switch, and the connection goes on in the version it had.
pub const SwitchError = error{
    /// A server asked, the switch already happened, the server's first CRYPTO byte was already
    /// delivered, the version is the negotiated one already, or the suite derives no keys for it.
    Refused,
};

/// One packet to protect. Every slice is colibri's, and none overlaps the output.
pub const Sealing = struct {
    level: Level,
    /// The version whose keys protect the packet: the Version field its long header carries, or
    /// for a short header the connection's (RFC 9369 §4.1).
    version: Version,
    /// The full packet number, which the nonce is built from (RFC 9001 §5.3).
    packet_number: u64,
    /// The header through its Packet Number field, unprotected. It is the associated data of the
    /// AEAD, so it is final before this call (RFC 9001 §5.3).
    header: []const u8,
    /// Bytes of the Packet Number field, which are the last ones of `header`.
    packet_number_len: u8,
    /// The frames. With the Packet Number field they are at least `protected_len_min` bytes.
    payload: []const u8,
};

/// One packet to open, in place.
pub const Opening = struct {
    level: Level,
    /// The version whose keys open the packet: the Version field its long header carries, or for
    /// a short header the connection's (RFC 9369 §4.1).
    version: Version,
    /// One whole packet, which colibri has separated from the rest of its datagram
    /// (RFC 9000 §12.2).
    packet: []u8,
    /// Bytes from the start of `packet` to its Packet Number field, which colibri read from the
    /// header it could see.
    packet_number_offset: usize,
    /// The largest packet number processed in this packet number space, or null before any
    /// (RFC 9000 Appendix A.3).
    largest_packet_number: ?u64,
    /// The lowest packet number processed under the current key phase, or null before any. Read
    /// at the application level alone: it tells a delayed packet of the previous phase from the
    /// first of the next, which carry the same Key Phase bit (RFC 9001 §6.5).
    current_phase_lowest: ?u64 = null,
};

/// What `open` recovered. The unprotected header is at the front of the packet, and the payload
/// follows the Packet Number field.
pub const Opened = struct {
    packet_number: u64,
    /// Bytes of the Packet Number field, read from byte 0 once it was unmasked.
    packet_number_len: u8,
    /// Bytes of plaintext payload, which start at `packet_number_offset + packet_number_len`.
    payload_len: usize,
    key_set: KeySet,
};

/// The calls colibri makes on packet protection it does not own. Decisions 48, 55 and 108 fix
/// this list, and a test below holds the names to it (invariant 23).
pub const VTable = struct {
    /// Derives the Initial keys of both directions from the Destination Connection ID of the
    /// client's first Initial packet (RFC 9001 §5.2). colibri calls it again after a Retry, which
    /// changes that connection ID and so the keys.
    install_initial_keys: *const fn (context: *anyopaque, role: Role, dcid: []const u8) InstallError!void,

    /// Makes `version` the negotiated version, the one switch RFC 9369 §4.1 gives a client: it
    /// learns the negotiated version from the first long header whose Version field differs from
    /// the original version, and colibri calls this before it opens that packet. No key moves:
    /// the suite derives `version`'s Initial keys from the same Destination Connection ID, and no
    /// Handshake key exists yet. From then on the Initial level admits both versions, and the
    /// other two the negotiated one alone (decision 108).
    switch_version: *const fn (context: *anyopaque, version: Version) SwitchError!void,

    /// Whether the keys of `level` are installed in `direction` and not discarded.
    keys_available: *const fn (context: *const anyopaque, level: Level, direction: Direction) bool,

    /// Writes the protected packet into `output` and returns its length, which is the header's,
    /// the payload's and `aead_tag_len`. Packet protection first, then header protection over
    /// byte 0 and the Packet Number field (RFC 9001 §5.3, §5.4).
    seal: *const fn (context: *anyopaque, sealing: Sealing, output: []u8) SealError!usize,

    /// Removes header protection, recovers the packet number and removes packet protection, in
    /// place (RFC 9001 §5.3, §5.4, §9.5). A packet that fails changes nothing the suite holds but
    /// its count of failures, so one that seems to start a key update and does not authenticate
    /// starts none (§5.5, §6.3).
    open: *const fn (context: *anyopaque, opening: Opening) OpenError!Opened,

    /// Whether `tag` is the Retry Integrity Tag of `pseudo_packet` (RFC 9001 §5.8) under
    /// `version`'s Retry key and nonce (RFC 9369 §3.3.3), compared in constant time. A client's
    /// call; colibri builds the pseudo-packet, and names the original version, which RFC 9369 §4.1
    /// has a Retry use.
    retry_tag_valid: *const fn (
        context: *const anyopaque,
        version: Version,
        pseudo_packet: []const u8,
        tag: *const [constants.protocol.retry_integrity_tag_len]u8,
    ) bool,

    /// Writes the Retry Integrity Tag of `pseudo_packet` (RFC 9001 §5.8) under `version`'s Retry
    /// key and nonce, the original version's (RFC 9369 §4.1). A server's call.
    retry_tag_write: *const fn (
        context: *const anyopaque,
        version: Version,
        pseudo_packet: []const u8,
        tag: *[constants.protocol.retry_integrity_tag_len]u8,
    ) RetryTagError!void,

    /// Writes an address validation token into `output` and returns its length (RFC 9000 §8.1.1,
    /// §8.1.4). A server's call, before it sends a Retry. Decision 55 puts the token here: §8.1.4
    /// wants it authenticated, which needs a key colibri may not hold, and "only accepted for a
    /// short time", which needs an instant colibri may not read — so `now_ns` is passed in.
    /// `address` is the client's, as opaque bytes: colibri owns no socket and never reads them.
    /// The token carries `ids`, which the server needs again and keeps nowhere else, and is
    /// bound to `version`, the original version, as RFC 9369 §4.1 permits, so a client that
    /// switched versions after the Retry is refused.
    retry_token_write: *const fn (
        context: *anyopaque,
        version: Version,
        address: []const u8,
        ids: *const RetryConnectionIds,
        now_ns: u64,
        output: []u8,
    ) TokenError!usize,

    /// What `token` is (RFC 9000 §8.1.4): a Retry token this suite wrote for `address` and still
    /// in its lifetime, with the connection IDs it carries; a Retry token that fails; or no Retry
    /// token at all. A server's call, on an Initial that returned a token. §8.1.1 has the suite
    /// tell a Retry's token from a NEW_TOKEN frame's, because the suite is what constructed both.
    retry_token_check: *const fn (
        context: *const anyopaque,
        version: Version,
        address: []const u8,
        token: []const u8,
        now_ns: u64,
    ) TokenCheck,

    /// Moves to the next key phase, in both directions, and keeps the previous read keys
    /// (RFC 9001 §6.1, §6.2). colibri calls it to start a key update and to answer one.
    update_keys: *const fn (context: *anyopaque) UpdateError!void,

    /// The Key Phase bit the next 1-RTT packet carries (RFC 9001 §6), which colibri writes into
    /// byte 0 before it calls `seal`.
    key_phase: *const fn (context: *const anyopaque) bool,

    /// Forgets the read keys of the phase before (RFC 9001 §6.5). colibri times it.
    discard_previous_keys: *const fn (context: *anyopaque) void,

    /// Forgets the keys of `level` in both directions (RFC 9001 §4.9). colibri says when.
    discard_keys: *const fn (context: *anyopaque, level: Level) void,
};

/// One connection's packet protection, as colibri sees it: state colibri never reads, and the
/// calls it makes on it.
pub const Suite = struct {
    context: *anyopaque,
    vtable: *const VTable,

    /// Protects one packet. The assertions are colibri's half of the contract: a packet framed
    /// wrongly is colibri's defect and never the peer's.
    pub fn seal(suite: Suite, sealing: Sealing, output: []u8) SealError!usize {
        assert(sealing.packet_number <= constants.protocol.packet_number_max);
        assert(sealing.packet_number_len >= 1);
        assert(sealing.packet_number_len <= constants.protocol.packet_number_len_max);
        assert(sealing.header.len > sealing.packet_number_len);
        // RFC 9001 §5.4.2: the sender pads so the sample lies inside the packet.
        assert(sealing.packet_number_len + sealing.payload.len >= constants.protocol.protected_len_min);
        const written = try suite.vtable.seal(suite.context, sealing, output);
        assert(written == sealing.header.len + sealing.payload.len + constants.protocol.aead_tag_len);
        assert(written <= output.len);
        return written;
    }

    /// Opens one packet in place, and checks what the suite answered against the packet's size.
    pub fn open(suite: Suite, opening: Opening) OpenError!Opened {
        assert(opening.packet_number_offset >= 1);
        assert(opening.packet_number_offset <= opening.packet.len);
        assert(opening.largest_packet_number == null or
            opening.largest_packet_number.? <= constants.protocol.packet_number_max);
        const opened = try suite.vtable.open(suite.context, opening);
        assert(opened.packet_number <= constants.protocol.packet_number_max);
        assert(opened.packet_number_len >= 1 and opened.packet_number_len <= constants.protocol.packet_number_len_max);
        const protected_len = opening.packet.len - opening.packet_number_offset;
        assert(opened.packet_number_len + opened.payload_len + constants.protocol.aead_tag_len == protected_len);
        assert(opening.level == .application or opened.key_set == .current);
        return opened;
    }
};

const testing = std.testing;

test "invariant 23: the vtable's members are the thirteen decisions 48, 55 and 108 list, and none returns a key" {
    const expected = [_][]const u8{
        "install_initial_keys", "switch_version",    "keys_available",
        "seal",                 "open",              "retry_tag_valid",
        "retry_tag_write",      "retry_token_write", "retry_token_check",
        "update_keys",          "key_phase",         "discard_previous_keys",
        "discard_keys",
    };
    const fields = @typeInfo(VTable).@"struct".fields;
    try testing.expectEqual(expected.len, fields.len);
    inline for (fields, expected) |field, name| try testing.expectEqualStrings(name, field.name);
}

test "the three levels are the ones RFC 9001 §4.1.4 names, less 0-RTT" {
    try testing.expectEqual(3, levels_count);
    try testing.expectEqual(Role.server, Role.client.peer());
    try testing.expectEqual(Role.client, Role.server.peer());
}

test "decision 55: a Retry token's connection IDs keep their octets and their lengths" {
    const ids = RetryConnectionIds.init("original", "retry");
    try testing.expectEqualStrings("original", ids.original_destination_slice());
    try testing.expectEqualStrings("retry", ids.retry_source_slice());
    const empty = RetryConnectionIds.init("", "");
    try testing.expectEqual(0, empty.original_destination_slice().len);
    try testing.expectEqual(0, empty.retry_source_slice().len);
}

test "decision 115: the calls a program makes on a RetryConnectionIds" {
    // Design §8 step 51 names the constructor `init`, so an `of` beside it fails here.
    try core.public_names.expect(RetryConnectionIds, &.{ "init", "original_destination_slice", "retry_source_slice" });
}
