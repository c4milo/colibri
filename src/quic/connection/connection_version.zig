//! Version negotiation (RFC 9000 §6): the server's half writes a Version Negotiation packet and
//! the client's half reacts to one.
//!
//! The packet itself is read and written by `packet/invariant.zig`, because RFC 8999 §6 defines
//! it for every version of QUIC. What is here is §6's two connection-level decisions: when a
//! server must send one of those packets, and what a client does with one that arrives.
//!
//! **The server's half holds nothing.** RFC 9000 §6.1: "This system allows a server to process
//! packets with unsupported versions without retaining state." A server answers a datagram it
//! has no connection for, so `answer` takes no `Connection`, remembers nothing between calls,
//! and reads no clock.
//!
//! **It takes the datagram and not a packet.** RFC 9000 §17.2.1: "A server MUST NOT send more
//! than one Version Negotiation packet in response to a single UDP datagram." One datagram in
//! and at most one packet out is how that rule is kept, rather than by counting what was sent.
//! RFC 8999 §5 scopes the invariants to the first packet of a datagram, which is the packet
//! `answer` reads.
//!
//! **No version-1 rule reaches either decision.** RFC 9000 §17.2.1: "Version-specific rules for
//! the connection ID therefore MUST NOT influence a decision about whether to send a Version
//! Negotiation packet." So `answer` reads the datagram through `invariant.read_long`, which
//! cannot apply one, and a connection ID of 255 bytes is echoed although version 1 stops at 20.
//!
//! **colibri speaks versions 1 and 2** (decision 108), which are compatible with each other (RFC
//! 9369 §4), so a server lists both and a client moves between them without a Version Negotiation
//! packet. A client that receives one abandons the attempt, as §6.2 has a client that supports
//! only this version do: starting another attempt in a version the packet lists is left to the
//! caller.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const crypto = @import("crypto");
const constants = @import("../constants.zig");
const invariant = @import("../packet/invariant.zig");
const header = @import("../packet/packet_header.zig");
const transport_parameters = @import("../transport_parameters.zig");
const transport_parameters_read = @import("../transport_parameters_read.zig");
const tls_provider = @import("tls_provider");
const connection_module = @import("connection.zig");

const Writer = core.Writer;
const Connection = connection_module.Connection;
const Role = crypto.Role;
const Version = crypto.suite.Version;
const Level = core.Level;

/// The versions a connection runs (RFC 9368 §2, RFC 9369 §4.1).
pub const Versions = struct {
    /// The version of the client's first Initial packet: the client's choice, or for a server the
    /// version of the first flight it accepted (RFC 9368 §2).
    original: Version,
    /// The version of every packet this endpoint seals, and of every Handshake and 1-RTT packet it
    /// opens (RFC 9369 §4.1). It is the original version until a client learns another.
    negotiated: Version,
    /// Whether the negotiated version is fixed. A server's is from the start. A client's is once it
    /// switched, or read a CRYPTO byte from the server, which RFC 9369 §4.1 says "indicates that
    /// the negotiated version is equal to the original version".
    settled: bool,
    /// The version a server switches a client to when the client lists it (decision 111), or null
    /// to keep every client in its original version. Only a server reads it.
    switch_to: ?Version = null,

    pub fn init(role: Role, original: Version, target: ?Version) Versions {
        return .{ .original = original, .negotiated = original, .settled = role == .server, .switch_to = target };
    }
};

/// The versions a client lists in its Version Information, in its order of preference (RFC 9368
/// §3): version 2, then version 1. Each is compatible with the other (RFC 9369 §4), and RFC 9368
/// §2.5 has a client start in the oldest version it supports while it advertises the newer ones.
pub const client_versions = [_]u32{ constants.protocol.version_2, constants.protocol.version_1 };

/// The Version Information an endpoint in `role` sends when it starts in `original` (RFC 9368 §3).
/// A server lists its Fully Deployed Versions, which are the versions it accepts.
pub fn information_of(role: Role, original: Version) transport_parameters.VersionInformation {
    const available: []const u32 = switch (role) {
        .client => &client_versions,
        .server => &supported_versions,
    };
    return .init(@intFromEnum(original), available);
}

/// The version RFC 9368 §4 holds a peer's Chosen Version to: for a server, the version of the
/// client's first flight; for a client, the Negotiated Version.
pub fn in_use(connection: *const Connection) u32 {
    return @intFromEnum(switch (connection.role) {
        .client => connection.versions.negotiated,
        .server => connection.versions.original,
    });
}

/// What a long header's version asks of the connection that received it (RFC 9369 §4.1).
pub const Admission = enum {
    /// The packet's level admits the version.
    open,
    /// The client's one switch comes first, then the packet opens in the new version.
    switch_then_open,
    /// RFC 9369 §4.1: "An endpoint MUST drop packets using any other version."
    drop,
};

/// Whether a long header of `version` at `level` opens, opens after the client's switch, or is
/// dropped (RFC 9369 §4.1).
pub fn admit(connection: *const Connection, level: Level, version: Version) Admission {
    const versions = connection.versions;
    if (version == versions.negotiated) return .open;
    // RFC 9369 §4.1: a server answers Initial packets in the original version before it has
    // processed the client's transport parameters, so one arriving after a switch still opens.
    if (level == .initial and version == versions.original) return .open;
    // RFC 9369 §4.1: "The client learns the negotiated version by observing the first long header
    // Version field that differs from the original version", and RFC 9368 §4 holds the server's
    // choice to a version the client listed. A server is settled from the start.
    if (!versions.settled and connection.local_parameters.version_information.?.lists(@intFromEnum(version))) {
        return .switch_then_open;
    }
    // RFC 9369 §4.1: "Both endpoints MUST send Handshake and 1-RTT packets using the negotiated
    // version. An endpoint MUST drop packets using any other version."
    return .drop;
}

/// The client's one switch (RFC 9369 §4.1), made before the packet that asked for it is opened,
/// because chapulin derives the new version's keys only once it is the negotiated version.
pub fn switch_to(connection: *Connection, suite: crypto.Suite, version: Version) crypto.suite.SwitchError!void {
    assert(connection.role == .client and !connection.versions.settled);
    assert(version != connection.versions.negotiated);
    try suite.vtable.switch_version(suite.context, version);
    connection.versions.negotiated = version;
    connection.versions.settled = true;
}

/// A client read a CRYPTO byte from the server: RFC 9369 §4.1 fixes the negotiated version, and
/// the suite refuses any switch after it.
pub fn settle(connection: *Connection) void {
    if (connection.role == .client) connection.versions.settled = true;
}

/// The server's choice of the negotiated version (RFC 9368 §2.3, decision 111): the version it
/// switches to when the client lists it, version 2 unless its options name none, and otherwise the
/// client's original version. A TLS stack asks once, when the client's transport parameters have
/// arrived and before anything is sent. The connection moves to the version, and `own_parameters`,
/// the bytes this server's session sends, are written again so their Chosen Version names it
/// (RFC 9368 §3).
pub fn choose(connection: *Connection, client_parameters: []const u8, own_parameters: []u8) Version {
    assert(connection.role == .server);
    const original = connection.versions.original;
    const target = connection.versions.switch_to orelse return original;
    var reader = core.Reader.init(client_parameters);
    // RFC 9000 §7.4: parameters that do not read close the connection once they are taken, so
    // they choose nothing here.
    const parsed = transport_parameters_read.read(&reader, .client) catch return original;
    const info = parsed.version_information orelse return original;
    // RFC 9368 §2.3: the server selects a version the client lists, that it supports, and that the
    // client's Chosen Version is compatible with, which versions 1 and 2 are (RFC 9369 §4).
    if (!info.lists(@intFromEnum(target))) return original;
    connection.versions.negotiated = target;
    const local = &connection.local_parameters;
    local.version_information.?.chosen_version = @intFromEnum(target);
    var writer = core.Writer.init(own_parameters);
    transport_parameters.write(&writer, local, .server) catch unreachable;
    // Only the four bytes of the Chosen Version changed, so the bytes are as long as before.
    assert(writer.written().len == own_parameters.len);
    return target;
}

/// `choose` as the hook a server's TLS session calls (`tls_provider.VersionChooser`).
pub fn chooser(connection: *Connection) tls_provider.VersionChooser {
    assert(connection.role == .server);
    return .{ .context = connection, .choose = choose_for_provider };
}

fn choose_for_provider(context: *anyopaque, client_parameters: []const u8, own_parameters: []u8) u32 {
    return @intFromEnum(choose(@ptrCast(@alignCast(context)), client_parameters, own_parameters));
}

/// A peer's Version Information that fails RFC 9368 §4's check of the version it chose, which
/// closes the connection with VERSION_NEGOTIATION_ERROR (§10.2).
pub const InformationError = error{VersionNegotiation};

/// RFC 9368 §4's check of the version a peer chose, once its parameters are read. `local` is what
/// this endpoint sent, and `version_in_use` the version of the long headers that carried the
/// peer's parameters: the client's first flight to a server, and the Negotiated Version to a
/// client. A peer that sent no Version Information passes: "Servers MAY complete the handshake
/// even if the Version Information is missing", and a client that did not react to a Version
/// Negotiation packet may too.
pub fn check_information(
    role: Role,
    local: *const transport_parameters.VersionInformation,
    peer: ?transport_parameters.VersionInformation,
    version_in_use: u32,
) InformationError!void {
    const info = peer orelse return;
    // RFC 9368 §4: "the server MUST validate that the client's Chosen Version matches the version
    // in use for the connection", and "clients MUST validate that the server's Chosen Version is
    // equal to the Negotiated Version". Either closes with a version negotiation error.
    if (info.chosen_version != version_in_use) return error.VersionNegotiation;
    // RFC 9368 §4: "If a client receives Version Information where the server's Chosen Version was
    // not sent by the client as part of its Available Versions, the client MUST close the
    // connection with a version negotiation error."
    if (role == .client and !local.lists(info.chosen_version)) return error.VersionNegotiation;
}

/// The versions colibri supports, which a Version Negotiation packet lists (RFC 9000 §6.1).
///
/// RFC 9000 §6.3 lets an endpoint add a reserved version here to test that a peer ignores what it
/// does not know. colibri adds none: the value would have to be chosen, and a fixed choice tests
/// a peer against one number rather than against the rule.
pub const supported_versions = [_]u32{ constants.protocol.version_1, constants.protocol.version_2 };

/// Why no Version Negotiation packet was written.
pub const NoReplyReason = enum {
    /// RFC 9000 §17.2.1: "It is only sent by servers."
    not_a_server,
    /// RFC 8999 §6: "Packets with a short header do not trigger version negotiation."
    short_header,
    /// The datagram's first bytes are not a long header at all.
    unreadable,
    /// RFC 9000 §6.1: "An endpoint MUST NOT send a Version Negotiation packet in response to
    /// receiving a Version Negotiation packet."
    is_version_negotiation,
    /// The version is one colibri speaks, so the packet belongs to a connection instead.
    version_supported,
    /// RFC 9000 §5.2.2: "Servers MUST drop smaller packets that specify unsupported versions."
    datagram_too_small,
};

/// What `answer` did with a datagram.
pub const Answer = union(enum) {
    /// No packet is due, for this reason.
    none: NoReplyReason,
    /// The bytes of `output` the Version Negotiation packet occupies. RFC 9000 §17.2.1 makes it
    /// a whole datagram of its own: it carries no Length field, so nothing may follow it.
    written: usize,
};

/// Answers `datagram` with a Version Negotiation packet when RFC 9000 §5.2.2 calls for one, writing
/// it into `output`. `role` is this endpoint's, and only a server ever writes one.
///
/// It reads the datagram itself rather than taking a parsed packet, because the caller has no
/// connection to have parsed it with, and because §17.2.1's one-packet-per-datagram rule is kept
/// by the shape of this call.
pub fn answer(role: Role, datagram: []const u8, output: []u8) Answer {
    assert(datagram.len <= constants.protocol.datagram_len_max);
    // RFC 9000 §17.2.1: "It is only sent by servers."
    if (role != .server) return .{ .none = .not_a_server };
    if (datagram.len == 0) return .{ .none = .unreadable };
    // RFC 8999 §6: "Packets with a short header do not trigger version negotiation."
    if (invariant.form_of(datagram[0]) == .short) return .{ .none = .short_header };
    const received = invariant.read_long(datagram) catch return .{ .none = .unreadable };
    // RFC 9000 §6.1: "An endpoint MUST NOT send a Version Negotiation packet in response to
    // receiving a Version Negotiation packet."
    if (received.is_version_negotiation()) return .{ .none = .is_version_negotiation };
    if (is_supported(received.version)) return .{ .none = .version_supported };
    // RFC 9000 §5.2.2: "If a server receives a packet that indicates an unsupported version and
    // if the packet is large enough to initiate a new connection for any supported version, the
    // server SHOULD send a Version Negotiation packet". §14.1 puts version 1's size at 1200
    // bytes, and §5.2.2 makes a smaller datagram one to drop: "Servers MUST drop smaller
    // packets that specify unsupported versions."
    if (datagram.len < constants.protocol.datagram_len_min) return .{ .none = .datagram_too_small };
    return .{ .written = write(received, output) };
}

/// Writes the packet, having decided one is due.
fn write(received: invariant.Long, output: []u8) usize {
    // The caller's buffer holds the packet §17.2.1 makes a whole datagram. Its length is known
    // before a single byte is written, so a short buffer is the caller's mistake and not the
    // peer's doing.
    assert(output.len >= invariant.version_negotiation_len(received, supported_versions.len));
    var writer = Writer.init(output);
    // RFC 9000 §17.2.1: "servers SHOULD set the most significant bit of this field (0x40) to 1
    // so that Version Negotiation packets appear to have the Fixed Bit field." The other six
    // bits are arbitrary and colibri leaves them clear, which invariant 5 also requires: it has
    // no random number to put there.
    invariant.write_version_negotiation(&writer, constants.protocol.fixed_bit, received, &supported_versions) catch
        unreachable;
    return writer.written().len;
}

/// Whether colibri speaks `version` (RFC 9000 §6.1's "versions that the server will accept").
pub fn is_supported(version: u32) bool {
    for (supported_versions) |supported| {
        if (version == supported) return true;
    }
    return false;
}

/// What a client did with a Version Negotiation packet (RFC 9000 §6.2). Every arm but `abandon`
/// is a discard, and none of them closes the connection with an error: a Version Negotiation
/// packet carries no integrity protection (RFC 8999 §6), so nothing in it is the server's word.
pub const Reaction = enum {
    /// RFC 9000 §6.2: "A client that supports only this version of QUIC MUST abandon the current
    /// connection attempt if it receives a Version Negotiation packet."
    abandon,
    /// RFC 9000 §17.2.1: "It is only sent by servers", so a server discards one.
    not_a_client,
    /// RFC 9000 §6.2: "A client MUST discard any Version Negotiation packet if it has received
    /// and successfully processed any other packet, including an earlier Version Negotiation
    /// packet."
    already_processed,
    /// RFC 9000 §6.2: "A client MUST discard a Version Negotiation packet that lists the QUIC
    /// version selected by the client."
    lists_selected_version,
    /// RFC 9000 §5.2.1: a packet whose Destination Connection ID is not one this client selected
    /// belongs to no connection of its, and is discarded.
    other_connection,
    /// RFC 9000 §17.2.1: the Source Connection ID did not echo what this client addressed, so
    /// the sender did not observe the Initial it claims to answer.
    not_an_echo,
};

/// What a client does with the Version Negotiation packet `negotiation` (RFC 9000 §6.2), applying
/// §6.2's rule and both of its exceptions. `abandon` is the only arm that changes the connection,
/// and it ends the attempt.
pub fn on_version_negotiation(
    connection: *Connection,
    negotiation: header.VersionNegotiation,
) Reaction {
    const reaction = verdict(connection, negotiation);
    if (reaction != .abandon) return reaction;
    // RFC 9000 §6.2: the connection attempt is abandoned. Nothing is sent, so the connection
    // does not enter §10.2.1's closing state; it is over, as an idle timeout leaves it.
    connection.termination.on_abandoned();
    return .abandon;
}

/// §6.2's rule read in order, with nothing written.
fn verdict(connection: *const Connection, negotiation: header.VersionNegotiation) Reaction {
    // RFC 9000 §17.2.1: a Version Negotiation packet "is only sent by servers", so a server that
    // receives one discards it before any other rule is read.
    if (connection.role != .client) return .not_a_client;
    // RFC 9000 §6.2's first exception: anything already processed makes this one a discard. The
    // spaces are the record, because the caller records a packet in one once its frames have
    // been processed, which is what "successfully processed" names. An earlier Version
    // Negotiation packet acted on left the connection no longer active, which `processed` reads
    // as well.
    if (processed(connection)) return .already_processed;
    // RFC 9000 §6.2's second exception: a packet listing the version the client chose says
    // nothing, and an attacker stripping the other entries must not end the attempt.
    if (negotiation.supported.contains(@intFromEnum(connection.versions.original))) return .lists_selected_version;
    return addressing(connection, negotiation);
}

/// Whether this client has received and successfully processed any packet (RFC 9000 §6.2).
fn processed(connection: *const Connection) bool {
    // RFC 9000 §6.2 counts "an earlier Version Negotiation packet" among them, and one acted on
    // abandoned the attempt, which is what leaves the connection no longer active.
    if (connection.termination.state != .active) return true;
    // RFC 9000 §17.2.5.2: a Retry the client acted on was processed, and it carries no packet
    // number, so no space records it. The Source Connection ID it made the client address is
    // what says it happened.
    if (connection.identity.retry_source != null) return true;
    // Bounded by the levels, of which RFC 9000 §12.3 names three.
    for (0..core.levels_count) |index| {
        // `space_at` takes a mutable connection and nothing here writes one, so the array the
        // three spaces live in is indexed directly.
        if (!connection.spaces[index].received.is_empty()) return true;
    }
    return false;
}

/// Whether the packet is addressed as one answering this client's Initial (RFC 9000 §17.2.1).
///
/// §17.2.1 states the two echoes as rules on the server and their purpose on the client:
/// "Echoing both connection IDs gives clients some assurance that the server received the packet
/// and that the Version Negotiation packet was not generated by an entity that did not observe
/// the Initial packet." colibri makes the check the purpose names, for the reason design §8 step
/// 9c gave: the state that answers it is already here, and what turns on it is abandoning the
/// connection attempt, which an off-path sender must not be able to do.
fn addressing(connection: *const Connection, negotiation: header.VersionNegotiation) Reaction {
    const identity = &connection.identity;
    // §17.2.1: "The server MUST include the value from the Source Connection ID field of the
    // packet it receives in the Destination Connection ID field." RFC 9000 §5.2.1 is what makes
    // a mismatch a discard: a packet whose Destination Connection ID matches no value the client
    // selected belongs to no connection of its.
    if (!std.mem.eql(u8, negotiation.dcid, identity.source().slice())) return .other_connection;
    // §17.2.1: "The value for Source Connection ID MUST be copied from the Destination
    // Connection ID of the received packet". Nothing has been processed yet, so what this client
    // addressed is still the value it chose.
    if (!std.mem.eql(u8, negotiation.scid, identity.destination().slice())) return .not_an_echo;
    return .abandon;
}

comptime {
    // RFC 9000 §6.1: a Version Negotiation packet lists "versions that the server will accept",
    // and RFC 8999 §6 makes a packet with no Supported Version field one to ignore.
    assert(supported_versions.len > 0);
}

test {
    _ = @import("connection_version_test.zig");
}
