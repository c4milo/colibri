//! The limits of the engine secure hostile check (`engine_secure_hostile_check.zig`, decision
//! 187): what its driver adds to the engine hostile check's, whose limits it shares
//! (`constants_engine_hostile.zig`). They are the buffers of the peers' TLS sessions and QUIC
//! connections, and how often the driver takes each branch that only TLS or QUIC has.
const std = @import("std");
const assert = std.debug.assert;
const engine_hostile = @import("constants_engine_hostile.zig");

/// The seeds `--engine-secure-hostile-check` runs with no count, and the seeds the check's test
/// runs.
pub const check_seeds_default: u64 = 256;

/// The steps of one seed. Each handshake runs chapulin's key exchange and signature, so a seed
/// takes fewer steps than the cleartext check's.
pub const steps: u32 = 1024;

/// One step in this many is a step of a TCP peer, of a QUIC peer, of the program's calls that
/// both transports share, and of its calls that QUIC alone has, in this order.
pub const turn_stream_peer: u64 = 3;
pub const turn_datagram_peer: u64 = 3;
pub const turn_program: u64 = 4;
pub const turn_datagram_program: u64 = 2;
pub const turns: u64 = turn_stream_peer + turn_datagram_peer + turn_program + turn_datagram_program;

/// One TCP connection in this many is in cleartext, which an engine with an identity serves too.
pub const cleartext_one_in: u64 = 8;

/// One TLS connection of an h11 peer in this many offers no protocol (RFC 7301 §3.1), and the
/// engine then speaks h11 (decision 88).
pub const no_alpn_one_in: u64 = 4;

/// One step that TLS alone has, of those a peer draws, is taken in this many: a close_notify,
/// an alert, a changed byte, or bytes that are no record.
pub const record_fault_one_in: u64 = 4;

/// The bytes of ciphertext a peer wrote that the engine has not consumed.
pub const cipher_len: usize = 131_072;

/// The bytes the program took from a connection that the peer's session has not read: more
/// than two records (RFC 9846 §5.2).
pub const inbound_len: usize = 40_960;

/// The room a peer's session needs to go on with its handshake: a ClientHello and an alert.
pub const handshake_room_min: usize = 4096;

/// The room a peer's session needs to seal a record, a close_notify or an alert.
pub const seal_room_min: usize = 512;

/// The plaintext one seal takes at most: one byte, a few, less than a record, a whole record
/// (RFC 9846 §5.1), and several records.
pub const record_short: usize = 64;
pub const record_long: usize = 1024;
pub const record_whole: usize = 16_384;
pub const record_pieces = [_]usize{ 1, engine_hostile.piece_declared, record_short, record_long, record_whole, engine_hostile.wire_len };

/// The seals of one delivery, and the records a session reads of one take, at most.
pub const seals_per_step_max: u32 = 16;
pub const records_per_read_max: u32 = 64;

/// The bytes of a piece that is no record, at most, and the length a forged record header
/// states: more than RFC 9846 §5.2 allows.
pub const raw_len_max: u64 = 64;
pub const record_len_false: u16 = 0xffff;

/// One connection in this many offers the ticket the peers hold (RFC 9846 §4.7.1).
pub const resume_one_in: u64 = 2;

/// The age a hostile peer states for its ticket, at most, in milliseconds: ten days, past RFC
/// 9846 §4.7.1's seven.
pub const ticket_age_false_max_ms: u64 = 864_000_000;

/// The QUIC peers. More peers than `engine_hostile.datagram_slots`, so a peer finds no slot.
pub const datagram_peers: usize = 3;

/// The room `send_datagram` writes into at most, and the rooms the program gives it: none, one
/// byte, less than a Version Negotiation packet, the least a path carries (RFC 9000 §14), and
/// the whole room.
pub const datagram_room_len: usize = 2048;
pub const datagram_room_short: usize = 40;
pub const datagram_room_path: usize = 1200;
pub const datagram_rooms = [_]usize{ 0, 1, datagram_room_short, datagram_room_path, datagram_room_len, datagram_room_len };

/// The datagrams the program takes from the engine in one step, and those a peer writes in one
/// step, at most.
pub const datagrams_per_step_max: u32 = 8;

/// How long a Retry token stays valid (RFC 9000 §8.1.3), and the share of QUIC slots in use from
/// which the engine sends a Retry (decision 110): always, at half, and never.
pub const retry_lifetime_seconds: u32 = 10;
pub const retry_percent_half: u8 = 50;
pub const retry_percent_never: u8 = 100;
pub const retry_percents = [_]u8{ 0, retry_percent_half, retry_percent_never };

/// The IPv4 address every QUIC peer sends from: the loopback address, 127.0.0.1.
pub const peer_host_first: u8 = 127;
pub const peer_host = [_]u8{ peer_host_first, 0, 0, 1 };

/// The UDP port of the first QUIC peer. Each peer sends from its own, the peers' second ports
/// follow, and bytes of no peer come from the port after those.
pub const port_first: u16 = 4000;

/// The length of the connection IDs a QUIC peer starts from (RFC 9000 §7.2).
pub const id_len: usize = 8;

/// The requests one QUIC connection of a peer makes, and the bytes of one request's stream.
pub const fetches_max: usize = 8;
pub const fetch_len: usize = 2048;
pub const fetch_content_max: usize = 1024;
pub const fetch_contents = [_]usize{ 0, 0, 1, engine_hostile.piece_declared, record_short, fetch_content_max };

/// The credit a QUIC peer gives each stream and its connection (RFC 9000 §4.1): enough, or the
/// few bytes of a peer that holds a response back.
pub const window: u64 = 1_048_576;
pub const window_small: u64 = 16;
pub const uni_window: u64 = 65_536;
pub const peer_idle_timeout_ms: u64 = 30_000;

/// One QUIC peer in this many gives the small credit, reads nothing, acknowledges nothing, and
/// hears nothing, each drawn by itself, in a seed that is not honest.
pub const peer_trait_one_in: u64 = 6;

/// One datagram of a peer in this many is lost, cut, changed, or sent twice, in a seed that is
/// not honest, and one in `rebind_one_in` leaves from the peer's second port (RFC 9000 §9).
pub const datagram_fault_one_in: u64 = 12;
pub const rebind_one_in: u64 = 48;

/// The bytes of a datagram of no peer, at most, and the least a first Initial holds less one
/// (RFC 9000 §14.1).
pub const junk_len_max: u64 = 1500;
pub const junk_initial_short: usize = 1199;

/// The h3 events one read of a peer takes, and the bytes it reads one event into.
pub const events_per_read_max: u32 = 256;
pub const body_len: usize = 4096;

/// A transport parameters record of a peer, at most (RFC 9000 §18).
pub const parameters_len_max: usize = 1024;

/// The value a peer's h3 draws its reserved identifiers from (RFC 9114 §7.2.8).
pub const grease: u64 = 0x1f2e_3d4c;

comptime {
    assert(cipher_len >= engine_hostile.wire_len + handshake_room_min);
    assert(turns > 0 and steps > 0);
    assert(datagram_peers > engine_hostile.datagram_slots);
    assert(fetch_content_max < fetch_len and datagram_room_path <= datagram_room_len);
}
