//! The values colibri chose for h2 within what the RFCs allow, which size nothing.
//! Decision 137 groups them, and `constants.zig` exports this file as `policy`.
const std = @import("std");
const assert = std.debug.assert;
const hpack = @import("hpack");
const protocol = @import("constants_protocol.zig");

/// The SETTINGS_INITIAL_WINDOW_SIZE a server advertises, and the window each stream it receives on
/// starts with: the RFC's initial value (§6.9.2). A stream's window opens further once its route
/// accepts the body (decision 179 as amended).
pub const window_initial: u32 = protocol.initial_window_size_initial;

/// The SETTINGS_INITIAL_WINDOW_SIZE a client advertises, and the window each stream it receives on
/// starts with: 10 MiB, as curl's (decision 179 as amended). A download needs its bandwidth times
/// its round trip, 6.25 MB at 1 Gbps and 50 ms.
pub const window_initial_client: u32 = 10 * 1024 * 1024;

/// The SETTINGS_HEADER_TABLE_SIZE colibri advertises: the RFC's initial value, kept small
/// (design §6.1). The decoder's storage is `hpack.constants.limits.dynamic_table_capacity_max`.
pub const header_table_size_advertised: u32 = protocol.header_table_size_initial;

/// Most RST_STREAM frames colibri sends in one `rst_stream_rate_period_ns`, after which invalid
/// requests are a connection error of ENHANCE_YOUR_CALM (§10.5: track the use of these features
/// and set limits). It is what `Connection.init` sets in `resets_sent_max`.
pub const rst_stream_rate_max: u32 = 100;
pub const rst_stream_rate_period_ns: u64 = 1_000_000_000;

/// Most streams the peer opens and then resets in one `peer_reset_rate_period_ns`, after which the
/// connection ends with ENHANCE_YOUR_CALM (§10.5). Each such stream costs the application a
/// request's work for nothing, which CVE-2023-44487 did at line rate (decision 110). It is what
/// `Connection.init` sets in `peer_resets_max`.
pub const peer_reset_rate_max: u32 = 100;
pub const peer_reset_rate_period_ns: u64 = 1_000_000_000;

/// How long colibri waits for a SETTINGS acknowledgment before a connection error of
/// SETTINGS_TIMEOUT (§6.5.3 leaves "a reasonable amount of time" to the implementation).
pub const settings_timeout_ns: u64 = 10_000_000_000;

/// The part of a receive window a peer consumes before a WINDOW_UPDATE to it is due: a window of
/// `window_credit_fraction` parts makes one due once one part is freed, so the update is neither
/// per frame nor too late (§6.9.1 advises against tiny increments). QUIC's `flow_credit_fraction`
/// is the same rule (decision 179).
pub const window_credit_fraction: u32 = 2;

/// The credit freed at the initial window that makes a WINDOW_UPDATE due: half of it. A window that
/// grew makes one due at half of its own size (decision 179).
pub const window_update_threshold: u32 = window_initial / window_credit_fraction;

/// How many round trips may pass between two WINDOW_UPDATE frames on one window before its size
/// stays: credit given back again inside them says the peer drained the window faster than it
/// could learn of new space (decision 179, as decision 49 rules for QUIC).
pub const window_tune_round_trips: u64 = 2;

/// What a receive window's size is multiplied by when it limits a transfer (decision 179).
pub const window_growth: u32 = 2;

/// The largest size a receive window grows to, on a stream and on the connection (decision 179 as
/// amended): 64 MiB, which a link of 5 Gbps fills at about 100 ms. colibri holds no byte of the
/// DATA it reads, so the size bounds what a peer may send early, and sizes no memory.
pub const window_grown_max: u32 = 64 * 1024 * 1024;

/// The connection window colibri opens right after its preface, with a WINDOW_UPDATE on stream 0,
/// in both roles (decision 179 as amended): RFC 9113 §6.9.2 says SETTINGS do not change it.
pub const window_connection_opened: u32 = window_grown_max;

comptime {
    assert(window_update_threshold > 0 and window_update_threshold <= window_initial);
    assert(window_credit_fraction > 1 and window_tune_round_trips > 0 and window_growth > 1);
    assert(window_initial <= window_grown_max and window_grown_max <= protocol.window_max);
    assert(window_initial_client <= window_grown_max and window_connection_opened <= window_grown_max);
    assert(header_table_size_advertised <= hpack.constants.limits.dynamic_table_capacity_max);
    assert(rst_stream_rate_max > 0 and rst_stream_rate_period_ns > 0 and settings_timeout_ns > 0);
    assert(peer_reset_rate_max > 0 and peer_reset_rate_period_ns > 0);
}
