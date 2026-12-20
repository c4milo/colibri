//! The other values colibri chose for `websocket`.
//! Decision 137 groups them, and `constants.zig` exports this file as `policy`.

/// The level of stdx's DEFLATE encoder that compresses a message (decision 191 ruling 3). Level
/// 1 holds the least state of stdx's three levels, and a message starts each time with an empty
/// window (RFC 7692 §7.1.1), so a higher level finds few longer matches in it.
pub const deflate_level: u4 = 1;

/// One term of zlib's bound on the bytes that DEFLATE writes: the length, plus `round`, shifted
/// right by `shift`.
pub const MarginTerm = struct { round: u64, shift: u6 };

/// The terms of zlib's bound on the bytes that DEFLATE writes under any settings, its
/// `deflateBound` for a raw stream: the length, each term, and `compressed_margin_len`. A
/// compressed message's payload may hold `message_len_max` bytes and that margin, which the
/// owner ruled on 2026-12-20 (decision 191 as amended that day). A peer such as a browser or
/// Python's websockets compresses each message, and bytes that do not compress come out of
/// DEFLATE longer than they went in: 64 KiB of random bytes, 161 bytes longer from Python's
/// websockets, and up to 3,739 bytes longer under zlib's other settings. The bound is about
/// 14% past the limit.
pub const compressed_margin_terms = [_]MarginTerm{ .{ .round = 7, .shift = 3 }, .{ .round = 63, .shift = 6 } };

/// The bytes that zlib's bound adds to any length (`compressed_margin_terms`).
pub const compressed_margin_len: u64 = 5;

/// The bytes a mask is applied to at once where fewer than a block remain: one machine word of
/// the key repeated (RFC 6455 §5.3).
pub const mask_word_len: usize = @sizeOf(u64);

/// The bytes a mask is applied to at once in a long payload: one vector of the key repeated
/// (RFC 6455 §5.3). 64 bytes are four NEON or SSE2 registers, or two AVX2 registers, and one
/// line of a data cache. The compiler writes no vector code for a loop of words, so a payload
/// of 16 KiB took 2,048 passes, and takes 256 (design §8 step 130).
pub const mask_block_len: usize = 64;

/// The bytes of a compressed frame's payload that one `Connection.receive_into` unmasks before
/// it decompresses them (design §8 step 132). The call reads an input that it does not write,
/// so the unmasked bytes are in memory of the call. A longer run of a payload takes one call
/// for each `unmask_len` bytes.
pub const unmask_len: usize = 512;
