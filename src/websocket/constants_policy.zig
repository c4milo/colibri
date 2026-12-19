//! The other values colibri chose for `websocket`.
//! Decision 137 groups them, and `constants.zig` exports this file as `policy`.

/// The level of stdx's DEFLATE encoder that compresses a message (decision 191 ruling 3). Level
/// 1 holds the least state of stdx's three levels, and a message starts each time with an empty
/// window (RFC 7692 §7.1.1), so a higher level finds few longer matches in it.
pub const deflate_level: u4 = 1;

/// The bytes a mask is applied to at once where fewer than a block remain: one machine word of
/// the key repeated (RFC 6455 §5.3).
pub const mask_word_len: usize = @sizeOf(u64);

/// The bytes a mask is applied to at once in a long payload: one vector of the key repeated
/// (RFC 6455 §5.3). 64 bytes are four NEON or SSE2 registers, or two AVX2 registers, and one
/// line of a data cache. The compiler writes no vector code for a loop of words, so a payload
/// of 16 KiB took 2,048 passes, and takes 256 (design §8 step 130).
pub const mask_block_len: usize = 64;
