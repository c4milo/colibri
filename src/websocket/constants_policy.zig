//! The other values colibri chose for `websocket`.
//! Decision 137 groups them, and `constants.zig` exports this file as `policy`.

/// The level of stdx's DEFLATE encoder that compresses a message (decision 191 ruling 3). Level
/// 1 holds the least state of stdx's three levels, and a message starts each time with an empty
/// window (RFC 7692 §7.1.1), so a higher level finds few longer matches in it.
pub const deflate_level: u4 = 1;

/// The bytes a mask is applied to at once: one machine word of the key repeated (RFC 6455
/// §5.3).
pub const mask_word_len: usize = @sizeOf(u64);
