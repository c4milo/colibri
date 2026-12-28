//! The constants of `s3` (docs/design.md §7), never written inline (CLAUDE.md non-negotiable 4).
//! Decision 137 puts each in a file by who sets it, and this file exports the files:
//! - `protocol`: the values that S3 fixes, which no one may change.
//! - `limits`: the bounds colibri chose, which size memory or bound a loop. Ask the owner
//!   before changing one (CLAUDE.md).

pub const protocol = @import("constants_protocol.zig");
pub const limits = @import("constants_limits.zig");
