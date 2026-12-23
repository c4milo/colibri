//! The constants of `s3` (docs/design.md §7), never written inline (CLAUDE.md non-negotiable 4).
//! Decision 137 puts each in a file by who sets it, and this file exports the files:
//! - `protocol`: the values that S3 and its signature fix, which no one may change.
//! - `limits`: the bounds colibri chose, which size memory or bound a loop. Ask the owner
//!   before changing one (CLAUDE.md).
//! - `calendar`: the lengths of the calendar.

pub const protocol = @import("constants_protocol.zig");
pub const limits = @import("constants_limits.zig");
pub const calendar = @import("constants_calendar.zig");
