//! The constants of `websocket` (docs/design.md §7), never written inline (CLAUDE.md
//! non-negotiable 4). Decision 137 puts each in a file by who sets it, and this file exports
//! the files:
//! - `protocol`: the values RFC 6455 and RFC 7692 fix, which no one may change.
//! - `limits`: the bounds colibri chose, which size memory or bound a loop. Ask the owner
//!   before changing one (CLAUDE.md).
//! - `policy`: the other values colibri chose.

pub const protocol = @import("constants_protocol.zig");
pub const limits = @import("constants_limits.zig");
pub const policy = @import("constants_policy.zig");
