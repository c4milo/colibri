//! The bounds colibri chose for http, which size memory or bound a loop or a queue. Ask the
//! owner before changing one (CLAUDE.md): the test at the end pins each value.
//! Decision 137 groups them, and `constants.zig` exports this file as `limits`.
const std = @import("std");

/// The pairs one query holds at most, which sizes `QueryParameters` (decision 127, the owner's
/// ruling of 2026-10-25). `read` refuses a query of more.
pub const query_parameters_max: usize = 32;

/// The bytes of one part's head in a `multipart/form-data` body, from the first byte after the
/// delimiter's line through the blank line's CRLF (decision 177, the owner's ruling of
/// 2026-11-29). The head is the part's Content-Disposition and Content-Type lines, and a long
/// file name in UTF-8 fits. `MultipartReader` reports a head only once it arrived whole, so a
/// stream route keeps as many bytes of a body. It refuses a longer head.
pub const multipart_part_head_len_max: usize = 4096;

/// The parts of one `multipart/form-data` body (decision 177, the owner's ruling of 2026-11-29).
/// The reader's state does not grow with the parts. The limit bounds the events that one body
/// brings a program. `MultipartReader` refuses a body of more.
pub const multipart_parts_max: usize = 1000;

comptime {
    std.debug.assert(query_parameters_max > 0);
    // A head holds its Content-Disposition line at least.
    std.debug.assert(multipart_part_head_len_max > "content-disposition: form-data; name=\"\"\r\n\r\n".len);
    std.debug.assert(multipart_parts_max > 0);
}

test "decision 137: each limit holds the value the owner ruled" {
    // A failure here is a changed limit, which the owner rules on before this test changes.
    const expectEqual = @import("std").testing.expectEqual;
    try expectEqual(32, query_parameters_max);
    try expectEqual(4096, multipart_part_head_len_max);
    try expectEqual(1000, multipart_parts_max);
}
