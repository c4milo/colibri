//! The reader of a `multipart/form-data` body (RFC 7578, with the syntax of RFC 2046 §5.1.1;
//! decision 177 as amended, design §8 step 82). A route that takes a form places one
//! `MultipartReader`, and passes `next` the body's bytes as they arrive.
//!
//! The reader holds no content. `next` reads the front of the bytes it was given and returns one
//! event: a part's head, bytes of the part's content, the part's end, or the body's end. The
//! program calls it again with the bytes after the ones it read.
//!
//! The reader reads every byte it is given, so a program never passes a byte twice. It holds
//! what it cannot judge yet itself (decision 177 as amended on 2026-11-29):
//! - A part's head, up to `constants.limits.multipart_part_head_len_max` bytes, until its blank
//!   line arrived. The slices of a `part` event are parts of that copy.
//! - How many bytes of a delimiter stood at the end of the bytes before. When the next bytes
//!   show that no boundary followed, it hands those bytes on as content from its own copy of the
//!   delimiter.
//!
//! So a slice of an event is valid until the next call of `next`.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");
const multipart = @import("multipart.zig");
const head = @import("multipart_reader_head.zig");

const delimiter_prefix = constants.protocol.multipart_delimiter_prefix;
const delimiter_len_max = constants.protocol.multipart_delimiter_len_max;
const head_len_max = constants.limits.multipart_part_head_len_max;
const parts_max = constants.limits.multipart_parts_max;

/// A count of bytes of a delimiter, which holds `delimiter_len_max` at most.
const Matched = std.math.IntFittingRange(0, delimiter_len_max);

/// The two hyphens that follow the boundary of a close delimiter (RFC 2046 §5.1.1).
const close_mark = "--";
/// The end of a head: the CRLF of its last line, and the blank line.
const head_end = head.line_end ++ head.line_end;

pub const MultipartReader = struct {
    // Each field is colibri's. A program starts a reader with `init`, and reads none of them.
    /// The delimiter: a CRLF, two hyphens and the boundary (RFC 2046 §5.1.1).
    delimiter_bytes: [delimiter_len_max]u8,
    delimiter_len: std.math.IntFittingRange(0, delimiter_len_max),
    state: State = .start,
    /// The bytes at the end of the input before that began what the state reads next: a
    /// delimiter, a `dash-boundary`, a close mark, a line's end, or the end of a head.
    matched: Matched = 0,
    /// The parts whose head line the reader passed.
    parts: std.math.IntFittingRange(0, parts_max) = 0,
    /// The bytes of the head that is arriving, and of the head that the last `part` event
    /// reported.
    head_len: std.math.IntFittingRange(0, head_len_max) = 0,
    head: [head_len_max]u8,

    pub const Part = head.Part;

    /// What one `next` found at the front of its input.
    pub const Event = union(enum) {
        /// The reader read every byte of the input, and reports nothing yet.
        more,
        /// A part's head. Its slices are parts of the reader's copy of the head.
        part: Part,
        /// Bytes of the part's content: a slice of the input, or of the reader's delimiter where
        /// the bytes before began one and no boundary followed.
        bytes: []const u8,
        /// The part's content ended at a delimiter.
        part_end,
        /// The close delimiter arrived. Each later call reads its whole input and returns `end`
        /// again, since RFC 2046 §5.1.1 says to ignore what follows the close delimiter.
        end,
    };

    /// The bytes of the input that `next` read, and what it found in them. With `more`, it read
    /// them all.
    pub const Step = struct { consumed: usize, event: Event };

    pub const InitError = error{
        /// The boundary is not 1 to 70 of RFC 2046 §5.1.1's characters, or it ends with a space.
        BoundaryMalformed,
    };

    pub const ReadError = head.Error || error{
        /// Other bytes than "--", or whitespace and a CRLF, follow a delimiter's boundary (RFC
        /// 2046 §5.1.1).
        DelimiterMalformed,
        /// A part's head is longer than `constants.limits.multipart_part_head_len_max`.
        HeadTooLong,
        /// The body holds more parts than `constants.limits.multipart_parts_max`.
        PartsTooMany,
        /// The body ended before its close delimiter. `finish` returns it.
        BodyCut,
    };

    /// Starts the reader on the body whose Content-Type names `boundary`, which
    /// `multipart.boundary` reads. It copies the boundary. The reader holds
    /// `multipart_part_head_len_max` bytes for a head, so it is started in place.
    pub fn init(reader: *MultipartReader, boundary: []const u8) InitError!void {
        // RFC 2046 §5.1.1: boundary := 0*69<bchars> bcharsnospace.
        if (!multipart.is_boundary(boundary)) return error.BoundaryMalformed;
        // The bytes past the delimiter are 0. No call reads a byte of `head` that none wrote.
        reader.* = .{
            .delimiter_bytes = @splat(0),
            .delimiter_len = @intCast(delimiter_prefix.len + boundary.len),
            .head = undefined,
        };
        @memcpy(reader.delimiter_bytes[0..delimiter_prefix.len], delimiter_prefix);
        @memcpy(reader.delimiter_bytes[delimiter_prefix.len..][0..boundary.len], boundary);
        assert(reader.delimiter().len > delimiter_prefix.len);
    }

    /// Reads the front of `input`: the body's bytes that no call read yet, in their order. It
    /// returns how many it read and one event, and the program passes the bytes after them in
    /// its next call. A refusal changes nothing in the reader, so the same input is refused
    /// again.
    pub fn next(reader: *MultipartReader, input: []const u8) ReadError!Step {
        const entered = .{ reader.state, reader.matched, reader.parts, reader.head_len };
        errdefer reader.state, reader.matched, reader.parts, reader.head_len = entered;
        var consumed: usize = 0;
        // Bounded: a pass returns an event, or leaves the reader in a later state of `State`.
        for (0..std.enums.values(State).len) |_| {
            const state_before = reader.state;
            const pass = try read_state(reader, input[consumed..]);
            consumed += pass.consumed;
            assert(consumed <= input.len);
            if (pass.event) |event| {
                assert(event != .more or consumed == input.len);
                return .{ .consumed = consumed, .event = event };
            }
            assert(@intFromEnum(reader.state) > @intFromEnum(state_before));
        }
        unreachable;
    }

    /// Refuses a body that ended before its close delimiter. A route calls it once the body's
    /// last byte passed through `next`.
    pub fn finish(reader: *const MultipartReader) error{BodyCut}!void {
        assert(reader.delimiter_len > delimiter_prefix.len);
        // RFC 2046 §5.1.1: multipart-body ends with its close-delimiter.
        if (reader.state != .epilogue) return error.BodyCut;
    }

    /// The delimiter that ends a part's content: CRLF, "--" and the boundary.
    fn delimiter(reader: *const MultipartReader) []const u8 {
        assert(reader.delimiter_len > delimiter_prefix.len);
        return reader.delimiter_bytes[0..reader.delimiter_len];
    }

    /// `dash-boundary`: the delimiter without its CRLF.
    fn dash_boundary(reader: *const MultipartReader) []const u8 {
        return reader.delimiter()[head.line_end.len..];
    }

    /// Moves to `state`, where no byte of what it reads next arrived yet.
    fn enter(reader: *MultipartReader, state: State) void {
        assert(state != reader.state);
        reader.state = state;
        reader.matched = 0;
        if (state == .head) reader.head_len = 0;
    }

    /// Notes that every byte of `input` goes on with what the state reads, which has not ended.
    fn hold(reader: *MultipartReader, input: []const u8) Pass {
        reader.matched += @intCast(input.len);
        assert(reader.matched < delimiter_len_max);
        return .{ .consumed = input.len, .event = .more };
    }
};

/// Where the reader stands in the body, in the order of RFC 2046 §5.1.1's `multipart-body`. A
/// state that hands on no event is followed by a later one.
const State = enum {
    /// At the body's first bytes. The body may open with `dash-boundary`, with no CRLF before it.
    start,
    /// In the preamble, before the first delimiter.
    preamble,
    /// After a delimiter's boundary: "--", whitespace or a CRLF follows.
    delimited,
    /// In the whitespace after a delimiter's boundary: a CRLF ends it.
    padding,
    /// In a part's head.
    head,
    /// After a head's blank line, where a `dash-boundary` ends a part with no content.
    content_start,
    /// In a part's content.
    content,
    /// After the close delimiter.
    epilogue,
};

/// What one state read of its input. With no event, the reader is in a later state.
const Pass = struct { consumed: usize = 0, event: ?MultipartReader.Event = null };

fn read_state(reader: *MultipartReader, input: []const u8) MultipartReader.ReadError!Pass {
    return switch (reader.state) {
        .start => read_start(reader, input),
        .preamble => read_preamble(reader, input),
        .delimited => read_delimited(reader, input),
        .padding => read_padding(reader, input),
        .head => read_head(reader, input),
        .content_start => read_content_start(reader, input),
        .content => read_content(reader, input),
        .epilogue => .{ .consumed = input.len, .event = .end },
    };
}

/// RFC 2046 §5.1.1: `multipart-body := [preamble CRLF] dash-boundary ...`. A body with no
/// preamble opens with the two hyphens.
fn read_start(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .start);
    switch (follow(reader.dash_boundary(), reader.matched, input)) {
        .whole => |len| {
            reader.enter(.delimited);
            return .{ .consumed = len };
        },
        .partial => return reader.hold(input),
        // The body opens with a preamble. The bytes read before hold no CRLF, so no delimiter
        // began in them.
        .none => {
            reader.enter(.preamble);
            return .{};
        },
    }
}

/// RFC 2046 §5.1.1: the preamble is ignored, up to the first delimiter.
fn read_preamble(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .preamble);
    const delimiter = reader.delimiter();
    if (reader.matched > 0) {
        switch (follow(delimiter, reader.matched, input)) {
            .whole => |len| {
                reader.enter(.delimited);
                return .{ .consumed = len };
            },
            .partial => return reader.hold(input),
            // No boundary followed. A delimiter holds one CR, its first byte, so the next one
            // begins in `input`.
            .none => reader.matched = 0,
        }
    }
    switch (search(input, delimiter)) {
        .whole => |at| {
            reader.enter(.delimited);
            return .{ .consumed = at + delimiter.len };
        },
        .cut => |at| {
            _ = reader.hold(input[at..]);
            return .{ .consumed = input.len, .event = .more };
        },
        .none => return .{ .consumed = input.len, .event = .more },
    }
}

/// RFC 2046 §5.1.1: `close-delimiter := delimiter "--"`, and a delimiter that opens a part is
/// followed by `transport-padding CRLF`.
fn read_delimited(reader: *MultipartReader, input: []const u8) MultipartReader.ReadError!Pass {
    assert(reader.state == .delimited);
    if (reader.matched == 0 and input.len > 0 and input[0] != close_mark[0]) {
        reader.enter(.padding);
        return .{};
    }
    switch (follow(close_mark, reader.matched, input)) {
        .whole => |len| {
            reader.enter(.epilogue);
            return .{ .consumed = len, .event = .end };
        },
        .partial => return reader.hold(input),
        // RFC 2046 §5.1.1: one hyphen after the boundary, and then another byte, is neither
        // the close delimiter nor a delimiter's line.
        .none => return error.DelimiterMalformed,
    }
}

fn read_padding(reader: *MultipartReader, input: []const u8) MultipartReader.ReadError!Pass {
    assert(reader.state == .padding);
    // With a CR read before, the line's LF comes next, and no more whitespace.
    const padding_len = if (reader.matched > 0) 0 else std.mem.indexOfNone(u8, input, multipart.whitespace) orelse input.len;
    switch (follow(head.line_end, reader.matched, input[padding_len..])) {
        .whole => |len| {
            // RFC 9110 §2.3: a recipient may bound what it reads of a message. The bound is
            // `multipart_parts_max` (decision 177).
            if (reader.parts == parts_max) return error.PartsTooMany;
            reader.parts += 1;
            reader.enter(.head);
            return .{ .consumed = padding_len + len };
        },
        .partial => {
            _ = reader.hold(input[padding_len..]);
            return .{ .consumed = input.len, .event = .more };
        },
        // RFC 2046 §5.1.1: `delimiter transport-padding CRLF`. Another byte after the boundary
        // makes the line no delimiter, and the boundary may not occur in a part's content.
        .none => return error.DelimiterMalformed,
    }
}

/// Copies the head's bytes into the reader until the blank line, and reports the head then.
fn read_head(reader: *MultipartReader, input: []const u8) MultipartReader.ReadError!Pass {
    assert(reader.state == .head);
    assert(reader.parts > 0);
    // Bounded: each pass takes one byte of the head, which holds `head_len_max` at most.
    for (input, 0..) |byte, index| {
        assert(reader.head_len < head_len_max);
        reader.head[reader.head_len] = byte;
        reader.head_len += 1;
        reader.matched = head_end_matched(reader.matched, byte);
        // RFC 7578 §4.2: each part must hold a Content-Disposition. A head that opens with the
        // blank line holds no field.
        if (reader.head_len == head.line_end.len and reader.matched == head.line_end.len) return error.DispositionMissing;
        if (reader.matched == head_end.len) {
            const part = try head.read(reader.head[0 .. reader.head_len - head.line_end.len]);
            reader.enter(.content_start);
            return .{ .consumed = index + 1, .event = .{ .part = part } };
        }
        // RFC 9110 §2.3: a recipient may bound what it reads of a message. The bound is
        // `multipart_part_head_len_max` (decision 177): no later byte can end the head inside it.
        if (reader.head_len == head_len_max) return error.HeadTooLong;
    }
    return .{ .consumed = input.len, .event = .more };
}

/// How many bytes of `head_end` stand at the end of the head, after `byte` joined a head that
/// ended with `matched` of them. The end holds two CRs, so a CR that does not go on begins it
/// again.
fn head_end_matched(matched: Matched, byte: u8) Matched {
    assert(matched < head_end.len);
    if (byte == head_end[matched]) return matched + 1;
    return @intFromBool(byte == head_end[0]);
}

/// RFC 2046 §5.1.1: `body-part := MIME-part-headers [CRLF *OCTET]`. The CRLF of a head's last
/// line may be the delimiter's own, so a `dash-boundary` straight after the blank line ends a
/// part that has no content.
fn read_content_start(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .content_start);
    const opening = reader.dash_boundary();
    switch (follow(opening, reader.matched, input)) {
        .whole => |len| {
            reader.enter(.delimited);
            return .{ .consumed = len, .event = .part_end };
        },
        .partial => return reader.hold(input),
        .none => {
            // No boundary followed, so the bytes read before are the content's first. The
            // reader hands them on from its own copy of the delimiter.
            const held = opening[0..reader.matched];
            reader.enter(.content);
            return if (held.len > 0) .{ .event = .{ .bytes = held } } else .{};
        },
    }
}

/// Hands on the bytes that stand before the next delimiter. The first bytes of a delimiter at
/// the end of the input are read and counted, and handed on later when no boundary follows.
fn read_content(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .content);
    const delimiter = reader.delimiter();
    if (reader.matched > 0) return follow_content(reader, input);
    const found = search(input, delimiter);
    const content_len = switch (found) {
        .whole, .cut => |at| at,
        .none => input.len,
    };
    if (content_len > 0) return .{ .consumed = content_len, .event = .{ .bytes = input[0..content_len] } };
    switch (found) {
        .whole => {
            reader.enter(.delimited);
            return .{ .consumed = delimiter.len, .event = .part_end };
        },
        .cut => return reader.hold(input),
        // The input is empty.
        .none => return .{ .event = .more },
    }
}

/// Goes on with a delimiter whose first bytes stood at the end of the input before.
fn follow_content(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.matched > 0);
    const delimiter = reader.delimiter();
    switch (follow(delimiter, reader.matched, input)) {
        .whole => |len| {
            reader.enter(.delimited);
            return .{ .consumed = len, .event = .part_end };
        },
        .partial => return reader.hold(input),
        .none => {
            // No boundary followed, so the bytes read before are content. A delimiter holds one
            // CR, its first byte, so the next one begins in `input`, which the next call reads.
            const held = delimiter[0..reader.matched];
            reader.matched = 0;
            return .{ .event = .{ .bytes = held } };
        },
    }
}

/// How the front of `input` goes on with `pattern`, whose first `matched` bytes were read.
const Follow = union(enum) {
    /// The pattern ended in `input`, at this many bytes.
    whole: usize,
    /// Every byte of `input` goes on with the pattern, which has not ended. An empty input does.
    partial,
    /// A byte of `input` differs from the pattern.
    none,
};

fn follow(pattern: []const u8, matched: usize, input: []const u8) Follow {
    assert(matched < pattern.len);
    const rest = pattern[matched..];
    if (std.mem.startsWith(u8, input, rest)) return .{ .whole = rest.len };
    // `input` is shorter than `rest` here, or differs from it.
    if (std.mem.startsWith(u8, rest, input)) return .partial;
    return .none;
}

/// Where the delimiter stands in `input`.
const Search = union(enum) {
    /// The first whole delimiter begins at this index.
    whole: usize,
    /// No whole delimiter stands in `input`, and the bytes from this index to the end begin one.
    cut: usize,
    none,
};

/// Finds the delimiter by its first byte, a CR. The boundary holds no CR, so a delimiter that
/// the end of `input` cuts begins at the last CR.
fn search(input: []const u8, delimiter: []const u8) Search {
    assert(delimiter[0] == '\r');
    assert(std.mem.indexOfScalar(u8, delimiter[1..], '\r') == null);
    var from: usize = 0;
    // Bounded: each pass moves `from` past one CR of `input`.
    for (0..input.len) |_| {
        const at = std.mem.indexOfScalarPos(u8, input, from, '\r') orelse break;
        const rest = input[at..];
        if (std.mem.startsWith(u8, rest, delimiter)) return .{ .whole = at };
        // `rest` is shorter than the delimiter here, or differs from it.
        if (std.mem.startsWith(u8, delimiter, rest)) return .{ .cut = at };
        from = at + 1;
    }
    return .none;
}

test {
    _ = @import("multipart_reader_test.zig");
    _ = @import("multipart_fuzz.zig");
}
