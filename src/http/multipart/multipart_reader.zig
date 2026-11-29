//! The reader of a `multipart/form-data` body (RFC 7578, with the syntax of RFC 2046 §5.1.1;
//! decision 177, design §8 step 82). A route that takes a form places one `MultipartReader`,
//! and passes `next` the body's bytes as they arrive.
//!
//! The reader holds no part. Its state is the delimiter, where it stands in the body, and a
//! count of parts. `next` reads the front of the bytes it was given and returns one event: a
//! part's head, bytes of the part's content, the part's end, or the body's end. Each slice of
//! an event is a part of those bytes, so the reader copies none.
//!
//! `next` says how many bytes it read. The bytes after them are not read yet: the program passes
//! them again in its next call, with the bytes that arrived since. The event `more` says that
//! the bytes left begin a delimiter or a head that is not whole. The reader leaves fewer than
//! `constants.limits.multipart_part_head_len_max` bytes unread, so a program whose buffer holds
//! as many always gets an event of the bytes it holds.
const std = @import("std");
const assert = std.debug.assert;
const constants = @import("../constants.zig");
const multipart = @import("multipart.zig");
const head = @import("multipart_reader_head.zig");

const delimiter_prefix = constants.protocol.multipart_delimiter_prefix;
const delimiter_len_max = constants.protocol.multipart_delimiter_len_max;
const head_len_max = constants.limits.multipart_part_head_len_max;
const parts_max = constants.limits.multipart_parts_max;

/// The two hyphens that follow the boundary of a close delimiter (RFC 2046 §5.1.1).
const close_mark = "--";
/// The end of a head: the CRLF of its last line, and the blank line.
const head_end = head.line_end ++ head.line_end;

pub const MultipartReader = struct {
    // Each field is colibri's. A program makes a reader with `init`, and reads none of them.
    /// The delimiter: a CRLF, two hyphens and the boundary (RFC 2046 §5.1.1).
    delimiter_bytes: [delimiter_len_max]u8,
    delimiter_len: std.math.IntFittingRange(0, delimiter_len_max),
    state: State = .start,
    /// The parts whose head line the reader passed.
    parts: std.math.IntFittingRange(0, parts_max) = 0,

    pub const Part = head.Part;

    /// What one `next` found at the front of its input.
    pub const Event = union(enum) {
        /// The bytes left begin a delimiter or a head that is not whole, or none is left. The
        /// program passes the bytes left again, with the bytes that follow.
        more,
        /// A part's head. Its slices are parts of the input, as they were sent.
        part: Part,
        /// Bytes of the part's content, a slice of the input.
        bytes: []const u8,
        /// The part's content ended at a delimiter.
        part_end,
        /// The close delimiter arrived. Each later call reads its whole input and returns `end`
        /// again, since RFC 2046 §5.1.1 says to ignore what follows the close delimiter.
        end,
    };

    /// The bytes of the input that `next` read, and what it found in them.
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

    /// A reader of the body whose Content-Type names `boundary`, which `multipart.boundary`
    /// reads. It copies the boundary.
    pub fn init(boundary: []const u8) InitError!MultipartReader {
        // RFC 2046 §5.1.1: boundary := 0*69<bchars> bcharsnospace.
        if (!multipart.is_boundary(boundary)) return error.BoundaryMalformed;
        // The bytes past the delimiter are 0, so a reader holds no byte that nothing wrote.
        var reader: MultipartReader = .{
            .delimiter_bytes = @splat(0),
            .delimiter_len = @intCast(delimiter_prefix.len + boundary.len),
        };
        @memcpy(reader.delimiter_bytes[0..delimiter_prefix.len], delimiter_prefix);
        @memcpy(reader.delimiter_bytes[delimiter_prefix.len..][0..boundary.len], boundary);
        assert(reader.delimiter().len > delimiter_prefix.len);
        return reader;
    }

    /// Reads the front of `input`: the body's bytes that no call read yet, in their order. It
    /// returns how many it read and one event. A refusal changes nothing in the reader, so the
    /// same input is refused again.
    pub fn next(reader: *MultipartReader, input: []const u8) ReadError!Step {
        const state_entered = reader.state;
        const parts_entered = reader.parts;
        errdefer {
            reader.state = state_entered;
            reader.parts = parts_entered;
        }
        var consumed: usize = 0;
        // Bounded: a pass returns an event, or leaves the reader in a later state of `State`.
        for (0..std.enums.values(State).len) |_| {
            const state_before = reader.state;
            const pass = try read_state(reader, input[consumed..]);
            consumed += pass.consumed;
            assert(consumed <= input.len);
            if (pass.event) |event| return .{ .consumed = consumed, .event = event };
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
};

/// Where the reader stands in the body, in the order of RFC 2046 §5.1.1's `multipart-body`. A
/// state that hands on no event is followed by a later one.
const State = enum {
    /// No byte was read. The body may open with `dash-boundary`, with no CRLF before it.
    start,
    /// In the preamble, before the first delimiter.
    preamble,
    /// After a delimiter's boundary: "--", whitespace or a CRLF follows.
    delimited,
    /// In the whitespace after a delimiter's boundary: a CRLF ends it.
    padding,
    /// At a part's head.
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
    const opening = reader.dash_boundary();
    switch (front(input, opening)) {
        .whole => {
            reader.state = .delimited;
            return .{ .consumed = opening.len };
        },
        .cut => return .{ .event = .more },
        .none => {
            reader.state = .preamble;
            return .{};
        },
    }
}

/// RFC 2046 §5.1.1: the preamble is ignored, up to the first delimiter.
fn read_preamble(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .preamble);
    switch (search(input, reader.delimiter())) {
        .whole => |at| {
            reader.state = .delimited;
            return .{ .consumed = at + reader.delimiter().len };
        },
        .cut => |at| return .{ .consumed = at, .event = .more },
        .none => return .{ .consumed = input.len, .event = .more },
    }
}

/// RFC 2046 §5.1.1: `close-delimiter := delimiter "--"`, and a delimiter that opens a part is
/// followed by `transport-padding CRLF`.
fn read_delimited(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .delimited);
    switch (front(input, close_mark)) {
        .whole => {
            reader.state = .epilogue;
            return .{ .consumed = close_mark.len, .event = .end };
        },
        .cut => return .{ .event = .more },
        .none => {
            reader.state = .padding;
            return .{};
        },
    }
}

fn read_padding(reader: *MultipartReader, input: []const u8) MultipartReader.ReadError!Pass {
    assert(reader.state == .padding);
    const padding_len = std.mem.indexOfNone(u8, input, multipart.whitespace) orelse input.len;
    switch (front(input[padding_len..], head.line_end)) {
        .whole => {},
        .cut => return .{ .consumed = padding_len, .event = .more },
        // RFC 2046 §5.1.1: `delimiter transport-padding CRLF`. Another byte after the boundary
        // makes the line no delimiter, and the boundary may not occur in a part's content.
        .none => return error.DelimiterMalformed,
    }
    // RFC 9110 §2.3: a recipient may bound what it reads of a message. The bound is
    // `multipart_parts_max` (decision 177).
    if (reader.parts == parts_max) return error.PartsTooMany;
    reader.parts += 1;
    reader.state = .head;
    return .{ .consumed = padding_len + head.line_end.len };
}

fn read_head(reader: *MultipartReader, input: []const u8) MultipartReader.ReadError!Pass {
    assert(reader.state == .head);
    assert(reader.parts > 0);
    switch (front(input, head.line_end)) {
        // RFC 7578 §4.2: each part must hold a Content-Disposition. A head that opens with the
        // blank line holds no field.
        .whole => return error.DispositionMissing,
        .cut => return .{ .event = .more },
        .none => {},
    }
    const lines_end = std.mem.indexOf(u8, input[0..@min(input.len, head_len_max)], head_end) orelse {
        // RFC 9110 §2.3: a recipient may bound what it reads of a message. The bound is
        // `multipart_part_head_len_max` (decision 177): no later byte can end the head inside it.
        if (input.len >= head_len_max) return error.HeadTooLong;
        return .{ .event = .more };
    };
    const part = try head.read(input[0 .. lines_end + head.line_end.len]);
    reader.state = .content_start;
    return .{ .consumed = lines_end + head_end.len, .event = .{ .part = part } };
}

/// RFC 2046 §5.1.1: `body-part := MIME-part-headers [CRLF *OCTET]`. The CRLF of a head's last
/// line may be the delimiter's own, so a `dash-boundary` straight after the blank line ends a
/// part that has no content.
fn read_content_start(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .content_start);
    const opening = reader.dash_boundary();
    switch (front(input, opening)) {
        .whole => {
            reader.state = .delimited;
            return .{ .consumed = opening.len, .event = .part_end };
        },
        .cut => return .{ .event = .more },
        .none => {
            reader.state = .content;
            return .{};
        },
    }
}

/// Hands on the bytes that stand before the next delimiter, and no byte that may begin it.
fn read_content(reader: *MultipartReader, input: []const u8) Pass {
    assert(reader.state == .content);
    const found = search(input, reader.delimiter());
    const content_len = switch (found) {
        .whole, .cut => |at| at,
        .none => input.len,
    };
    if (content_len > 0) return .{ .consumed = content_len, .event = .{ .bytes = input[0..content_len] } };
    // No content stands at the front: the delimiter does, whole or cut, or the input is empty.
    if (found != .whole) return .{ .event = .more };
    reader.state = .delimited;
    return .{ .consumed = reader.delimiter().len, .event = .part_end };
}

/// How `text` stands at the front of `input`.
const Front = enum {
    /// `input` begins with all of `text`.
    whole,
    /// `input` is the beginning of `text`, and not all of it.
    cut,
    /// `input` does not begin with `text`, whatever follows.
    none,
};

fn front(input: []const u8, text: []const u8) Front {
    assert(text.len > 0);
    if (std.mem.startsWith(u8, input, text)) return .whole;
    // `input` is shorter than `text` here, or differs from it.
    if (std.mem.startsWith(u8, text, input)) return .cut;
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
