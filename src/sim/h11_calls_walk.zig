//! One line of a walk of `spec/tla/h11_server_calls` (design §8 step 112), as
//! `H11ServerCallsTrace.tla` writes it:
//!
//!     <step> <event> <result> | <phase> <flags> p<reply> w<kind>/<left>/<crlf>
//!         r<kind>/<left>/<chunk state>/<scanned> d<discard left> q<tokens>/<delivered>
//!
//! `event` is the step that led to the state: a unit of the peer's bytes or a call of the
//! program. `result` is the result class that the call must return. The rest is the model's
//! state after the step, each field under the name of the code's field.
const std = @import("std");
const sim = @import("sim");
const h11 = @import("h11");

const limits = sim.constants.h11_calls;
const Connection = h11.Connection;

pub const Phase = @FieldType(Connection, "phase");
pub const WriterKind = @FieldType(@FieldType(Connection, "writer"), "kind");
pub const ReaderKind = @FieldType(@FieldType(Connection, "reader"), "kind");
pub const ChunkState = @FieldType(h11.chunked.Decoder, "state");

pub const Error = error{
    /// A line that `H11ServerCallsTrace.tla` does not write.
    WalkInvalid,
};

/// The space a write call gets: all of the replay's output buffer, or no byte.
pub const OutputSpace = enum { full, zero };

/// The tokens the program holds at a `receive`: those it held, one more, or all the peer sent.
pub const More = enum { held, one, all };

/// How a final response head frames its body, by the field lines it names.
pub const Framing = enum { zero, fixed, chunked, close_delimited, both };

/// A request head of the peer: its method and its body's framing, the Content-Length of a
/// `fixed` one, and whether it carries the close option. `w` asks the websocket upgrade.
pub const Head = struct {
    shape: Shape,
    len: u8,
    close: bool,

    pub const Shape = enum { n, h, c, k, w, f };
};

/// A unit of the peer's bytes.
pub const Unit = union(enum) {
    head: Head,
    byte,
    chunk,
    last,
    tunnel,
    /// Bytes that are no request head, and a lone LF where a chunk-size line starts.
    garbage_head,
    garbage_chunk,
};

pub const Response = struct {
    status: u16,
    framing: Framing,
    len: u8,
    close: bool,
    /// The value of `request_body` when the call is made: `.keep_reading`, or `.discard`.
    keep: bool,
    space: OutputSpace,
};

pub const Sized = struct { len: u8, space: OutputSpace };
pub const End = struct { trailers: bool, space: OutputSpace };

/// A 101 (Switching Protocols) head: whether its field lines name the websocket upgrade.
pub const Switch = struct { named: bool, space: OutputSpace };

pub const Event = union(enum) {
    init,
    peer: Unit,
    receive: More,
    response: Response,
    interim: OutputSpace,
    upgrade: Switch,
    badstatus,
    body: Sized,
    count: u8,
    chunkhead: Sized,
    end: End,
    pending: OutputSpace,
    closed,
    /// `fail` with this status, or with none at 0.
    fail: u16,
};

/// The state of the connection that the model and the code must share after each step.
pub const State = struct {
    phase: Phase,
    end_unreported: bool,
    close_after: bool,
    answered: bool,
    responded: bool,
    failed: bool,
    reply_status: u16,
    writer_kind: WriterKind,
    writer_remaining: u64,
    writer_crlf_unsent: bool,
    reader_kind: ReaderKind,
    reader_remaining: u64,
    chunk_state: ChunkState,
    scanned: u32,
    discard_left: u64,
    wire_tokens: u32,
    delivered_tokens: u32,

    /// The state with each field that the code or the model leaves stale set to one value: the
    /// reader of a connection that failed, the count of a reader that is not `fixed`, the
    /// decoder of one that is not `chunked`, and the bound outside the `discard` phase.
    pub fn compared(state: State) State {
        var result = state;
        if (state.failed) result.reader_kind = .none;
        if (result.reader_kind != .fixed) result.reader_remaining = 0;
        if (result.reader_kind != .chunked) {
            result.chunk_state = .size_line;
            result.scanned = 0;
        }
        if (state.phase != .discard) result.discard_left = 0;
        return result;
    }
};

pub const Line = struct {
    step: u32,
    event: Event,
    /// The text of the event, for the census.
    event_text: []const u8,
    result: []const u8,
    state: State,
};

/// The bound of a walk's connection, from the line `config <discard_len_max>`, or null when
/// `text` is no such line.
pub fn config(text: []const u8) Error!?u64 {
    const prefix = "config ";
    if (!std.mem.startsWith(u8, text, prefix)) return null;
    return try number(u64, text[prefix.len..]);
}

pub fn parse(text: []const u8) Error!Line {
    var halves = std.mem.splitSequence(u8, text, " | ");
    var words = std.mem.tokenizeScalar(u8, halves.first(), ' ');
    const step = try number(u32, try next(&words));
    const event_text = try next(&words);
    const result = try next(&words);
    return .{
        .step = step,
        .event = try parse_event(event_text),
        .event_text = event_text,
        .result = result,
        .state = try parse_state(halves.next() orelse return error.WalkInvalid),
    };
}

fn next(words: anytype) Error![]const u8 {
    return words.next() orelse error.WalkInvalid;
}

fn number(comptime Integer: type, text: []const u8) Error!Integer {
    return std.fmt.parseInt(Integer, text, limits.radix) catch error.WalkInvalid;
}

fn word(comptime Enum: type, text: []const u8) Error!Enum {
    return std.meta.stringToEnum(Enum, text) orelse error.WalkInvalid;
}

/// Whether `text` is `letter`, where "-" is the flag not set.
fn flag(text: []const u8, letter: []const u8) Error!bool {
    if (std.mem.eql(u8, text, letter)) return true;
    if (std.mem.eql(u8, text, "-")) return false;
    return error.WalkInvalid;
}

fn parse_event(text: []const u8) Error!Event {
    var parts = std.mem.splitScalar(u8, text, ':');
    const kind = word(std.meta.Tag(Event), parts.first()) catch return error.WalkInvalid;
    return switch (kind) {
        .init => .init,
        .upgrade => .{ .upgrade = .{ .named = try flag(try next(&parts), "n"), .space = try word(OutputSpace, try next(&parts)) } },
        .badstatus => .badstatus,
        .closed => .closed,
        .peer => .{ .peer = try parse_unit(try next(&parts)) },
        .receive => .{ .receive = try word(More, try next(&parts)) },
        .response => .{ .response = try parse_response(&parts) },
        .interim => .{ .interim = try word(OutputSpace, try next(&parts)) },
        .pending => .{ .pending = try word(OutputSpace, try next(&parts)) },
        .body => .{ .body = try parse_sized(&parts) },
        .chunkhead => .{ .chunkhead = try parse_sized(&parts) },
        .count => .{ .count = try number(u8, try next(&parts)) },
        .end => .{ .end = .{ .trailers = try flag(try next(&parts), "t"), .space = try word(OutputSpace, try next(&parts)) } },
        .fail => .{ .fail = try number(u16, try next(&parts)) },
    };
}

fn parse_sized(parts: anytype) Error!Sized {
    const len = try number(u8, try next(parts));
    return .{ .len = len, .space = try word(OutputSpace, try next(parts)) };
}

/// `<status>:<framing>[<len>]:<c or ->:<k or ->:<space>`.
fn parse_response(parts: anytype) Error!Response {
    const status = try number(u16, try next(parts));
    const framing_text = try next(parts);
    const fixed = @tagName(Framing.fixed);
    const is_fixed = std.mem.startsWith(u8, framing_text, fixed);
    return .{
        .status = status,
        .framing = if (is_fixed) .fixed else try word(Framing, framing_text),
        .len = if (is_fixed) try number(u8, framing_text[fixed.len..]) else 0,
        .close = try flag(try next(parts), "c"),
        .keep = try flag(try next(parts), "k"),
        .space = try word(OutputSpace, try next(parts)),
    };
}

/// A unit's name, or a head's token: `H`, the head's shape, the Content-Length of a `fixed`
/// one, and `!` for the close option.
fn parse_unit(text: []const u8) Error!Unit {
    const Name = enum { byte, chunk, last, tunnel, G, g };
    if (std.meta.stringToEnum(Name, text)) |name| return switch (name) {
        .byte => .byte,
        .chunk => .chunk,
        .last => .last,
        .tunnel => .tunnel,
        .G => .garbage_head,
        .g => .garbage_chunk,
    };
    if (text.len <= 1 or text[0] != 'H') return error.WalkInvalid;
    const close = text[text.len - 1] == '!';
    const body = text[1 .. text.len - @intFromBool(close)];
    if (body.len == 0) return error.WalkInvalid;
    const shape = try word(Head.Shape, body[0..1]);
    const len = if (shape == .f) try number(u8, body[1..]) else 0;
    return .{ .head = .{ .shape = shape, .len = len, .close = close } };
}

/// The model's state, as the comment at the top of the file lays it out.
fn parse_state(text: []const u8) Error!State {
    var words = std.mem.tokenizeScalar(u8, text, ' ');
    const phase = try word(Phase, try next(&words));
    const flags = try parse_flags(try next(&words));
    const reply_status = try number(u16, try field(&words, 'p'));
    var writer = std.mem.splitScalar(u8, try field(&words, 'w'), '/');
    const writer_kind = try word(WriterKind, writer.first());
    const writer_remaining = try number(u64, try next(&writer));
    const writer_crlf_unsent = try flag(try next(&writer), "c");
    var reader = std.mem.splitScalar(u8, try field(&words, 'r'), '/');
    const reader_kind = try word(ReaderKind, reader.first());
    const reader_remaining = try number(u64, try next(&reader));
    const chunk_state = try word(ChunkState, try next(&reader));
    const scanned = try number(u32, try next(&reader));
    const discard_left = try number(u64, try field(&words, 'd'));
    var queue = std.mem.splitScalar(u8, try field(&words, 'q'), '/');
    const wire_tokens = try number(u32, queue.first());
    return .{
        .phase = phase,
        .end_unreported = flags[0],
        .close_after = flags[1],
        .answered = flags[flag_answered],
        .responded = flags[flag_responded],
        .failed = flags[flag_failed],
        .reply_status = reply_status,
        .writer_kind = writer_kind,
        .writer_remaining = writer_remaining,
        .writer_crlf_unsent = writer_crlf_unsent,
        .reader_kind = reader_kind,
        .reader_remaining = reader_remaining,
        .chunk_state = chunk_state,
        .scanned = scanned,
        .discard_left = discard_left,
        .wire_tokens = wire_tokens,
        .delivered_tokens = try number(u32, try next(&queue)),
    };
}

/// The letters of the flags, in the order the model writes them: `end_unreported`, `close_after`,
/// `answered`, `responded`, and whether the connection failed.
const flag_letters = "ECARF";
const flag_answered = 2;
const flag_responded = 3;
const flag_failed = 4;

fn parse_flags(text: []const u8) Error![flag_letters.len]bool {
    if (text.len != flag_letters.len) return error.WalkInvalid;
    var flags: [flag_letters.len]bool = @splat(false);
    for (text, flag_letters, &flags) |found, letter, *set| {
        if (found != letter and found != '-') return error.WalkInvalid;
        set.* = found == letter;
    }
    return flags;
}

/// The next word without its first byte, which must be `letter`.
fn field(words: anytype, letter: u8) Error![]const u8 {
    const text = try next(words);
    if (text.len == 0 or text[0] != letter) return error.WalkInvalid;
    return text[1..];
}

test "a line of a walk gives its step, its event, its result and the model's state" {
    const line = try parse("7 response:200:fixed2:-:k:full wrote | body -CA-- p0 wfixed/2/- rchunked/0/data_end/0 d0 q3/1");
    try std.testing.expectEqual(7, line.step);
    try std.testing.expectEqualStrings("wrote", line.result);
    const response = line.event.response;
    try std.testing.expect(response.framing == .fixed and response.len == flag_answered and response.keep and !response.close);
    try std.testing.expect(line.state.phase == .body and line.state.close_after and line.state.answered);
    try std.testing.expect(!line.state.end_unreported and !line.state.responded and !line.state.failed);
    try std.testing.expect(line.state.writer_kind == .fixed and line.state.reader_kind == .chunked);
    try std.testing.expect(line.state.chunk_state == .data_end and line.state.delivered_tokens == 1);
}

test "a head's token names its shape, its length and the close option" {
    const fixed = (try parse_event("peer:Hf2!")).peer.head;
    try std.testing.expect(fixed.shape == .f and fixed.close and fixed.len != 0);
    const plain = (try parse_event("peer:Hn")).peer.head;
    try std.testing.expect(plain.shape == .n and !plain.close);
    try std.testing.expect((try parse_event("peer:Hw!")).peer.head.shape == .w);
    try std.testing.expect((try parse_event("peer:g")).peer == .garbage_chunk);
    try std.testing.expectError(error.WalkInvalid, parse_event("peer:H"));
    try std.testing.expectError(error.WalkInvalid, parse_event("stop"));
}

test "a 101's event names whether its field lines name the upgrade, and its space" {
    const named = (try parse_event("upgrade:n:full")).upgrade;
    try std.testing.expect(named.named and named.space == .full);
    const bare = (try parse_event("upgrade:-:zero")).upgrade;
    try std.testing.expect(!bare.named and bare.space == .zero);
    try std.testing.expectError(error.WalkInvalid, parse_event("upgrade"));
}

test "config gives a walk's discard bound, and null for another line" {
    try std.testing.expectEqual(1000, (try config("config 1000")).?);
    try std.testing.expectEqual(null, try config("0 init - | head ----- p0"));
}
