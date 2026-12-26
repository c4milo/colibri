//! The program of the websocket hostile check (`websocket_hostile_check.zig`): one call a step.
//! Each call keeps the contract its doc comment states, since a program that breaks one is in
//! error and colibri may halt on it. What the seed chooses is the order and the values: a call
//! between any two pieces of the peer's bytes, a message of any pieces into spaces of any
//! length, another kind inside a message, a Close frame in the middle of a message, and each
//! call on a connection that failed or closed (decision 187 rulings 1 and 2).
//!
//! The contracts the driver keeps:
//!   - `receive` gets the bytes it did not consume again, at the start of its input, and so
//!     do `receive_into` and `peek_message`;
//!   - the output of `take_message` holds the message's bytes, and no more;
//!   - a frame's payload follows the header that `write_data_header` wrote, in space that
//!     holds both, masked with the call's key at a client;
//!   - a client's call passes a masking key, and a server's passes none (RFC 6455 §5.1);
//!   - a text message's bytes are UTF-8 (RFC 6455 §5.6), which the connection does not check;
//!   - each call of one compressed message names the same encoder.
const std = @import("std");
const sim = @import("sim");
const websocket = @import("websocket");
const websocket_hostile_world = @import("websocket_hostile_world.zig");
const websocket_hostile_into = @import("websocket_hostile_into.zig");
const websocket_hostile_mirror = @import("websocket_hostile_mirror.zig");
const websocket_hostile_pattern = @import("websocket_hostile_pattern.zig");

const limits = sim.constants.websocket_hostile;
const protocol = websocket.constants.protocol;
const World = websocket_hostile_world.World;
const Violation = websocket_hostile_world.Violation;

/// What the program does at one step.
pub const Kind = enum(u8) {
    receive,
    /// A piece of a message that is sent as it is, and of a compressed one.
    data,
    data_compressed,
    /// A frame of a message whose payload the program places after the header it asked for.
    data_placed,
    ping,
    pong,
    /// The program's Close frame.
    close,
    /// The connection's unsent frame.
    pending,
    /// The reads that change nothing.
    query,
    /// The program closes the transport.
    transport,
    /// A step of a program that seldom calls `receive`, which calls nothing.
    idle,
};

/// The kinds a step draws from. `receive` and the calls that move a message on come more often.
const draws = [_]Kind{
    .receive, .receive, .receive,     .receive,     .receive,         .data,            .data,
    .data,    .pending, .pending,     .ping,        .data_compressed, .data_compressed, .pong,
    .close,   .query,   .data_placed, .data_placed,
};

const reason_long: [limits.reason_len_past]u8 = @splat('r');
/// The reasons the program's Close frame carries, and the ones that `write_close` refuses: one byte too long for a
/// control frame, and bytes that are not UTF-8.
const reasons = [_][]const u8{ "", "bye", "caf\u{e9}", reason_long[0..protocol.close_reason_len_max] };
const reasons_refused = [_][]const u8{ &reason_long, "\xc3\x28" };

pub fn step(world: *World) Violation!Kind {
    const kind = world.pick(Kind, &draws);
    switch (kind) {
        .receive => {
            if (world.plan.shape == .deaf and !world.one_in(limits.deaf_receive_one_in)) return .idle;
            try receive(world);
        },
        .data => try data(world, false),
        .data_compressed => try data(world, true),
        .data_placed => try data_placed(world),
        .ping, .pong => try control(world, kind),
        .close => return closing(world),
        .pending => try pending(world),
        .query => try query(world),
        .transport, .idle => unreachable,
    }
    return kind;
}

/// Gives the connection a piece more of the peer's bytes, and calls `receive` while it
/// consumes bytes or returns events.
fn receive(world: *World) Violation!void {
    const held = world.queued_len - world.delivered_len;
    const drawn = world.random.below(piece_draws);
    var piece: u64 = held;
    if (drawn <= 1) piece = drawn;
    if (drawn == piece_draw_short) piece = world.random.between(1, limits.piece_short_max);
    world.delivered_len += @intCast(@min(piece, held));
    for (0..limits.receive_calls_max) |_| {
        if (!try read_once(world)) return;
    }
}

/// One read of the peer's bytes, through the call the seed draws: `receive`, which unmasks in
/// place, `receive_into`, or `take_message` for a message that `peek_message` finds whole.
fn read_once(world: *World) Violation!bool {
    return switch (world.random.below(read_ways)) {
        0 => world.receive_once(),
        1 => websocket_hostile_into.receive_once(world),
        else => if (try websocket_hostile_into.take_once(world)) true else websocket_hostile_into.receive_once(world),
    };
}
const read_ways: u64 = 3;
/// The pieces a step draws from: none, one byte, a short piece, and in each other draw all.
const piece_draws: u64 = 6;
const piece_draw_short: u64 = 2;

/// What one call of `write_data` passes.
const DataCall = struct {
    kind: websocket.Kind,
    compressed: bool,
    /// The call names another kind or another coding than the message being written (RFC 6455
    /// §5.4), which `write_data` refuses.
    odd: bool,
    last: bool,
    len: usize,
    space_len: usize,
};

/// Draws a call: a piece of the message being written, or the first of a new one.
fn draw_data(world: *World, compressed_drawn: bool) DataCall {
    const continuing = world.out_message != null;
    var call: DataCall = undefined;
    call.kind = world.out_message orelse if (world.coin()) .text else .binary;
    call.compressed = if (continuing) world.out_compressed else compressed_drawn;
    call.odd = continuing and world.one_in(limits.odd_one_in);
    if (call.odd and world.coin()) call.compressed = !call.compressed else if (call.odd) call.kind = other(call.kind);
    call.len = world.pick(usize, &limits.payload_lens);
    if (world.one_in(limits.long_one_in)) call.len = limits.payload_len_long;
    call.last = world.coin();
    call.space_len = world.pick(usize, &limits.write_spaces);
    if (world.expected_out_data.len > limits.records_held_max) {
        call.len = 0;
        call.last = true;
        call.space_len = limits.output_len;
    }
    return call;
}

/// One call of `write_data`.
fn data(world: *World, compressed_drawn: bool) Violation!void {
    const call = draw_data(world, compressed_drawn);
    const piece = pattern_of(call.kind, world.out_offset)[0..call.len];
    const result = world.connection.write_data(world.space(call.space_len), piece, .{
        .kind = call.kind,
        .last = call.last,
        .mask_key = world.subject_key(),
        .encoder = if (call.compressed) &world.encoder else null,
    });
    const written_len = (try world.written(if (result) |sent| sent.written else |refusal| refusal, call.space_len)) orelse return;
    const sent = result catch unreachable;
    // A message takes one kind and one coding, and a compressed one an agreed extension.
    if (call.odd or (call.compressed and !world.agreed) or sent.consumed > piece.len) return error.WrittenDiffers;
    data_sent(world, call, piece[0..sent.consumed], sent.ended);
    if (written_len > 0) try websocket_hostile_mirror.read_frame(world, written_len);
}

/// One call of `write_data_header`, and the frame's payload placed after the header: the
/// frame that `write_data` writes for a message that is sent as it is. The call names no
/// coding, so the connection refuses it inside a compressed message, and inside a message of
/// another kind (RFC 6455 §5.4).
fn data_placed(world: *World) Violation!void {
    var call = draw_data(world, false);
    const refused = if (world.out_message) |kind| world.out_compressed or kind != call.kind else false;
    call.compressed = false;
    const piece = pattern_of(call.kind, world.out_offset)[0..call.len];
    const key = world.subject_key();
    const header_len = websocket.frame.header_len(call.len, key != null);
    // A frame that the space does not hold gets space for less than its header, which the call
    // refuses: a program asks for a header once it has space for the payload after it.
    const fits = call.space_len >= header_len + call.len;
    const output = world.space(call.space_len);
    const header_space = if (fits) output else output[0..@min(call.space_len, header_len - 1)];
    const result = world.connection.write_data_header(header_space, call.len, .{ .kind = call.kind, .last = call.last, .mask_key = key });
    const written_len = (try world.written(result, call.space_len)) orelse return;
    if (refused or !fits or written_len != header_len) return error.WrittenDiffers;
    const payload = output[header_len..][0..call.len];
    @memcpy(payload, piece);
    // RFC 6455 §5.3: a client masks the payload it places, with the key the header carries.
    if (key) |held| websocket.frame.mask(payload, held, 0);
    data_sent(world, call, piece, call.last);
    try websocket_hostile_mirror.read_frame(world, header_len + call.len);
}

/// Adds the records of what a call of `write_data` took: the start of a new message, its
/// bytes, and its end.
fn data_sent(world: *World, call: DataCall, taken: []const u8, ended: bool) void {
    if (world.out_message == null) {
        world.expected_out_data.message(call.kind);
        world.out_message = call.kind;
        world.out_compressed = call.compressed;
    }
    world.expected_out_data.data(taken);
    world.out_offset += taken.len;
    if (!ended) return;
    world.expected_out_data.end();
    world.out_message = null;
    world.out_offset = 0;
    world.counts.compressed_written += @intFromBool(call.compressed);
}

fn other(kind: websocket.Kind) websocket.Kind {
    return if (kind == .text) .binary else .text;
}

/// The bytes of a message of `kind` from its byte `offset`: ASCII for a text, so that a piece
/// from any place is UTF-8.
fn pattern_of(kind: websocket.Kind, offset: usize) []const u8 {
    return switch (kind) {
        .text => websocket_hostile_pattern.ascii[offset % websocket_hostile_pattern.ascii_cycle.len ..],
        .binary => websocket_hostile_pattern.binary[offset % websocket_hostile_pattern.binary_cycle_len ..],
    };
}

/// A Ping or a Pong of the program's (RFC 6455 §5.5.2, §5.5.3), with a payload of one byte too
/// many once in `odd_one_in`.
fn control(world: *World, kind: Kind) Violation!void {
    var len = world.pick(usize, &limits.control_lens);
    const odd = world.one_in(limits.odd_one_in);
    if (odd) len = limits.control_len_past;
    const payload = websocket_hostile_pattern.binary[0..len];
    const space_len = world.pick(usize, &limits.write_spaces);
    const output = world.space(space_len);
    const key = world.subject_key();
    const result = if (kind == .ping) world.connection.write_ping(output, payload, key) else world.connection.write_pong(output, payload, key);
    const written_len = (try world.written(result, space_len)) orelse return;
    if (odd) return error.WrittenDiffers;
    if (kind == .ping) world.expected_out.ping(payload) else world.expected_out.pong(payload);
    try websocket_hostile_mirror.read_frame(world, written_len);
}

/// The program's Close frame once in a few draws, and the close of the transport once in
/// `ending_one_in`. The other draws write the connection's unsent frame.
fn closing(world: *World) Violation!Kind {
    if (world.one_in(limits.ending_one_in)) {
        try world.close_transport();
        return .transport;
    }
    if (!world.one_in(close_draws)) {
        try pending(world);
        return .pending;
    }
    try close(world);
    return .close;
}
const close_draws: u64 = 4;

/// One call of `write_close` (RFC 6455 §7.1.2), with a value that it refuses once in
/// `odd_one_in`.
fn close(world: *World) Violation!void {
    var code: ?websocket.CloseCode = @enumFromInt(world.pick(u16, &limits.close_codes));
    var reason = world.pick([]const u8, &reasons);
    if (world.coin()) {
        code = null;
        reason = "";
    }
    const odd = world.one_in(limits.odd_one_in);
    if (odd) switch (world.random.below(odd_closes)) {
        // RFC 6455 §7.4: a status code that no Close frame carries.
        0 => code = @enumFromInt(world.pick(u16, &limits.close_codes_refused)),
        // RFC 6455 §5.5: a reason that is too long, or that is not UTF-8.
        1 => {
            code = .normal;
            reason = world.pick([]const u8, &reasons_refused);
        },
        // RFC 6455 §5.5.1: a reason with no status code before it.
        else => {
            code = null;
            reason = "why";
        },
    };
    const space_len = world.pick(usize, &limits.write_spaces);
    const result = world.connection.write_close(world.space(space_len), .{ .code = code, .reason = reason }, world.subject_key());
    const written_len = (try world.written(result, space_len)) orelse return;
    if (odd) return error.WrittenDiffers;
    var body: [protocol.control_payload_len_max]u8 = undefined;
    var body_len: usize = 0;
    if (code) |held| {
        std.mem.writeInt(u16, body[0..protocol.close_code_len], @intFromEnum(held), .big);
        @memcpy(body[protocol.close_code_len..][0..reason.len], reason);
        body_len = protocol.close_code_len + reason.len;
    }
    websocket_hostile_mirror.close_written(world, body[0..body_len]);
    try websocket_hostile_mirror.read_frame(world, written_len);
}
const odd_closes: u64 = 3;

/// One call of `write_pending`: the unsent Pong or Close frame, or none.
fn pending(world: *World) Violation!void {
    const space_len = world.pick(usize, &limits.write_spaces);
    const has_unsent = world.connection.has_unsent_frames();
    const len = (try world.written(world.connection.write_pending(world.space(space_len), world.subject_key()), space_len)).?;
    // A connection with no unsent frame writes nothing.
    if (len > 0 and !has_unsent) return error.StateDiffers;
    if (len > 0) try websocket_hostile_mirror.read_pending(world, len);
}

/// The reads that change nothing: `has_unsent_frames`, `message_len`, and `closed`, which is
/// held to the frames that passed (RFC 6455 §7.1.4).
fn query(world: *World) Violation!void {
    const closed = world.connection.closed();
    if (closed != (world.transport_closed or (world.out_closed and world.close_in.seen))) return error.StateDiffers;
    // A length is stated inside a message alone, and by a connection that still reads.
    const stated = world.connection.message_len();
    if (stated != null and (!world.reading.open or world.ended())) return error.StateDiffers;
    world.fold_query(@as(u64, @intFromBool(world.connection.has_unsent_frames())) << 1 | @intFromBool(closed));
    world.fold_query(stated orelse std.math.maxInt(u64));
}
