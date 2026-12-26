//! The steps of the h3 hostile check's peer that write the parts of a message on a request
//! stream (`h3_hostile_peer.zig`): a header section, DATA frames and a trailer section (RFC 9114
//! §4.1). An honest peer writes each part when it may come. A hostile one writes the part drawn,
//! a field section that is no message, or a DATA frame that states a false length.
const std = @import("std");
const sim = @import("sim");
const h3 = @import("h3");
const h3_hostile_world = @import("h3_hostile_world.zig");
const h3_hostile_wire = @import("h3_hostile_wire.zig");
const h3_hostile_peer = @import("h3_hostile_peer.zig");

const Writer = h3.core.Writer;
const limits = sim.constants.h3_hostile;
const protocol = h3.constants.protocol;
const World = h3_hostile_world.World;

pub const Part = enum { headers, data };

/// Writes the next part of a message on a request stream (RFC 9114 §4.1): mostly the part that
/// may come now, and once in `hostile_one_in` the part drawn, whatever came before.
pub fn part(world: *World, drawn: Part) void {
    const id = message_stream(world);
    const entry = world.table.find(id) orelse return;
    var writer = h3_hostile_peer.begin(world, id) orelse return;
    var taken = drawn;
    if (!world.hostile()) {
        // §4.1: a header section, then DATA frames, then at most one trailer section.
        if (entry.peer_phase == .head) taken = .headers;
        if (entry.peer_phase == .done) return h3_hostile_peer.other(world, id, &h3_hostile_peer.request_refused);
        if (entry.peer_phase == .cut) return;
    }
    switch (taken) {
        .headers => section(world, &writer, entry),
        .data => data(world, &writer, id, entry),
    }
    // §7.1: a stream that ends inside a frame is a connection error, so the peer's `finish`
    // ends a stream whose frame is cut, at a later step.
    h3_hostile_peer.commit(world, id, &writer, entry.peer_phase != .cut and world.one_in(limits.end_stream_one_in));
}

/// The stream of the next message part. An honest peer writes on a request stream that takes
/// its bytes and whose message has a part left: a server answers a request that arrived (RFC
/// 9114 §4.1), and a client opens a stream for a new request when it has none, and at one part
/// in `split_one_in` (§6.1).
fn message_stream(world: *World) u64 {
    if (world.hostile()) return world.stray_stream(world.latest_stream(), false);
    const client = world.plan.role == .server;
    if (client and world.one_in(limits.split_one_in)) return world.open_peer_stream(.bidirectional) orelse world.latest_stream();
    const first = world.random.below(limits.known_streams_max);
    for (0..limits.known_streams_max) |offset| {
        const id = world.known[@intCast((first + offset) % limits.known_streams_max)];
        const entry = world.table.find(id) orelse continue;
        if (entry.peer_phase == .done or entry.peer_phase == .cut) continue;
        if (world.peer_writable(id)) return id;
    }
    if (client) return world.open_peer_stream(.bidirectional) orelse world.latest_stream();
    return world.latest_stream();
}

/// Writes a HEADERS frame: the message's header section, or its trailer section after one.
fn section(world: *World, writer: *Writer, entry: *h3_hostile_world.Entry) void {
    const hostile = world.hostile();
    if (entry.peer_phase != .head) {
        entry.peer_phase = .done;
        const lines = if (hostile) h3_hostile_wire.trailers_hostile else h3_hostile_wire.trailers;
        return h3_hostile_wire.frame(writer, protocol.frame_headers, lines);
    }
    if (world.plan.role == .server) return request_section(world, writer, entry, hostile);
    // RFC 9114 §4.1: a server may send interim responses before the final one.
    if (!hostile and world.one_in(limits.split_one_in)) {
        return h3_hostile_wire.frame(writer, protocol.frame_headers, world.pick([]const u8, &h3_hostile_wire.responses_interim));
    }
    entry.peer_phase = .content;
    if (hostile) return h3_hostile_wire.frame(writer, protocol.frame_headers, world.pick([]const u8, &h3_hostile_wire.responses_hostile));
    if (dynamic(world)) return dynamic_frame(world, writer, h3_hostile_wire.dynamic_response_lines);
    message(world, writer, entry, world.pick([]const u8, &h3_hostile_wire.responses));
}

/// Writes the HEADERS frame of an honest message. After a section that declares its content's
/// length, the peer writes that content at once and no more (RFC 9114 §4.1.2), three times in
/// four.
fn message(world: *World, writer: *Writer, entry: *h3_hostile_world.Entry, lines: []const u8) void {
    h3_hostile_wire.frame(writer, protocol.frame_headers, lines);
    if (!std.mem.endsWith(u8, lines, h3_hostile_wire.declared_line) or world.one_in(limits.split_one_in)) return;
    h3_hostile_wire.frame(writer, protocol.frame_data, h3_hostile_wire.content[0..limits.data_len_declared]);
    entry.peer_phase = .done;
}

fn request_section(world: *World, writer: *Writer, entry: *h3_hostile_world.Entry, hostile: bool) void {
    entry.peer_phase = .content;
    if (hostile) return h3_hostile_wire.frame(writer, protocol.frame_headers, world.pick([]const u8, &h3_hostile_wire.requests_hostile));
    if (dynamic(world)) return dynamic_frame(world, writer, h3_hostile_wire.dynamic_request_lines);
    message(world, writer, entry, world.pick([]const u8, &h3_hostile_wire.requests));
}

/// Whether the next field section references the dynamic table (RFC 9204 §4.5.2).
fn dynamic(world: *World) bool {
    return world.dynamic and world.peer_inserts > 0 and world.one_in(limits.dynamic_section_one_in);
}

/// Writes a HEADERS frame whose section references the entry the peer inserted last, or once
/// in `split_one_in` the one it inserts next, which blocks the stream (RFC 9204 §2.1.2).
fn dynamic_frame(world: *World, writer: *Writer, lines: []const u8) void {
    var payload_bytes: [h3_hostile_wire.space]u8 = undefined;
    var payload = Writer.init(&payload_bytes);
    var required = world.peer_inserts;
    if (world.one_in(limits.split_one_in)) required += 1;
    h3_hostile_wire.dynamic_section(&payload, lines, required);
    h3_hostile_wire.frame(writer, protocol.frame_headers, payload.written());
}

/// Writes a DATA frame. A hostile one, and one in `cut_one_in` of a peer that cuts frames,
/// states a length drawn apart from its content's (RFC 9114 §7.1). No frame can follow one that
/// states more.
fn data(world: *World, writer: *Writer, id: u64, entry: *h3_hostile_world.Entry) void {
    const len = world.pick(u32, &limits.data_lens);
    const false_length = world.hostile() or (world.cutter and world.one_in(limits.cut_one_in));
    const stated = if (false_length) world.pick(u32, &limits.data_lens) else len;
    h3_hostile_wire.header(writer, protocol.frame_data, stated);
    writer.write_bytes(h3_hostile_wire.content[0..len]) catch unreachable;
    if (stated <= len) return;
    entry.peer_phase = .cut;
    world.peer_cut = id;
}

/// Opens a request stream and writes a whole header section on it.
pub fn request_on_new_stream(world: *World) void {
    const id = world.open_peer_stream(.bidirectional) orelse return;
    const entry = world.table.find(id) orelse return;
    var writer = h3_hostile_peer.begin(world, id) orelse return;
    request_section(world, &writer, entry, false);
    h3_hostile_peer.commit(world, id, &writer, world.one_in(limits.end_stream_one_in));
}
