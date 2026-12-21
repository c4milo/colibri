//! The steps of the h3 hostile check's peer on its two QPACK streams (`h3_hostile_peer.zig`):
//! encoder instructions (RFC 9204 §4.3) and decoder instructions (§4.4). Most are what an honest
//! peer sends at that point, and one in `hostile_one_in` is not: a capacity past the limit, an
//! index of no entry, an acknowledgment for a stream that carried no section.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const h3 = @import("h3");
const h3_hostile_world = @import("h3_hostile_world.zig");
const h3_hostile_wire = @import("h3_hostile_wire.zig");
const h3_hostile_peer = @import("h3_hostile_peer.zig");

const Writer = h3.core.Writer;
const limits = sim.constants.h3_hostile;
const World = h3_hostile_world.World;

/// The entries an honest peer inserts in one connection at most. The table holds them all, so
/// none is evicted (RFC 9204 §3.2.2) and the latest entry is always one to reference.
pub const inserts_max: u64 = 64;

/// A capacity that holds no entry of the peer's, and the capacities a hostile instruction sets:
/// none, one too short, and one past the limit colibri advertised (RFC 9204 §4.3.1).
const capacity_short: u64 = 33;
const capacities_hostile = [_]u64{ 0, capacity_short, limits.table_capacity + 1 };

const EncoderInstruction = enum { set_capacity, insert, insert_named, duplicate };
const DecoderInstruction = enum { acknowledgment, cancellation, increment };

pub fn encoder_instruction(world: *World) void {
    const id = world.peer_encoder orelse return;
    var writer = h3_hostile_peer.begin(world, id) orelse return;
    const hostile = world.hostile();
    const drawn: EncoderInstruction = @enumFromInt(world.random.below(std.meta.fields(EncoderInstruction).len));
    switch (drawn) {
        .set_capacity => {
            world.peer_capacity = if (hostile) world.pick(u64, &capacities_hostile) else limits.table_capacity;
            h3_hostile_wire.set_capacity(&writer, world.peer_capacity);
        },
        .insert => insert(world, &writer, hostile),
        .insert_named, .duplicate => copy(world, &writer, drawn, hostile),
    }
    h3_hostile_peer.commit(world, id, &writer, false);
}

/// Writes an insert with a literal name, where the table takes one (RFC 9204 §3.2.3). A hostile
/// peer writes it whatever the table takes.
fn insert(world: *World, writer: *Writer, hostile: bool) void {
    const may = may_insert(world);
    if (!may and !hostile) return;
    h3_hostile_wire.insert(writer);
    if (may) world.peer_inserts += 1;
}

/// Writes an instruction that names an entry: an insert with a name reference, or a duplicate
/// (RFC 9204 §4.3.2, §4.3.4). A hostile peer names the entry one past the oldest, which is a
/// QPACK_ENCODER_STREAM_ERROR.
fn copy(world: *World, writer: *Writer, drawn: EncoderInstruction, hostile: bool) void {
    const may = may_insert(world) and world.peer_inserts > 0;
    if (!may and !hostile) return;
    const index = if (hostile) world.peer_inserts else world.random.below(world.peer_inserts);
    if (drawn == .duplicate) h3_hostile_wire.duplicate(writer, index) else h3_hostile_wire.insert_named(writer, index);
    if (!hostile) world.peer_inserts += 1;
}

/// What an honest encoder that uses the dynamic table sends first: the capacity, and an entry
/// (RFC 9204 §4.3.1, §4.3.3).
pub fn first_insert(world: *World) void {
    const id = world.peer_encoder orelse return;
    var writer = h3_hostile_peer.begin(world, id) orelse return;
    world.peer_capacity = limits.table_capacity;
    h3_hostile_wire.set_capacity(&writer, world.peer_capacity);
    h3_hostile_wire.insert(&writer);
    world.peer_inserts += 1;
    h3_hostile_peer.commit(world, id, &writer, false);
}

fn may_insert(world: *const World) bool {
    return world.dynamic and world.peer_capacity == limits.table_capacity and world.peer_inserts < inserts_max;
}

pub fn decoder_instruction(world: *World) void {
    const id = world.peer_decoder orelse return;
    var writer = h3_hostile_peer.begin(world, id) orelse return;
    const hostile = world.hostile();
    switch (@as(DecoderInstruction, @enumFromInt(world.random.below(std.meta.fields(DecoderInstruction).len)))) {
        .acknowledgment => acknowledgment(world, &writer, hostile),
        // RFC 9204 §4.4.2: a decoder may cancel any stream, one that carried no section too.
        .cancellation => h3_hostile_wire.stream_cancellation(&writer, world.stream_id(false)),
        .increment => increment(world, &writer, hostile),
    }
    h3_hostile_peer.commit(world, id, &writer, false);
}

/// Whether colibri's encoder changed since the peer's last answer. An honest decoder answers
/// what it received: the driver reads colibri's encoder for what it sent, and writes no second
/// answer until colibri read the first.
fn fresh(world: *const World) bool {
    const state = &world.h3.encoder.state;
    return state.known_received != world.peer_decoder_known or state.len != world.peer_decoder_outstanding;
}

/// Writes a Section Acknowledgment for the oldest section colibri's encoder waits on. A hostile
/// peer names any stream: RFC 9204 §4.4.1 makes one with no section outstanding a
/// QPACK_DECODER_STREAM_ERROR.
fn acknowledgment(world: *World, writer: *Writer, hostile: bool) void {
    const state = &world.h3.encoder.state;
    if (hostile) return h3_hostile_wire.section_acknowledgment(writer, world.stream_id(false));
    if (!fresh(world) or state.len == 0) return;
    h3_hostile_wire.section_acknowledgment(writer, state.outstanding[0].stream_id);
    note(world);
}

/// Writes an Insert Count Increment for entries colibri's encoder inserted. A hostile peer
/// writes one of 0, or one past the inserts, which RFC 9204 §4.4.3 makes an error.
fn increment(world: *World, writer: *Writer, hostile: bool) void {
    const encoder = &world.h3.encoder;
    const unacknowledged = encoder.table.insert_count() - encoder.state.known_received;
    if (hostile) return h3_hostile_wire.insert_count_increment(writer, if (world.coin()) 0 else unacknowledged + 1);
    if (!fresh(world) or unacknowledged == 0) return;
    h3_hostile_wire.insert_count_increment(writer, world.random.between(1, unacknowledged));
    note(world);
}

/// Records the state of colibri's encoder that the peer's last answer was for.
fn note(world: *World) void {
    world.peer_decoder_known = world.h3.encoder.state.known_received;
    world.peer_decoder_outstanding = world.h3.encoder.state.len;
}

comptime {
    // The table holds every entry an honest peer inserts.
    assert(inserts_max * h3_hostile_wire.insert_size <= limits.table_capacity);
    assert(capacity_short < h3_hostile_wire.insert_size);
}
