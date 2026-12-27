//! The servers of the pool hostile check (`pool_hostile_check.zig`): one for each TCP slot of
//! the pool. A step of a server accepts or refuses the connect the pool asked for, writes bytes
//! of h11 (`pool_hostile_peer_h11.zig`) or of h2 (`pool_hostile_peer_h2.zig`), passes the pool
//! some of the bytes it wrote, or closes its socket.
//!
//! Each call takes its driver as `anytype`, so the pool secure hostile check
//! (`pool_secure_hostile_tcp.zig`) writes the same messages under TLS.
//!
//! A server parses no byte the pool writes. It learns which requests the pool sent from the
//! fields of the pool's connection, which a real server learns from the bytes: the slots whose
//! head is written, and for h2 the stream of each.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const core = @import("core");
const pool_hostile_world = @import("pool_hostile_world.zig");
const pool_hostile_program_request = @import("pool_hostile_program_request.zig");
const pool_hostile_peer_h11 = @import("pool_hostile_peer_h11.zig");
const pool_hostile_peer_h2 = @import("pool_hostile_peer_h2.zig");

const limits = sim.constants.pool_hostile;
const Violation = pool_hostile_world.Violation;
const Server = pool_hostile_world.Server;
const Connection = pool_hostile_world.Connection;
const Slot = pool_hostile_world.Slot;

/// What one step of a server did.
pub const Kind = enum(u8) { idle, connect, refuse, write, deliver, close };

const tag_peer: u8 = 0xd0;
const tag_delivered: u8 = 0xd1;

/// The actions a server with an open socket draws from: it passes bytes more often than it
/// writes them.
const Action = enum { write, deliver, close };
const actions = [_]Action{ .write, .write, .deliver, .deliver, .deliver, .close };

pub fn step(world: anytype) Violation!Kind {
    const index = drawn_server(world);
    const server = &world.servers[index];
    const kind = switch (server.socket) {
        .none => Kind.idle,
        .asked => try connect(world, server),
        .open => try act(world, server, &world.pool.tcp[index]),
    };
    world.fold(tag_peer, @intFromEnum(kind));
    return kind;
}

/// The index of a server the seed draws among those with a socket, or of any server with none.
fn drawn_server(world: anytype) usize {
    const drawn = world.random.below(world.config.tcp_connections);
    const holding = world.holding();
    if (holding == 0) return drawn;
    var skip = drawn % holding;
    for (&world.servers, 0..) |*server, index| {
        if (server.socket == .none) continue;
        if (skip == 0) return index;
        skip -= 1;
    }
    unreachable;
}

/// The program's connect ends: the socket opens and the program starts the connection, or the
/// server refuses and the program reports the transport closed (`Event.open`).
fn connect(world: anytype, server: *Server) Violation!Kind {
    const refuses = world.one_in(limits.refuse_one_in);
    const waits = world.one_in(limits.wait_one_in);
    if (!world.honest() and refuses) {
        world.pool.transport_closed(server.handle);
        world.drop_server(server);
        world.counts.connects_refused += 1;
        return .refuse;
    }
    if (!world.honest() and waits) return .idle;
    // A connection in cleartext builds no TLS session, so `start_tcp` refuses nothing.
    world.pool.start_tcp(server.handle, limits.start_unix_seconds, null) catch return error.ResultWrong;
    server.socket = .open;
    return .connect;
}

fn act(world: anytype, server: *Server, connection: *Connection) Violation!Kind {
    switch (world.pick(Action, &actions)) {
        .write => {
            if (world.protocol == .h11) pool_hostile_peer_h11.write(world, server, connection) else pool_hostile_peer_h2.write(world, server, connection);
            return .write;
        },
        .deliver => return deliver(world, server),
        .close => {
            if (world.honest() or !world.one_in(limits.close_one_in)) return .idle;
            // The server closed its socket: the program read the end or an error, and says so.
            pool_hostile_program_request.end_transport(world, server.handle);
            world.drop_server(server);
            return .close;
        },
    }
}

/// The program read bytes from its socket and passes them to the pool: all the socket held, or
/// a part. It offers again each byte it offered before that the pool did not consume
/// (`ConnectionPool.release_body`).
fn deliver(world: anytype, server: *Server) Violation!Kind {
    if (server.wire_len == 0) return .idle;
    const part = world.one_in(limits.deliver_part_one_in);
    const none = world.one_in(limits.deliver_none_one_in);
    if (none and !world.honest()) return .idle;
    const len = if (part) world.random.between(@max(server.offered_len, 1), server.wire_len) else server.wire_len;
    const handle = server.handle;
    const consumed = try world.receive(.{ .stream = .{ .connection = handle, .bytes = server.wire[0..len] } });
    world.fold(tag_delivered, len);
    // The call's event may be this connection's `close`, after which the program holds none of
    // its bytes.
    if (server.socket == .none or server.handle != handle) return .deliver;
    server.offered_len = len;
    server.consume(consumed);
    return .deliver;
}

/// The slot of the request a server answers next: the one with the least id past the last it
/// answered, among those whose head the connection wrote.
pub fn next_request(world: anytype, server: *const Server, connection: *Connection) ?*Slot {
    var next: ?*Slot = null;
    for (connection.slots.used()) |*slot| {
        if (slot.stage != .sent and slot.stage != .dropping) continue;
        if (order_of(world, slot) <= server.answered) continue;
        if (next == null or order_of(world, slot) < order_of(world, next.?)) next = slot;
    }
    return next;
}

/// What orders the requests of a connection: the stream over h2 (RFC 9113 §5.1.1), and over h11
/// the connection's own id, which counts in the order it took them.
pub fn order_of(world: anytype, slot: *const Slot) u64 {
    if (world.protocol == .h2) return slot.stream_id;
    return @intFromEnum(slot.id);
}

/// Whether the whole request is in the socket: the connection wrote its end, and the program
/// took each byte the connection had to send.
pub fn request_whole(connection: *const Connection, slot: *const Slot) bool {
    if (slot.stage != .sent) return connection.output_len == 0;
    // RFC 6455 §4.1: a client sends nothing after its opening handshake until the response.
    if (slot.request.websocket) return connection.output_len == 0;
    return slot.content_done() and connection.output_len == 0;
}

/// Whether the request of `slot` asks the websocket upgrade. A connection ends at the cancel
/// of such a request, so only a slot whose exchange is live holds one.
pub fn asks_upgrade(slot: *const Slot) bool {
    return slot.stage == .sent and slot.request.websocket;
}

/// Notes what an honest server wrote for the exchange of `slot`, which its `finished` event
/// must report.
pub fn expect(world: anytype, slot: *const Slot, status: u16, len: u32, interims: u32) void {
    if (!world.honest() or slot.stage != .sent) return;
    const exchange = world.exchange_at(slot.request) orelse return;
    assert(exchange.live);
    exchange.expected = .{ .status = status, .len = len, .interims = interims };
}

/// The id the program holds for the exchange of `slot`, whose request asks the upgrade
/// (`asks_upgrade`). A pool numbers its requests from 1, so 0 names none.
pub fn program_id(world: anytype, slot: *const Slot) pool_hostile_world.RequestId {
    assert(asks_upgrade(slot));
    const exchange = world.exchange_at(slot.request) orelse return @enumFromInt(0);
    return if (exchange.live) exchange.id else @enumFromInt(0);
}

/// Whether the response a server writes now names an h3 alternative in Alt-Svc (RFC 7838 §3).
/// Only a driver whose pool runs over TLS names one, with `names_alternative`: the pool hostile
/// check runs in cleartext, where a pool reads none.
pub fn alternative_named(world: anytype) bool {
    if (@hasDecl(@TypeOf(world.*), "names_alternative")) return world.names_alternative();
    return false;
}

/// Changes one bit of a message a server wrote, which no honest server does.
pub fn falsify(world: anytype, message: []u8) void {
    if (message.len == 0) return;
    const index = world.random.below(message.len);
    message[index] ^= @as(u8, 1) << @intCast(world.random.below(@bitSizeOf(u8)));
    world.counts.false_values += 1;
}

/// A message a server writes whole or not at all, as a socket whose buffer is full takes none.
pub const Out = struct {
    writer: core.Writer,
    fits: bool = true,

    pub fn init(server: *Server) Out {
        return .{ .writer = core.Writer.init(server.free()) };
    }

    pub fn bytes(out: *Out, octets: []const u8) void {
        out.writer.write_bytes(octets) catch {
            out.fits = false;
        };
    }

    pub fn print(out: *Out, comptime format: []const u8, arguments: anytype) void {
        out.writer.print(format, arguments) catch {
            out.fits = false;
        };
    }

    /// Adds the message to the bytes the server's socket holds, when all of it fit. A seed that
    /// is not honest changes a bit of one message in `hostile_one_in`.
    pub fn commit(out: *const Out, world: anytype, server: *Server) bool {
        const flips = world.hostile();
        if (!out.fits) return false;
        const len = out.writer.written().len;
        if (flips) falsify(world, server.wire[server.wire_len..][0..len]);
        server.wire_len += len;
        return true;
    }
};
