//! What the pool secure hostile check requires of each event `ConnectionPool.receive` reports
//! (`pool_secure_hostile_world.zig`). The checks of an exchange's events are those of the pool
//! hostile check (`pool_hostile_events.zig`). The checks here are of the events that differ
//! over TLS and with QUIC: `open` names a transport the configuration offers and a port the
//! program named, `connected` names the protocol the server's handshake selected, and `ticket`
//! names a connected connection whose server issues tickets, with a ticket to take.
const std = @import("std");
const assert = std.debug.assert;
const sim = @import("sim");
const client = @import("client");
const pool_hostile_events = @import("pool_hostile_events.zig");
const pool_secure_hostile_world = @import("pool_secure_hostile_world.zig");
const pool_secure_hostile_tcp = @import("pool_secure_hostile_tcp.zig");

const limits = sim.constants.pool_hostile;
const secure = sim.constants.pool_secure_hostile;
const World = pool_secure_hostile_world.World;
const Violation = pool_secure_hostile_world.Violation;

const tag_event: u8 = 0xe0;
const tag_value: u8 = 0xe2;

pub fn on_event(world: *World, reported: *const client.Event) Violation!void {
    if (world.closed) return error.EventAfterClosed;
    world.fold(tag_event, @intFromEnum(std.meta.activeTag(reported.*)));
    switch (reported.*) {
        .open => |open| try on_open(world, &open),
        .send => |handle| try on_send(world, handle),
        .close => |handle| try on_close(world, handle),
        .connected => |connected| try on_connected(world, connected),
        .ticket => |handle| try on_ticket(world, handle),
        .body_taken => |id| try pool_hostile_events.on_body_taken(world, id),
        .headers => |id| try pool_hostile_events.on_headers(world, id),
        .body => |piece| try pool_hostile_events.on_body(world, piece),
        .finished => |finished| try pool_hostile_events.on_finished(world, &finished),
        .closed => try on_closed(world),
    }
}

/// `Event.open`: a handle the pool never gave in this life, to one of the program's addresses.
fn on_open(world: *World, open: *const client.Open) Violation!void {
    if (world.handle_ended(open.connection) or !address_given(world, &open.to)) return error.OpenWrong;
    switch (open.transport) {
        .tcp => try on_open_tcp(world, open),
        .quic => try on_open_quic(world, open),
    }
    world.counts.opens += 1;
    world.counts.races += @intFromBool(world.holding() > 1 and world.quic.socket != .none);
    world.fold(tag_value, @as(u64, @bitCast(open.connection)));
}

/// The port of the origin's endpoint: the HTTPS record's when it names one (RFC 9460 §7.2), and
/// else the origin's.
fn endpoint_port(world: *const World) u16 {
    const record = world.record orelse return secure.port;
    return record.port orelse secure.port;
}

/// A TCP slot of the configuration that holds no connection, at the endpoint's port, in a pool
/// whose protocols allow h11 or h2.
fn on_open_tcp(world: *World, open: *const client.Open) Violation!void {
    const slot = open.connection.slot;
    const protocols = &world.config.protocols;
    if (slot >= world.config.tcp_connections or !(protocols.h11 or protocols.h2)) return error.OpenWrong;
    const server = &world.servers[slot];
    if (server.socket != .none or open.to.port != endpoint_port(world)) return error.OpenWrong;
    server.reset();
    server.socket = .asked;
    server.handle = open.connection;
    server.reads = !world.one_in(limits.never_reads_one_in) or world.honest();
    pool_secure_hostile_tcp.opened(world, server);
    world.counts.recycled += @intFromBool(world.slot_used[slot]);
    world.slot_used[slot] = true;
}

/// The slot after the TCP slots, with no QUIC connection held, in a pool that allows h3 and was
/// given a receive pool, at the endpoint's port or at an alternative's (RFC 7838 §3).
fn on_open_quic(world: *World, open: *const client.Open) Violation!void {
    if (open.connection.slot != world.config.tcp_connections) return error.OpenWrong;
    if (!world.config.protocols.h3 or !world.receive_given or world.quic.socket != .none) return error.OpenWrong;
    const port = open.to.port;
    if (port != endpoint_port(world) and port != secure.port_alternative) return error.OpenWrong;
    world.quic.opened(world, open);
    world.counts.quic_opens += 1;
}

fn address_given(world: *const World, to: *const client.Address) bool {
    for (&world.addresses) |*address| {
        if (address.same_host(to)) return true;
    }
    return false;
}

/// `Event.send`: a TCP connection the program holds.
fn on_send(world: *World, handle: client.ConnectionHandle) Violation!void {
    if (world.server_of(handle) == null) return error.EventUnknownConnection;
    world.fold(tag_value, @as(u64, @bitCast(handle)));
}

/// `Event.close`: a connection the program holds, which it then holds no more. A pool closes
/// the transport that lost the race too (decision 117 as amended), so an honest seed takes it.
fn on_close(world: *World, handle: client.ConnectionHandle) Violation!void {
    if (world.quic.socket != .none and world.quic.handle == handle) {
        world.drop_quic();
    } else if (world.server_of(handle)) |server| {
        world.drop_server(server);
    } else {
        return error.EventUnknownConnection;
    }
    world.counts.closes += 1;
    world.fold(tag_value, @as(u64, @bitCast(handle)));
}

/// `Event.connected`: once for a connection whose server answered the handshake: h3 over QUIC
/// (RFC 9114 §3.1), and h11 or h2 over TCP. A client completes its handshake before its server
/// reads the client's Finished (RFC 9846 §2), so the server compares the protocol with the one
/// ALPN selected once its own handshake completes (`pool_secure_hostile_tcp.zig`).
fn on_connected(world: *World, connected: client.Connected) Violation!void {
    if (world.quic.socket != .none and world.quic.handle == connected.connection) {
        const server = &world.quic;
        if (server.socket != .open or server.connected or connected.protocol != .h3) return error.ConnectedWrong;
        if (!server.started) return error.ConnectedWrong;
        server.connected = true;
        world.counts.connected_h3 += 1;
    } else {
        const server = world.server_of(connected.connection) orelse return error.EventUnknownConnection;
        const session = world.session_of(server);
        if (server.socket != .open or server.connected or connected.protocol == .h3) return error.ConnectedWrong;
        if (session.stage != .handshake and session.selected and connected.protocol != session.protocol) return error.ConnectedWrong;
        // A server that selected no protocol writes the one the pool speaks.
        session.protocol = connected.protocol;
        server.connected = true;
        world.counts.connected_h11 += @intFromBool(connected.protocol == .h11);
        world.counts.connected_h2 += @intFromBool(connected.protocol == .h2);
    }
    world.counts.connected += 1;
}

/// `Event.ticket`: a connection whose handshake completed at a server that issues tickets, in a
/// pool that takes them. The program takes the ticket at once (`ConnectionPool.take_ticket`)
/// and keeps it for a later connection of the same transport.
fn on_ticket(world: *World, handle: client.ConnectionHandle) Violation!void {
    var transport: client.Transport = .tcp;
    if (world.quic.socket != .none and world.quic.handle == handle) {
        transport = .quic;
        if (!world.quic.started or !world.quic.connection.handshake_complete or !world.quic.issues_tickets()) return error.TicketWrong;
    } else {
        const server = world.server_of(handle) orelse return error.EventUnknownConnection;
        const session = world.session_of(server);
        if (session.stage == .handshake or !session.tickets) return error.TicketWrong;
    }
    if (!world.config.tls.?.takes_tickets) return error.TicketWrong;
    const ticket = world.pool.take_ticket(handle) orelse return error.TicketWrong;
    // `take_ticket` hands the ticket over and clears it.
    if (world.pool.take_ticket(handle) != null) return error.TicketWrong;
    world.kept[@intFromEnum(transport)] = .{ .held = true, .ticket = ticket, .taken_ns = world.now_ns };
    world.counts.tickets += 1;
}

/// `Event.closed`: once, after `shutdown`, with each exchange ended and each transport closed.
fn on_closed(world: *World) Violation!void {
    if (!world.shut_down or world.live_count() != 0 or world.holding() != 0) return error.ClosedUnexpected;
    world.closed = true;
    world.ending_steps = 0;
    world.counts.closed += 1;
}
