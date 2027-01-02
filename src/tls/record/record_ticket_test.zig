//! The tests of `values.Client.takes_tickets` (https://github.com/c4milo/colibri/issues/104) and of
//! `values.Server.ticket_key_previous` (https://github.com/c4milo/chapulin/issues/220) over TCP.
//! They sit apart from `record_test.zig`, which is near the 500 lines a file may hold (CLAUDE.md).
const std = @import("std");
const testdata = @import("testdata");
const tls_provider = @import("tls_provider");
const values = @import("../values.zig");
const support = @import("record_test_support.zig");

const testing = std.testing;
const client = &support.client;
const server = &support.server;
const to_client = &support.to_client;
const scratch = &support.scratch;

/// Opens the server's ticket record, which follows the handshake, and gives what the client kept.
fn ticket_after_handshake(resumption: ?values.Resumption) !?values.Ticket {
    try support.handshake_both(resumption);
    const receiver = client.provider();
    const opened = try receiver.decrypt_record(to_client.held(), scratch);
    try testing.expectEqual(tls_provider.Content.without_data, opened.content);
    return client.take_ticket();
}

test "RFC 9846 §4.7.1: a client that takes no tickets keeps none, and a ticket it offers resumes" {
    try support.configure(support.web_pki, .{ .tickets = true });
    var ticket = (try ticket_after_handshake(null)).?;
    defer ticket.wipe();
    client.close();
    server.close();
    var keeps_none = support.web_pki;
    keeps_none.takes_tickets = false;
    try support.configure(keeps_none, .{ .tickets = true });
    // The server still sends its ticket, and the client reads the record and keeps nothing.
    try testing.expectEqual(null, try ticket_after_handshake(null));
    try testing.expect(!client.resumed());
    client.close();
    server.close();
    // A ticket that another configuration kept still resumes.
    try support.handshake_both(.{ .ticket = &ticket, .age_ms = support.ms_per_second });
    try testing.expect(client.resumed() and server.resumed());
    try testing.expectEqual(null, client.take_ticket());
    client.close();
    server.close();
}

test "chapulin's issue 220: a ticket sealed under the previous key resumes, and an older one does not" {
    // Two more ticket keys, each unlike the test support's cookie key and ticket key.
    const next_key: [support.ticket_key.len]u8 = @splat(0x0a);
    const last_key: [support.ticket_key.len]u8 = @splat(0x0b);
    try support.configure(support.web_pki, .{ .tickets = true });
    var ticket = (try ticket_after_handshake(null)).?;
    defer ticket.wipe();
    client.close();
    server.close();
    // The server changed its key once: the ticket opens under the previous key.
    try support.configure(support.web_pki, .{ .tickets = true, .key = &next_key, .previous = &support.ticket_key });
    try support.handshake_both(.{ .ticket = &ticket, .age_ms = support.ms_per_second });
    try testing.expect(client.resumed() and server.resumed());
    client.close();
    server.close();
    // The server changed its key twice: no key it holds opens the ticket, so the handshake is full.
    try support.configure(support.web_pki, .{ .tickets = true, .key = &last_key, .previous = &next_key });
    try support.handshake_both(.{ .ticket = &ticket, .age_ms = support.ms_per_second });
    try testing.expect(!client.resumed() and !server.resumed());
    client.close();
    server.close();
}

test "decision 216: a ticket does not resume under anchors with other certificates" {
    try support.configure(support.web_pki, .{ .tickets = true });
    var ticket = (try ticket_after_handshake(null)).?;
    defer ticket.wipe();
    client.close();
    server.close();
    var anchors = support.anchors;
    anchors[0].certificate = testdata.root;
    var checked = support.web_pki;
    checked.trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = "localhost" } };
    try support.configure(checked, .{ .tickets = true });
    const resumption: values.Resumption = .{ .ticket = &ticket, .age_ms = support.ms_per_second };
    try testing.expectError(error.Refused, client.start(&support.client_config, support.now_seconds, resumption));
    // Without the ticket, the handshake completes.
    try support.handshake_both(null);
    client.close();
    server.close();
}
