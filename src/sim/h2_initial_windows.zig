//! Puts a colibri h2 endpoint's receive windows back at RFC 9113's initial 65,535 bytes (§6.9.2).
//! colibri opens a connection's window and a client's streams wider (decision 179 as amended). A
//! check whose question needs a peer with small windows, as nghttp and Node.js keep, calls these:
//! the h2 stall check (https://github.com/c4milo/colibri/issues/85), whose reply queues then fill,
//! and the deadline trace run, whose sends then wait on the client's credit.
const std = @import("std");
const assert = std.debug.assert;
const h2 = @import("h2");

const Connection = h2.Connection;
/// The receive side of a window, which h2 does not export: the check reads its type from a field.
const Receiver = @FieldType(Connection, "receive_window");

/// RFC 9113 §6.9.2: the initial window of a connection and of each stream.
pub const window_len: u32 = h2.constants.protocol.initial_window_size_initial;

/// Puts `connection`'s receive window back at `window_len`, drops the WINDOW_UPDATE that would
/// open it, and advertises `window_len` for its streams. The caller calls it before the
/// connection writes its preface.
pub fn apply_to_connection(connection: *Connection) void {
    assert(!connection.preface_done());
    assert(connection.local.initial_window_size >= window_len);
    connection.receive_window = Receiver.init(window_len);
    connection.replies.connection_increment = 0;
    connection.local.initial_window_size = window_len;
}

/// Puts the receive window of the stream `connection` just opened back at `window_len`. The
/// caller calls it before the peer can send DATA on the stream.
pub fn apply_to_stream(connection: *Connection, stream_id: u32) void {
    assert(connection.local.initial_window_size == window_len);
    switch (connection.streams.lookup(stream_id)) {
        .live => |record| {
            assert(record.receive.unreleased == 0 and record.receive.released == 0);
            record.receive = Receiver.init(window_len);
        },
        .idle, .reset_and_dropped, .forgotten => unreachable,
    }
}
