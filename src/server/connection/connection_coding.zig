//! Content codings on a server connection over TCP (decision 101, design §8 step 17e). With
//! `Config.codings` and `Config.encoders` set, the connection keeps what each request's
//! Accept-Encoding accepts as the request arrives, and writes each final response the caller marks
//! `codable` as `coding_rules.plan` says: its fields rewritten, and its content coded through an
//! encoder of the pool. h11 and h2 copy the coded bytes out of the encoder's ring as they copy the
//! caller's, and `send` copies what the ring still holds after the caller's last call, then ends
//! the content once the encoder has finished.
//!
//! Every response passes through here: `respond`, `write_body` and `write_trailers` hand one that
//! is not coded to the protocol unchanged. An h2 response to HEAD keeps an entry too, coded or
//! not, so that `write_body` takes its content and writes none (RFC 9110 §9.3.2).
const std = @import("std");
const assert = std.debug.assert;
const http = @import("http");
const constants = @import("../constants.zig");
const event = @import("../event.zig");
const coding_rules = @import("../coding/coding_rules.zig");
const coding_fields = @import("../coding/coding_fields.zig");
const coding_response = @import("../coding/coding_response.zig");
const connection_module = @import("connection.zig");
const connection_h11 = @import("connection_h11.zig");
const connection_h2 = @import("connection_h2.zig");
const internal = @import("connection_internal.zig");

const Connection = connection_module.Connection;
const SendError = connection_module.SendError;
const Field = http.Field;
const Number = event.Number;
const Coded = coding_response.Coded;

/// What the connection keeps of one request while its response may be coded.
pub const Entry = struct {
    /// The request's id, or 0 for an entry not in use.
    id: Number,
    asked: coding_rules.Asked,
    /// The coded response, once its head went out coded.
    coded: ?Coded,
    /// h2: the final response to a HEAD request went out and did not end the stream, so
    /// `write_body` takes the content and writes none (RFC 9110 §9.3.2).
    dropping: bool,
};

/// The requests whose responses may be coded, and the h2 requests to HEAD: one entry each, from
/// the request's head until its response is uncoded and not to HEAD, ends, or is cancelled.
pub const Table = struct {
    entries: [constants.limits.coding_requests_max]Entry,
    /// Entries in use.
    used: usize,

    pub fn init(table: *Table) void {
        for (&table.entries) |*entry| entry.id = 0;
        table.used = 0;
    }

    fn find(table: *Table, id: Number) ?*Entry {
        if (table.used == 0 or id == 0) return null;
        for (&table.entries) |*entry| {
            if (entry.id == id) return entry;
        }
        return null;
    }

    fn add(table: *Table, id: Number, asked: coding_rules.Asked) void {
        assert(id != 0 and table.find(id) == null);
        for (&table.entries) |*entry| {
            if (entry.id != 0) continue;
            entry.* = .{ .id = id, .asked = asked, .coded = null, .dropping = false };
            table.used += 1;
            return;
        }
        // h2 refuses a stream past `concurrent_streams_max` (RFC 9113 §5.1.2), each entry's
        // request holds a stream until the entry goes, and h11 holds one request at a time.
        unreachable;
    }
};

/// Keeps what `request` asks, when the connection codes content or the request is an h2 HEAD.
pub fn on_request(connection: *Connection, request: event.Request) void {
    if (connection.config.encoders != null) {
        connection.coding.add(request.id.number, coding_rules.asked(connection.config.codings, request));
        return;
    }
    const method = coding_rules.method_of(request.method);
    // RFC 9110 §9.3.2: h2 can answer HEAD on more streams than one, so each one keeps an entry.
    // h11 answers one request at a time, and `Connection.head_request` holds it.
    if (method == .head and connection.session == .h2) connection.coding.add(request.id.number, .{ .method = method });
}

/// Forgets request `id`, which ended before its response did, and gives back its encoder.
pub fn forget(connection: *Connection, id: Number) void {
    const entry = connection.coding.find(id) orelse return;
    release(connection, entry);
}

/// Forgets every request and gives back every encoder: nothing more is written.
pub fn forget_all(connection: *Connection) void {
    if (connection.coding.used == 0) return;
    for (&connection.coding.entries) |*entry| {
        if (entry.id != 0) release(connection, entry);
    }
    assert(connection.coding.used == 0);
}

fn release(connection: *Connection, entry: *Entry) void {
    assert(entry.id != 0);
    if (entry.coded) |coded| connection.config.encoders.?.give_back(coded.slot);
    entry.id = 0;
    connection.coding.used -= 1;
}

/// Writes the head of the response to request `id`, rewritten as its plan says when it is the
/// final one, and takes an encoder when its content is to be coded.
pub fn respond(connection: *Connection, id: Number, response: event.ResponseHeader) SendError!void {
    const status = @intFromEnum(response.status);
    const entry = connection.coding.find(id) orelse return write_head(connection, id, status, response.headers, response.end, response.request_body);
    // RFC 9110 §15.2: an interim response leaves the coding to the final one.
    if (is_interim(status)) return write_head(connection, id, status, response.headers, response.end, response.request_body);
    const encoders = connection.config.encoders orelse {
        try write_head(connection, id, status, response.headers, response.end, response.request_body);
        return keep_or_release(connection, entry, response.end);
    };
    var rewritten: coding_fields.Rewritten = undefined;
    const head = try coding_response.plan_head(encoders, entry.asked, response, &rewritten, connection.config.cpu_features);
    errdefer if (head.slot) |index| encoders.give_back(index);
    try write_head(connection, id, status, head.fields, response.end, response.request_body);
    if (head.slot) |index| {
        entry.coded = .{ .slot = index };
    } else {
        keep_or_release(connection, entry, response.end);
    }
}

/// Keeps the entry of an h2 response to HEAD whose final head did not end the stream, so that
/// `write_body` drops its content, and releases any other uncoded entry.
fn keep_or_release(connection: *Connection, entry: *Entry, end: bool) void {
    assert(entry.coded == null and !entry.dropping);
    // RFC 9110 §9.3.2: the server MUST NOT send content in a response to HEAD.
    if (entry.asked.method == .head and connection.session == .h2 and !end) {
        entry.dropping = true;
        return;
    }
    release(connection, entry);
}

/// Writes content of the response to request `id`: the caller's bytes, or for a coded response
/// as many as the encoder's ring takes, coded. Returns the bytes taken.
pub fn write_body(connection: *Connection, id: Number, content: event.ResponseBody) SendError!usize {
    const entry = connection.coding.find(id) orelse return write_content(connection, id, content.bytes, content.end);
    if (entry.dropping) return drop_content(connection, entry, content);
    const coded = if (entry.coded) |*coded| coded else return write_content(connection, id, content.bytes, content.end);
    // RFC 9110 §6.4.1: the content ended, and nothing follows it.
    if (coded.finishing) return error.SectionOutOfOrder;
    const encoders = connection.config.encoders.?;
    // What the ring holds goes out first, which leaves the encoder space.
    _ = try copy_out(connection, entry);
    const consumed = coded.code(encoders, content.bytes);
    if (content.end and consumed == content.bytes.len) coded.finishing = true;
    try advance(connection, entry);
    // RFC 9113 §6.9, RFC 9112 §7.1: the ring is full, and neither h2's window nor the space for
    // a chunk takes what it holds.
    if (consumed == 0 and content.bytes.len > 0) return error.Blocked;
    return consumed;
}

/// Takes the content of an h2 response to HEAD and writes none of it. The end goes out as a DATA
/// frame with no byte and END_STREAM, and the entry goes with it.
fn drop_content(connection: *Connection, entry: *Entry, content: event.ResponseBody) SendError!usize {
    assert(entry.dropping and entry.coded == null);
    // RFC 9110 §9.3.2: the server MUST NOT send content in a response to HEAD. RFC 9113 §8.1.1:
    // its DATA frames hold no content, whatever content-length it names.
    if (!content.end) return content.bytes.len;
    _ = try write_content(connection, entry.id, &.{}, true);
    release(connection, entry);
    return content.bytes.len;
}

/// Ends the response to request `id` with a trailer section, after every coded byte.
pub fn write_trailers(connection: *Connection, id: Number, fields: []const Field) SendError!void {
    const entry = connection.coding.find(id) orelse return write_trailer_section(connection, id, fields);
    if (entry.dropping) {
        // RFC 9113 §8.1: a trailer section ends the stream, and the entry goes with it.
        try write_trailer_section(connection, id, fields);
        return release(connection, entry);
    }
    const coded = if (entry.coded) |*coded| coded else return write_trailer_section(connection, id, fields);
    // RFC 9110 §6.5: a trailer section follows the content, and one that ended has none.
    if (coded.finishing and !coded.trailers) return error.SectionOutOfOrder;
    coded.finishing = true;
    coded.trailers = true;
    try advance(connection, entry);
    // RFC 9110 §6.5: the trailer section follows the content, so it waits for the coded bytes
    // the ring still holds: `send`, `receive`, then call again.
    if (!coded.finished or coded.ring.held() > 0) return error.Blocked;
    try write_trailer_section(connection, id, fields);
    release(connection, entry);
}

/// Moves each coded response on, as `send` calls it: what each ring holds goes into the output,
/// and a response whose content ended is finished and ended. The responses go in the order their
/// requests took entries.
pub fn drain(connection: *Connection) void {
    const table = &connection.coding;
    // RFC 9113 §5.4.1, RFC 9112 §9.6: a connection that failed or was stopped sends no more
    // content.
    if (table.used == 0 or connection.stopped) return;
    for (&table.entries) |*entry| {
        if (entry.id == 0 or entry.coded == null) continue;
        // The protocol refused the response's content: its stream ended, so nothing reads it.
        advance(connection, entry) catch release(connection, entry);
    }
}

/// The coded response of request `id`, or null for one not coded.
pub fn coded_of(connection: *Connection, id: Number) ?*const Coded {
    const entry = connection.coding.find(id) orelse return null;
    return if (entry.coded) |*coded| coded else null;
}

/// Whether `drain` would write bytes now: a coded response whose ring holds bytes the protocol
/// takes, h11 at once and h2 as far as the stream's windows allow (RFC 9113 §6.9.1), or one whose
/// encoder has its last bytes to write. The output is empty when the engine asks.
pub fn drain_would_write(connection: *Connection) bool {
    const table = &connection.coding;
    // RFC 9113 §5.4.1, RFC 9112 §9.6: a connection that failed or was stopped sends no more
    // content, and `drain` writes none.
    if (table.used == 0 or connection.stopped) return false;
    for (&table.entries) |*entry| {
        if (entry.id != 0 and drain_would_write_entry(connection, entry)) return true;
    }
    return false;
}

/// Whether `drain` would write bytes of `entry`'s coded response now.
fn drain_would_write_entry(connection: *Connection, entry: *const Entry) bool {
    const coded = if (entry.coded) |*coded| coded else return false;
    const held = coded.ring.oldest(connection.config.encoders.?.ring(coded.slot));
    // An encoder whose content ended writes its last bytes at the next `drain`.
    if (held.len == 0) return coded.finishing and !coded.finished;
    return takes_content(connection, entry.id, held.len);
}

/// Whether the protocol takes content of request `id` now, of `len` bytes the ring holds.
fn takes_content(connection: *Connection, id: Number, len: usize) bool {
    return switch (connection.session) {
        // h11 frames a chunk of what the output holds, and the output is empty.
        .h11 => true,
        .h2 => connection.session.h2.sendable_len(connection_h2.stream_of(id) catch return false, internal.space(connection).len, len) > 0,
        .none => false,
    };
}

/// Copies what the ring holds into the output, finishes the encoder once the content ended, and
/// gives the encoder back once the response's end is written.
fn advance(connection: *Connection, entry: *Entry) SendError!void {
    const coded = &entry.coded.?;
    if (try copy_out(connection, entry)) return release(connection, entry);
    if (!coded.finishing or coded.finished) return;
    coded.finish(connection.config.encoders.?);
    if (try copy_out(connection, entry)) return release(connection, entry);
}

/// Copies what the ring holds into the output, as h11 and h2 frame content, and ends the content
/// once the encoder has finished and the ring is empty. Returns whether it wrote the end.
fn copy_out(connection: *Connection, entry: *Entry) SendError!bool {
    const coded = &entry.coded.?;
    const octets = connection.config.encoders.?.ring(coded.slot);
    // What the ring holds runs to its end, then on from its start.
    for (0..coding_response.steps_max) |_| {
        const held = coded.ring.oldest(octets);
        if (held.len == 0) break;
        const last = ends_with(coded, held.len);
        const taken = write_content(connection, entry.id, held, last) catch |failure| return blocked(failure);
        coded.ring.free(taken);
        if (taken < held.len) return false;
        if (last) return true;
    }
    // gzip and zlib end with a trailer (RFC 1952 §2.3, RFC 1950 §2.2), which the encoder writes in
    // the call that finishes, so the end always goes out with the last bytes the ring held.
    assert(!ends_with(coded, 0));
    return false;
}

/// Whether the response's end goes out with `len` bytes that are all the ring holds.
fn ends_with(coded: *const Coded, len: usize) bool {
    return coded.finished and !coded.trailers and len == coded.ring.held();
}

/// No space, or h2's window is closed: the rest waits for the next `send`.
fn blocked(failure: SendError) SendError!bool {
    if (failure == error.Blocked) return false;
    return failure;
}

fn is_interim(status: u16) bool {
    return status < @intFromEnum(http.Status.ok);
}

/// What `event.ResponseHeader.request_body` holds.
const RequestBody = @FieldType(event.ResponseHeader, "request_body");

fn write_head(connection: *Connection, id: Number, status: u16, fields: []const Field, end: bool, request_body: RequestBody) SendError!void {
    switch (connection.session) {
        // RFC 9113 §8.1: an h2 stream ends alone, so nothing reads `request_body`.
        .h2 => try connection_h2.respond(connection, id, status, fields, end),
        .h11 => {
            // Decision 160 ruling 5 as amended: h11's final head says the close for a request
            // body that the program reads no more of.
            const session = &connection.session.h11;
            const before = session.request_body;
            const output_before = connection.output_len;
            session.request_body = switch (request_body) {
                .discard => .discard,
                .keep_reading => .keep_reading,
            };
            connection_h11.respond(connection, id, status, fields, end) catch |failure| {
                // A head that h11 refused wrote nothing, and changes nothing that an earlier
                // head said of the request body.
                if (connection.output_len == output_before) session.request_body = before;
                return failure;
            };
        },
        // RFC 9110 §3.4: a response answers a request, and none arrives before the handshake
        // completes.
        .none => return error.RequestUnknown,
    }
}

fn write_content(connection: *Connection, id: Number, octets: []const u8, end: bool) SendError!usize {
    return switch (connection.session) {
        .h2 => connection_h2.write_body(connection, id, octets, end),
        .h11 => connection_h11.write_body(connection, id, octets, end),
        // RFC 9110 §3.4: no request arrives before the handshake completes.
        .none => error.RequestUnknown,
    };
}

fn write_trailer_section(connection: *Connection, id: Number, fields: []const Field) SendError!void {
    switch (connection.session) {
        .h2 => try connection_h2.write_trailers(connection, id, fields),
        .h11 => try connection_h11.write_trailers(connection, id, fields),
        // RFC 9110 §3.4: no request arrives before the handshake completes.
        .none => return error.RequestUnknown,
    }
}
