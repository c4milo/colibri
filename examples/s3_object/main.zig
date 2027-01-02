//! Example: a client writes an object to a store that speaks S3, reads a range of it, lists the
//! bucket and deletes the object.
//!
//! `colibri.s3` builds and signs each request, and h11 writes it. The store here is a stand-in that
//! holds one object and checks no signature: a program sends the same bytes to a real store over TLS.
//! Both run over `link.zig`, which stands where a program's sockets would be.
//!
//! The first write sends the CRC-32C of the object. A real store computes it again, and refuses the write
//! when the two differ. The stand-in only compares the field with the expected text.
//!
//! The program checks each answer: 200 and the checksum to the write, 412 to a second write that wants no object
//! there, 206 with the range asked for, a listing with the key, and 204 to the delete. Anything else
//! exits with an error, which is how `zig build examples` and CI know the example still works.
//!
//! Run it with `zig build example-s3_object`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const h11 = colibri.h11;
const http = colibri.http;
const s3 = colibri.s3;
const link_module = @import("harness").link;
const stdx = @import("stdx");
const platform = stdx.platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The bytes one side writes before it sends them, and the bytes of a content that it keeps, at most.
const output_len = 16 * 1024;
/// Calls to `receive` that a side makes for one message before the example gives up.
const receive_calls_max = 16;

/// The bucket's address, as a program's configuration gives it.
const store_url = "https://examplebucket.s3.example.com";
/// 2026-01-01T00:00:00Z. A program reads its clock.
const now: u64 = 1_767_225_600;

const key = "notes/first day.txt";
const content = "hello from an object\n";
/// The CRC-32C of `content` in base 64, which the stand-in for a store expects.
const content_crc32c = "43p/xw==";

/// A response as the client keeps it.
const Answer = struct {
    status: u16 = 0,
    content: [output_len]u8 = undefined,
    content_len: usize = 0,
    /// Whether Content-Range names the range that the request asked for.
    range_right: bool = false,
};

// The connections and the link hold kilobytes each, so they live outside the stack.
var link: link_module.Link align(@alignOf(link_module.Link)) = undefined;
var client: h11.Connection align(@alignOf(h11.Connection)) = undefined;
var server: h11.Connection align(@alignOf(h11.Connection)) = undefined;
var request: s3.Request align(@alignOf(s3.Request)) = undefined;
var answer: Answer align(@alignOf(Answer)) = .{};
var output: [output_len]u8 = undefined;
/// What the stand-in for a store holds at `key`.
var stored: ?[]const u8 = null;

pub fn main() !void {
    try link.init();
    defer link.deinit();
    const cpu_features: platform.CpuFeatures = .detect();
    client.init(.{ .role = .client, .cpu_features = cpu_features });
    server.init(.{ .role = .server, .cpu_features = cpu_features });

    // The parts of the address: the socket's name and port, and the Host of each request.
    const origin = http.uri.https_origin(store_url) orelse return error.InvalidUrl;
    std.debug.print("client: connects to {s} port {d}\n", .{ origin.host, origin.port });

    // The program's one context (stdx's `crypto.init`). A signature draws no random bytes.
    var unused_stream: UnusedStream = .{};
    const endpoint: s3.Endpoint = .{
        .host = origin.authority,
        .region = "us-east-1",
        .access_key_id = "AKIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .expected_bucket_owner = "111122223333",
        .crypto = stdx.crypto.init(cpu_features, .init(&unused_stream, UnusedStream.fill)),
    };
    try write_object(&endpoint, .fastest(.from(cpu_features)));
    try read_range(&endpoint);
    try list_bucket(&endpoint);
    try delete_object(&endpoint);
    std.debug.print("s3_object: every answer is the one expected\n", .{});
}

fn write_object(endpoint: *const s3.Endpoint, path: stdx.hash.Crc32cPath) !void {
    // The store computes the checksum too, and refuses the write when the two differ.
    const checksum: s3.Checksum = .{ .crc32c = stdx.hash.crc32c(path, 0, content) };
    try request.put(endpoint, now, .{
        .key = key,
        .content_len = content.len,
        .condition = .absent,
        .checksum = checksum,
    });
    try exchange(content, null);
    if (answer.status != 200) return error.WriteRefused;
    // A store that does not know the field names no checksum in its answer.
    if (!s3.response.has_checksum(&client.section, checksum)) return error.ChecksumMissing;

    // Writes the object only when the bucket has none at the key.
    try request.put(endpoint, now, .{ .key = key, .content_len = content.len, .condition = .absent });
    try exchange(content, null);
    if (answer.status != 412) return error.SecondWriteTaken;
}

fn read_range(endpoint: *const s3.Endpoint) !void {
    const range: s3.ObjectRange = .{ .offset = 6, .len = 4 };
    try request.get(endpoint, now, key, range);
    try exchange("", range);
    // A store may answer with another range, so the program holds the 206 to the one it asked for.
    if (answer.status != 206 or !answer.range_right) return error.RangeNotGiven;
    if (!std.mem.eql(u8, answer.content[0..answer.content_len], "from")) return error.ContentWrong;
}

fn list_bucket(endpoint: *const s3.Endpoint) !void {
    try request.list(endpoint, now, .{ .prefix = "notes/" });
    try exchange("", null);
    const page = answer.content[0..answer.content_len];
    var keys = s3.ListedKeys.init(page);
    var key_buffer: [s3.constants.protocol.key_len_max]u8 = undefined;
    // Bounded: a page gives 1,000 keys at most.
    for (0..s3.constants.protocol.listed_keys_max) |_| {
        const listed = try keys.next(&key_buffer) orelse break;
        std.debug.print("client: the bucket has {s}\n", .{listed});
        if (!std.mem.eql(u8, listed, key)) return error.KeyWrong;
    }
    // With more keys, the next page starts after the last one: `.start_after = listed`. A body that is
    // no whole listing gives null.
    if (s3.response.is_truncated(page) orelse return error.PageNotWhole) return error.MoreKeys;
}

fn delete_object(endpoint: *const s3.Endpoint) !void {
    try request.delete(endpoint, now, key);
    try exchange("", null);
    if (answer.status != 204 or stored != null) return error.DeleteRefused;
}

/// Sends `request` with `body`, lets the store answer, and reads the answer into `answer`.
fn exchange(body: []const u8, range: ?s3.ObjectRange) !void {
    var written = try client.write_request(&output, request.method, request.target(), request.fields());
    if (body.len > 0) {
        written += try client.write_body(output[written..], body);
        written += try client.write_end(output[written..], &.{});
    }
    try link.send(.client, output[0..written]);
    try serve();
    try read_answer(range);
}

fn read_answer(range: ?s3.ObjectRange) !void {
    answer = .{};
    for (0..receive_calls_max) |_| {
        const step = try client.receive(try link.receive(.client), &.{});
        defer link.consume(.client, step.consumed);
        switch (step.event orelse continue) {
            .response => |response| {
                answer.status = @intFromEnum(response.line.status);
                std.debug.print("client: {s} {s} gave {d}\n", .{ request.method, request.target(), answer.status });
                if (range) |asked| answer.range_right = asked.is_answered_by(&client.section);
                if (ends_with_head(response.body)) return;
            },
            .data => |data| {
                @memcpy(answer.content[answer.content_len..][0..data.len], data);
                answer.content_len += data.len;
            },
            .end => return,
            else => {},
        }
    }
    return error.ExchangeUnfinished;
}

/// Whether a message has no body, so its head is all of it and no `end` event follows.
fn ends_with_head(body: h11.message.Body) bool {
    return switch (body.length) {
        .none => true,
        .fixed => |octets| octets == 0,
        else => false,
    };
}

// The stand-in for a store.

fn serve() !void {
    for (0..receive_calls_max) |_| {
        const step = try server.receive(try link.receive(.server), &.{});
        defer link.consume(.server, step.consumed);
        switch (step.event orelse continue) {
            // A write ends with its content, and each other request with its head.
            .request => |received| if (!try starts_write(received.line.method)) {
                return answer_request(received.line.method, received.line.target);
            },
            .data => |data| if (!std.mem.eql(u8, data, content)) return error.ContentWrong,
            .end => {
                if (stored != null) return respond(412, null, "");
                stored = content;
                return respond(200, .{ .name = "x-amz-checksum-crc32c", .value = content_crc32c }, "");
            },
            else => {},
        }
    }
    return error.ExchangeUnfinished;
}

fn starts_write(method: []const u8) error{ ConditionMissing, ChecksumMissing, ChecksumWrong }!bool {
    if (!std.mem.eql(u8, method, "PUT")) return false;
    if (server.section.find("if-none-match") == null) return error.ConditionMissing;
    if (stored != null) return true;
    const checksum = server.section.find("x-amz-checksum-crc32c") orelse return error.ChecksumMissing;
    if (!std.mem.eql(u8, checksum.value, content_crc32c)) return error.ChecksumWrong;
    return true;
}

fn answer_request(method: []const u8, target: []const u8) !void {
    if (std.mem.eql(u8, method, "DELETE")) {
        stored = null;
        return respond(204, null, "");
    }
    if (std.mem.startsWith(u8, target, "/?")) {
        return respond(200, null, "<ListBucketResult><IsTruncated>false</IsTruncated>" ++
            "<Contents><Key>" ++ key ++ "</Key></Contents></ListBucketResult>");
    }
    if (!std.mem.eql(u8, target, "/notes/first%20day.txt")) return error.TargetWrong;
    const object = stored orelse return error.ObjectMissing;
    return respond(206, .{ .name = "Content-Range", .value = "bytes 6-9/21" }, object[6..10]);
}

fn respond(status: u16, field: ?http.Field, body: []const u8) !void {
    var length: [20]u8 = undefined;
    const fields = [_]http.Field{
        .{ .name = "Content-Length", .value = try std.fmt.bufPrint(&length, "{d}", .{body.len}) },
        field orelse .{ .name = "", .value = "" },
    };
    // A 204 has no Content-Length (RFC 9110 §8.6).
    const sent = if (status == 204) fields[0..0] else if (field == null) fields[0..1] else fields[0..2];
    var written = try server.write_response(&output, status, "", sent);
    if (body.len > 0) {
        written += try server.write_body(output[written..], body);
        written += try server.write_end(output[written..], &.{});
    }
    try link.send(.server, output[0..written]);
}

/// The random source of the context. Nothing here draws from it: a program with TLS gives its own.
const UnusedStream = struct {
    fn fill(_: *UnusedStream, _: []u8) void {
        @panic("a signature drew random bytes");
    }
};
