//! Example: `http.FormReader` reads a form's fields by name with no router (decision 180). A
//! program that drives `server.Engine` itself, or reads a body some other way, passes the reader
//! each piece of the body as it arrives.
//!
//! The reader takes the request's Content-Type and the storage its values go into. Its `next`
//! reads the front of the bytes it gets, and returns how many it read and one event. It writes
//! each field's value into the storage, and reports a file part's head, bytes and end as events,
//! holding none of the file. Once the body ended, `finish` returns the struct, whose slices are
//! parts of the storage.
//!
//! The program reads two bodies, in pieces of `piece_len` bytes:
//! 1. A sign-up of urlencoded pairs. The reader decodes them: "+" is a space, and `%40` is "@".
//!    The form has no `plan`, so the field takes its default.
//! 2. An avatar's upload of `multipart/form-data`: a caption, and a file whose bytes come as
//!    events.
//!
//! The program checks each field and the file byte for byte. Anything else exits with an error,
//! which is how `zig build examples` and CI know the example still works.
//!
//! Run it with `zig build example-form_reader`, or every example with `zig build examples`.
const std = @import("std");
const colibri = @import("colibri");
const http = colibri.http;
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

/// The fields of the sign-up. A form with no `plan` gets the default, and one with no `referrer`
/// gets null.
const Signup = struct {
    email: []const u8,
    plan: []const u8 = "free",
    referrer: ?[]const u8,
};

/// The fields of the avatar's upload. The file is no field: its bytes come as events.
const Avatar = struct {
    caption: []const u8,
};

const pairs_type = "application/x-www-form-urlencoded";
const pairs_body = "email=ada%40example.com&referrer=a+friend";

const parts_type = "multipart/form-data; boundary=x7Ab";
const parts_body = "--x7Ab\r\n" ++
    "Content-Disposition: form-data; name=\"avatar\"; filename=\"ada.png\"\r\n" ++
    "Content-Type: image/png\r\n\r\n" ++ avatar_bytes ++ "\r\n--x7Ab\r\n" ++
    "Content-Disposition: form-data; name=\"caption\"\r\n\r\n" ++ "At the lake\r\n--x7Ab--\r\n";
const avatar_bytes = "\x89PNG\r\n\x1a\nnot really an image";

/// The bytes a socket hands the program at once, here and in this example.
const piece_len = 16;
/// The calls of `next` the program makes for each byte at most: a byte brings two events at
/// most, and each piece one `more`.
const calls_per_byte = 4;

/// The bytes the reader's values go into, which the fields' slices are parts of. A value past them
/// is `error.NoSpaceLeft`.
const storage_len = 256;
var storage: [storage_len]u8 = undefined;
// Each reader holds an `http.MultipartReader` of about 4 KB, so it lives outside the stack.
var signup_reader: http.FormReader(Signup) align(@alignOf(http.FormReader(Signup))) = undefined;
var avatar_reader: http.FormReader(Avatar) align(@alignOf(http.FormReader(Avatar))) = undefined;

pub fn main() !void {
    try read_signup();
    try read_avatar();
    std.debug.print("form_reader: both forms' fields and the file arrived as they were sent\n", .{});
}

/// Reads the sign-up's pairs. A body of pairs gives `more` alone: every value goes into the
/// storage.
fn read_signup() !void {
    try signup_reader.init(pairs_type, &storage);
    var rest: []const u8 = pairs_body;
    // Bounded: each pass reads one piece whole.
    for (0..pairs_body.len) |_| {
        if (rest.len == 0) break;
        const step = try signup_reader.next(rest[0..@min(piece_len, rest.len)]);
        rest = rest[step.consumed..];
    }
    const signup = try signup_reader.finish();
    if (!std.mem.eql(u8, signup.email, "ada@example.com")) return error.FieldWrong;
    if (!std.mem.eql(u8, signup.plan, "free")) return error.FieldWrong;
    if (!std.mem.eql(u8, signup.referrer orelse "", "a friend")) return error.FieldWrong;
}

/// Reads the avatar's upload, and passes each event to the file it reads.
fn read_avatar() !void {
    try avatar_reader.init(parts_type, &storage);
    var rest: []const u8 = parts_body;
    var file: File = .{};
    // Bounded: each call reads bytes, or reports one of at most two events for each of them.
    for (0..calls_per_byte * (parts_body.len + 1)) |_| {
        if (rest.len == 0) break;
        const step = try avatar_reader.next(rest[0..@min(piece_len, rest.len)]);
        rest = rest[step.consumed..];
        try file.take(step.event);
    }
    const avatar = try avatar_reader.finish();
    if (!std.mem.eql(u8, avatar.caption, "At the lake")) return error.FieldWrong;
    if (!file.ended or file.len != avatar_bytes.len) return error.FileWrong;
}

/// What the program read of the avatar's file.
const File = struct {
    len: usize = 0,
    ended: bool = false,

    /// Takes one event of the reader. The file's bytes come as events, which a program writes to
    /// its disk, and this one compares with the bytes that were sent.
    fn take(file: *File, event: http.FormReader(Avatar).Event) !void {
        switch (event) {
            // The head's slices stay valid until the file's end.
            .file => |head| if (!std.mem.eql(u8, head.filename.?, "ada.png")) return error.FileWrong,
            .file_bytes => |bytes| {
                if (bytes.len > avatar_bytes.len - file.len) return error.FileWrong;
                if (!std.mem.eql(u8, bytes, avatar_bytes[file.len..][0..bytes.len])) return error.FileWrong;
                file.len += bytes.len;
            },
            .file_end => file.ended = true,
            .more, .end => {},
        }
    }
};
