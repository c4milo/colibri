//! The tests of `MultipartReader`: the examples of RFC 2046 §5.1.1 and of RFC 7578 as vectors
//! (decision 25), the bodies a browser sends, and each refusal. `expect_parts` and
//! `expect_failure` of `multipart_test_support.zig` pass each body whole, cut at each single
//! place, and in patterns of pieces, and require the same parts of each.
const std = @import("std");
const testing = std.testing;
const core = @import("core");
const constants = @import("../constants.zig");
const MultipartReader = @import("multipart_reader.zig").MultipartReader;
const support = @import("multipart_test_support.zig");

const head_len_max = constants.limits.multipart_part_head_len_max;
const parts_max = constants.limits.multipart_parts_max;
const boundary_len_max = constants.protocol.multipart_boundary_len_max;

test "decision 177: MultipartReader exports its types and its three calls alone" {
    try core.public_names.expect(MultipartReader, &.{
        "Part", "Event", "Step", "InitError", "ReadError", "init", "next", "finish",
    });
}

/// RFC 2046 §5.1.1's example, with the Content-Disposition that RFC 7578 §4.2 requires of each
/// part. The first part's content does not end with a line break, and the second one's does.
const rfc2046_example =
    "This is the preamble.  It is to be ignored, though it\r\n" ++
    "is a handy place for composition agents to include an\r\n" ++
    "explanatory note to non-MIME conformant readers.\r\n" ++
    "\r\n" ++
    "--simple boundary\r\n" ++
    "Content-Disposition: form-data; name=\"implicit\"\r\n" ++
    "\r\n" ++
    "This is implicitly typed plain US-ASCII text.\r\n" ++
    "It does NOT end with a linebreak.\r\n" ++
    "--simple boundary\r\n" ++
    "Content-type: text/plain; charset=us-ascii\r\n" ++
    "Content-Disposition: form-data; name=\"explicit\"\r\n" ++
    "\r\n" ++
    "This is explicitly typed plain US-ASCII text.\r\n" ++
    "It DOES end with a linebreak.\r\n" ++
    "\r\n" ++
    "--simple boundary--\r\n" ++
    "\r\n" ++
    "This is the epilogue.  It is also to be ignored.\r\n";

test "RFC 2046 §5.1.1: the example's two parts, with its preamble and its epilogue ignored" {
    try support.expect_parts("simple boundary", rfc2046_example, &.{
        .{ .name = "implicit", .content = "This is implicitly typed plain US-ASCII text.\r\nIt does NOT end with a linebreak." },
        .{
            .name = "explicit",
            .content_type = "text/plain; charset=us-ascii",
            .content = "This is explicitly typed plain US-ASCII text.\r\nIt DOES end with a linebreak.\r\n",
        },
    });
}

test "RFC 7578 §4.2: the example of RFC 2046 as printed has a part with no head, which is no form's part" {
    const as_printed = "This is the preamble.\r\n--simple boundary\r\n\r\nThis is implicitly typed.\r\n--simple boundary--\r\n";
    const before = try support.expect_failure("simple boundary", as_printed, error.DispositionMissing);
    try testing.expectEqual(0, before.count);
}

test "RFC 7578 §4.5: the example without its quoted-printable coding, which §4.7 deprecates" {
    const body = "--AaB03x\r\n" ++
        "content-disposition: form-data; name=\"field1\"\r\n" ++
        "content-type: text/plain;charset=UTF-8\r\n" ++
        "\r\n" ++
        "Joe owes \xe2\x82\xac100.\r\n" ++
        "--AaB03x--";
    try support.expect_parts("AaB03x", body, &.{
        .{ .name = "field1", .content_type = "text/plain;charset=UTF-8", .content = "Joe owes \xe2\x82\xac100." },
    });
}

test "RFC 7578 §4.7: the example of §4.5 as printed is coded, and is refused" {
    const body = "--AaB03x\r\n" ++
        "content-disposition: form-data; name=\"field1\"\r\n" ++
        "content-type: text/plain;charset=UTF-8\r\n" ++
        "content-transfer-encoding: quoted-printable\r\n" ++
        "\r\n" ++
        "Joe owes =E2=82=AC100.\r\n" ++
        "--AaB03x--";
    _ = try support.expect_failure("AaB03x", body, error.TransferEncodingUnsupported);
}

test "RFC 7578 §4.6: the _charset_ example, with a delimiter between its two parts" {
    const body = "--AaB03x\r\n" ++
        "content-disposition: form-data; name=\"_charset_\"\r\n" ++
        "\r\n" ++
        "iso-8859-1\r\n" ++
        "--AaB03x\r\n" ++
        "content-disposition: form-data; name=\"field1\"\r\n" ++
        "\r\n" ++
        "...text encoded in iso-8859-1 ...\r\n" ++
        "--AaB03x--\r\n";
    try support.expect_parts("AaB03x", body, &.{
        .{ .name = "_charset_", .content = "iso-8859-1" },
        .{ .name = "field1", .content = "...text encoded in iso-8859-1 ..." },
    });
    // As printed, the example closes the body after its first part: the rest is the epilogue.
    const as_printed = "--AaB03x\r\ncontent-disposition: form-data; name=\"_charset_\"\r\n\r\niso-8859-1\r\n" ++
        "--AaB03x--\r\ncontent-disposition: form-data; name=\"field1\"\r\n\r\n...text...\r\nAaB03x--\r\n";
    try support.expect_parts("AaB03x", as_printed, &.{.{ .name = "_charset_", .content = "iso-8859-1" }});
}

test "HTML Standard: a browser's body: a field, an empty field, a file, and escaped names" {
    const boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW";
    const body = "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"title\"\r\n\r\n" ++
        "a\r\nb\r\n" ++
        "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"empty\"\r\n\r\n" ++
        "\r\n" ++
        "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"a%22b\"; filename=\"r\xc3\xa9sum\xc3\xa9%0A.bin\"\r\n" ++
        "Content-Type: application/octet-stream\r\n\r\n" ++
        "\x00\xff\r\n--\r\n----WebKitFormBoundary7MA4YWxkTrZu0g\r\r\n------WebKitFormBoundary7MA4YWxkTrZu0gV\r\n" ++
        "------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n";
    try support.expect_parts(boundary, body, &.{
        .{ .name = "title", .content = "a\r\nb" },
        .{ .name = "empty" },
        .{
            .name = "a%22b",
            .filename = "r\xc3\xa9sum\xc3\xa9%0A.bin",
            .content_type = "application/octet-stream",
            .content = "\x00\xff\r\n--\r\n----WebKitFormBoundary7MA4YWxkTrZu0g\r\r\n------WebKitFormBoundary7MA4YWxkTrZu0gV",
        },
    });
}

test "RFC 2046 §5.1.1: a part with no content, with and without the blank line's CRLF of its own" {
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\n";
    // `body-part := MIME-part-headers [CRLF *OCTET]`: the delimiter follows the head's last line.
    try support.expect_parts("b", "--b\r\n" ++ disposition ++ "\r\n--b--", &.{.{ .name = "a" }});
    try support.expect_parts("b", "--b\r\n" ++ disposition ++ "\r\n--b\r\n" ++ disposition ++ "\r\n\r\n--b--", &.{
        .{ .name = "a" }, .{ .name = "a" },
    });
    // A content that begins with the hyphens of a delimiter, and is none.
    try support.expect_parts("b", "--b\r\n" ++ disposition ++ "\r\n--a\r\n--b--", &.{.{ .name = "a", .content = "--a" }});
    try support.expect_parts("b", "--b\r\n" ++ disposition ++ "\r\n-\r\n--b--", &.{.{ .name = "a", .content = "-" }});
}

test "RFC 2046 §5.1.1: a body of no part, whitespace after a boundary, and a preamble that holds the boundary" {
    try support.expect_parts("b", "--b--", &.{});
    try support.expect_parts("b", "--b--\r\n", &.{});
    try support.expect_parts("b", "preamble\r\n--b--\r\nepilogue\r\n--b\r\n", &.{});
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\n";
    try support.expect_parts("b", "--b \t \r\n" ++ disposition ++ "\r\nv\r\n--b\t\r\n" ++ disposition ++ "\r\nw\r\n--b-- \t\r\n", &.{
        .{ .name = "a", .content = "v" }, .{ .name = "a", .content = "w" },
    });
    // The boundary in a preamble's line, and hyphens at the body's start, open no part.
    try support.expect_parts("b", "x--b\r\n-\r\n--a\r\n--b\r\n" ++ disposition ++ "\r\nv\r\n--b--", &.{.{ .name = "a", .content = "v" }});
}

test "RFC 2046 §5.1.1: a boundary of 70 characters, and content that ends with most of a delimiter" {
    const boundary: [boundary_len_max]u8 = @splat('B');
    const open = "--" ++ boundary;
    const near = "\r\n--" ++ boundary[0 .. boundary_len_max - 1];
    const body = open ++ "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n" ++ near ++ "\r\n" ++ open ++ "--";
    try support.expect_parts(&boundary, body, &.{.{ .name = "a", .content = near }});
}

test "decision 177: next reads the first bytes of a delimiter, and hands them on when no boundary follows" {
    var reader: MultipartReader = undefined;
    try reader.init("AaB03x");
    const head = "--AaB03x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
    const part = try reader.next(head ++ "abc\r\n--AaB0");
    try testing.expectEqual(head.len, part.consumed);
    try testing.expectEqualStrings("a", part.event.part.name);
    // The content before the bytes that may begin a delimiter.
    const content = try reader.next("abc\r\n--AaB0");
    try testing.expectEqual(3, content.consumed);
    try testing.expectEqualStrings("abc", content.event.bytes);
    // The reader reads the 8 bytes that may begin the delimiter, and counts them.
    try testing.expectEqual(MultipartReader.Step{ .consumed = 8, .event = .more }, try reader.next("\r\n--AaB0"));
    try testing.expectError(error.BodyCut, reader.finish());
    // The next byte shows that no boundary followed. The 8 bytes are content, which the reader
    // hands on from its own copy of the delimiter, and it reads no byte of the input.
    const held = try reader.next("y!");
    try testing.expectEqual(0, held.consumed);
    try testing.expectEqualStrings("\r\n--AaB0", held.event.bytes);
    try testing.expectEqualStrings("y!", (try reader.next("y!")).event.bytes);
    // A delimiter that a piece cuts after its CR ends the part in the next piece.
    try testing.expectEqual(MultipartReader.Step{ .consumed = 1, .event = .more }, try reader.next("\r"));
    try testing.expectEqual(MultipartReader.Step{ .consumed = 9, .event = .part_end }, try reader.next("\n--AaB03x--tail"));
    try testing.expectEqual(MultipartReader.Step{ .consumed = 2, .event = .end }, try reader.next("--tail"));
    try reader.finish();
    try testing.expectEqual(MultipartReader.Step{ .consumed = 4, .event = .end }, try reader.next("tail"));
    try testing.expectEqual(MultipartReader.Step{ .consumed = 0, .event = .end }, try reader.next(""));
}

test "decision 177: a head that pieces cut is reported from the reader's copy, once its blank line arrived" {
    var reader: MultipartReader = undefined;
    try reader.init("b");
    const head = "--b\r\nContent-Disposition: form-data; name=\"field\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r";
    try testing.expectEqual(MultipartReader.Step{ .consumed = 20, .event = .more }, try reader.next(head[0..20]));
    try testing.expectEqual(MultipartReader.Step{ .consumed = head.len - 20, .event = .more }, try reader.next(head[20..]));
    const part = try reader.next("\nv");
    try testing.expectEqual(1, part.consumed);
    try testing.expectEqualStrings("field", part.event.part.name);
    try testing.expectEqualStrings("f.txt", part.event.part.filename.?);
    try testing.expectEqualStrings("text/plain", part.event.part.content_type.?);
    // The slices are parts of the reader, so they outlive the pieces.
    const held = @intFromPtr(&reader.head);
    try testing.expect(@intFromPtr(part.event.part.name.ptr) >= held and @intFromPtr(part.event.part.name.ptr) < held + reader.head.len);
}

test "RFC 2046 §5.1.1: init refuses a boundary outside the syntax" {
    var reader: MultipartReader = undefined;
    try testing.expectError(error.BoundaryMalformed, reader.init(""));
    try testing.expectError(error.BoundaryMalformed, reader.init("a\rb"));
    try testing.expectError(error.BoundaryMalformed, reader.init("a\"b"));
    try testing.expectError(error.BoundaryMalformed, reader.init("ends with a space "));
    try testing.expectError(error.BoundaryMalformed, reader.init(&@as([boundary_len_max + 1]u8, @splat('b'))));
    try reader.init(&@as([boundary_len_max]u8, @splat('b')));
}

test "RFC 2046 §5.1.1: bytes after a boundary that are no --, whitespace or CRLF are refused" {
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\n\r\n";
    // The last one holds whitespace after the line's CR, which only a CR and an LF end.
    for ([_][]const u8{ "--bx\r\n", "--b-x", "--b-\r\n", "--b\rx", "--b\n", "--b \tx\r\n", "--b \n", "--b --\r\n", "--b\r \n" }) |open| {
        var body: [96]u8 = undefined;
        const text = try std.fmt.bufPrint(&body, "{s}{s}v\r\n--b--", .{ open, disposition });
        const before = try support.expect_failure("b", text, error.DelimiterMalformed);
        try testing.expectEqual(0, before.count);
    }
    // The same after a part: the part's content and its end arrive first.
    const before = try support.expect_failure("b", "--b\r\n" ++ disposition ++ "v\r\n--bx\r\n", error.DelimiterMalformed);
    try testing.expectEqual(1, before.count);
    try testing.expectEqualStrings("v", before.content(before.parts()[0]));
    try testing.expect(before.parts()[0].ended);
}

test "RFC 7578 §4.2: a head's refusal comes after the parts before it" {
    const first = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b\r\n";
    const cases = [_]struct { head: []const u8, failure: MultipartReader.ReadError }{
        .{ .head = "\r\n", .failure = error.DispositionMissing },
        .{ .head = "Content-Type: text/plain\r\n\r\n", .failure = error.DispositionMissing },
        .{ .head = "Content-Disposition: form-data\r\n\r\n", .failure = error.NameMissing },
        .{ .head = "Content-Disposition: form-data; name=\"a\"\nX: y\r\n\r\n", .failure = error.HeadMalformed },
        .{ .head = "Content-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", .failure = error.TransferEncodingUnsupported },
    };
    for (cases) |case| {
        var body: [192]u8 = undefined;
        const text = try std.fmt.bufPrint(&body, "{s}{s}w\r\n--b--", .{ first, case.head });
        const before = try support.expect_failure("b", text, case.failure);
        try testing.expectEqual(1, before.count);
        try testing.expect(before.parts()[0].ended and !before.ended);
    }
}

test "RFC 2046 §5.1.1: a CR before the blank line's CRLF is a byte of the head's last line" {
    // The head ends at the first CRLF CRLF, and the CR before it is a bare CR in a line.
    const body = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\r\n\r\nv\r\n--b--";
    _ = try support.expect_failure("b", body, error.HeadMalformed);
    // Two CRs before the blank line's own are read the same way.
    const twice = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\r\n\r\nv\r\n--b--";
    _ = try support.expect_failure("b", twice, error.HeadMalformed);
}

test "RFC 2046 §5.1.1: a body that ends before its close delimiter is cut, at each place" {
    const body = "pre\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b\r\n" ++
        "Content-Disposition: form-data; name=\"c\"\r\n\r\n\r\n--b--";
    for (0..body.len) |len| {
        const collected = try support.collect("b", body[0..len], &.{support.whole_len});
        try support.expect_refused(error.BodyCut, &collected);
    }
    try support.expect_parts("b", body, &.{ .{ .name = "a", .content = "v" }, .{ .name = "c" } });
}

/// A body whose one head is `head_len` bytes, from the first byte after the delimiter's line
/// through the blank line.
fn body_with_head(buffer: []u8, head_len: usize) []const u8 {
    const open = "--b\r\n";
    const disposition = "Content-Disposition: form-data; name=\"a\"\r\nX-Pad: ";
    const close = "\r\n\r\nv\r\n--b--";
    const pad_len = head_len - disposition.len - "\r\n\r\n".len;
    var writer = core.Writer.init(buffer);
    writer.write_bytes(open ++ disposition) catch unreachable;
    @memset(writer.writable_slice_greedy(pad_len) catch unreachable, 'p');
    writer.advance(pad_len);
    writer.write_bytes(close) catch unreachable;
    return writer.written();
}

test "decision 177: a head of multipart_part_head_len_max bytes is read, and one byte more is refused" {
    var buffer: [head_len_max + 64]u8 = undefined;
    const fits = body_with_head(&buffer, head_len_max);
    const whole = try support.collect("b", fits, &.{support.whole_len});
    try testing.expectEqual(null, whole.failure);
    try testing.expectEqualStrings("v", whole.content(whole.parts()[0]));
    try support.expect_same(&whole, &try support.collect("b", fits, &.{1}));
    try support.expect_same(&whole, &try support.collect("b", fits, &.{ 1000, 0, 3 }));

    const long = body_with_head(&buffer, head_len_max + 1);
    for ([_][]const usize{ &.{support.whole_len}, &.{1}, &.{ 1000, 0, 3 } }) |pieces| {
        const collected = try support.collect("b", long, pieces);
        try support.expect_refused(error.HeadTooLong, &collected);
        try testing.expectEqual(0, collected.count);
    }
}

test "decision 177: a head is refused once multipart_part_head_len_max bytes hold no end of it" {
    var reader: MultipartReader = undefined;
    try reader.init("b");
    _ = try reader.next("--b\r\n");
    const unended: [head_len_max]u8 = @splat('h');
    // One byte fewer may still end inside the limit, so the reader reads them and waits.
    try testing.expectEqual(MultipartReader.Step{ .consumed = head_len_max - 1, .event = .more }, try reader.next(unended[0 .. head_len_max - 1]));
    try testing.expectError(error.HeadTooLong, reader.next("h"));
    // The refusal changed nothing: a byte that ends the head inside the limit cannot come, and
    // the same byte is refused again.
    try testing.expectError(error.HeadTooLong, reader.next("h"));
}

test "decision 177: multipart_parts_max parts are read, and one more is refused" {
    const unit = "\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv";
    var reader: MultipartReader = undefined;
    try reader.init("b");
    var heads: usize = 0;
    var contents: usize = 0;
    for (0..parts_max) |_| {
        var rest: []const u8 = unit;
        for (0..unit.len) |_| {
            const step = try reader.next(rest);
            rest = rest[step.consumed..];
            switch (step.event) {
                .part => heads += 1,
                .bytes => contents += 1,
                .part_end, .end => {},
                .more => break,
            }
        }
        try testing.expectEqual(0, rest.len);
    }
    try testing.expectEqual(parts_max, heads);
    try testing.expectEqual(parts_max, contents);
    // The last part's end, and then the head past the limit.
    try testing.expectEqual(MultipartReader.Event.part_end, (try reader.next(unit)).event);
    try testing.expectError(error.PartsTooMany, reader.next(unit["\r\n--b".len..]));
    // The body may still close.
    try testing.expectEqual(MultipartReader.Event.end, (try reader.next("--")).event);
    try reader.finish();
}
