//! What a store writes in XML: the keys of a listing, whether the store has more of them, and the code
//! of an error. It looks for the element that a program needs by its name, and it is no XML parser:
//! it checks nothing else of the document but the end of a listing.
const std = @import("std");
const assert = std.debug.assert;
const core = @import("core");
const constants = @import("constants.zig");
const xml_text = @import("xml_text.zig");

const key_len_max = constants.protocol.key_len_max;

const tags = struct {
    const listing = "ListBucketResult";
    const key = "Key";
    const is_truncated = "IsTruncated";
    const code = "Code";
};

/// The keys of a page, in the order of the store, from the body of a listing's 200.
pub const ListedKeys = struct {
    body: []const u8,
    /// The bytes of the body that `next` read.
    offset: usize,

    pub const Error = error{
        /// The key is empty or longer than `key_len_max`, or it holds a "&" that starts no reference of
        /// XML. No store that keeps to S3 writes one.
        InvalidKey,
    };

    pub fn init(body: []const u8) ListedKeys {
        return .{ .body = body, .offset = 0 };
    }

    /// The next key, or null after the last one. It is a slice of the body, or of `buffer` when the
    /// body has it with XML's references, such as `&amp;`, which `next` decodes. After an error, the
    /// next call gives the key after the refused one.
    pub fn next(keys: *ListedKeys, buffer: *[key_len_max]u8) Error!?[]const u8 {
        assert(keys.offset <= keys.body.len);
        const found = find_element(keys.body, keys.offset, tags.key) orelse return null;
        assert(found.end > keys.offset);
        keys.offset = found.end;
        const key = if (xml_text.has_reference(found.text)) try decode(found.text, buffer) else found.text;
        // S3 API Reference, "PutObject": the key has 1 byte or more. S3 takes 1,024 bytes at most.
        if (key.len == 0 or key.len > key_len_max) return error.InvalidKey;
        return key;
    }
};

fn decode(text: []const u8, buffer: *[key_len_max]u8) ListedKeys.Error![]const u8 {
    var writer = core.Writer.init(buffer);
    // S3 API Reference, "ListObjectsV2": a key is a string of XML 1.0, which escapes "&" and "<".
    xml_text.decode(&writer, text) orelse return error.InvalidKey;
    return writer.written();
}

/// Whether the store has more keys than the page gives. The next page starts after the last key. Gives
/// null for a body that is no whole listing, such as one that a program cut at the end of its buffer:
/// such a body does not tell that there are no more keys.
pub fn is_truncated(body: []const u8) ?bool {
    if (std.mem.indexOf(u8, body, "</" ++ tags.listing ++ ">") == null) return null;
    const found = find_element(body, 0, tags.is_truncated) orelse return null;
    if (std.mem.eql(u8, found.text, "true")) return true;
    return if (std.mem.eql(u8, found.text, "false")) false else null;
}

/// The code in the body of an error's response, such as `NoSuchKey`, or null when there is none.
pub fn error_code(body: []const u8) ?[]const u8 {
    const found = find_element(body, 0, tags.code) orelse return null;
    return found.text;
}

/// The text of an element, and the offset of the byte after the element.
const Element = struct { text: []const u8, end: usize };

fn find_element(body: []const u8, offset: usize, comptime tag: []const u8) ?Element {
    const open = "<" ++ tag ++ ">";
    const close = "</" ++ tag ++ ">";
    const start = (std.mem.indexOfPos(u8, body, offset, open) orelse return null) + open.len;
    const text_end = std.mem.indexOfPos(u8, body, start, close) orelse return null;
    return .{ .text = body[start..text_end], .end = text_end + close.len };
}

const testing = std.testing;

const page =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
    "<ListBucketResult><Name>bucket</Name><KeyCount>2</KeyCount><IsTruncated>true</IsTruncated>" ++
    "<Contents><Key>a/0</Key><Size>64</Size></Contents>" ++
    "<Contents><Key>a/1</Key><Size>64</Size></Contents></ListBucketResult>";

threadlocal var test_buffer: [key_len_max]u8 = undefined;

fn expect_key(expected: []const u8, keys: *ListedKeys) !void {
    try testing.expectEqualStrings(expected, (try keys.next(&test_buffer)) orelse return error.TestExpectedKey);
}

test "a page gives its keys in order, and then none" {
    var keys = ListedKeys.init(page);
    try expect_key("a/0", &keys);
    try expect_key("a/1", &keys);
    try testing.expectEqual(null, try keys.next(&test_buffer));
    try testing.expectEqual(null, try keys.next(&test_buffer));
}

test "a key with XML references is decoded" {
    var keys = ListedKeys.init("<Key>R&amp;D/&lt;1&gt;.pdf</Key><Key>c</Key>");
    try expect_key("R&D/<1>.pdf", &keys);
    try expect_key("c", &keys);
}

test "a key that no object has is refused, and the key after it is read" {
    const longest = "a" ** key_len_max;
    var keys = ListedKeys.init("<Key>a&b</Key><Key></Key><Key>" ++ longest ++ "a</Key><Key>" ++ longest ++ "</Key>" ++
        "<Key>" ++ longest ++ "&amp;</Key><Key>" ++ longest[1..] ++ "&amp;</Key>");
    for (0..3) |_| try testing.expectError(error.InvalidKey, keys.next(&test_buffer));
    try expect_key(longest, &keys);
    try testing.expectError(error.InvalidKey, keys.next(&test_buffer));
    try expect_key(longest[1..] ++ "&", &keys);
}

test "a whole page tells whether it has more keys after it" {
    try testing.expectEqual(true, is_truncated(page));
    try testing.expectEqual(false, is_truncated("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"));
}

test "a body that is no whole listing does not tell that there are no more keys" {
    for (0..page.len) |len| try testing.expectEqual(null, is_truncated(page[0..len]));
    for ([_][]const u8{
        "<ListBucketResult><IsTruncated>yes</IsTruncated></ListBucketResult>",
        "<ListBucketResult><Name>bucket</Name></ListBucketResult>",
        "<html><IsTruncated>false</IsTruncated></html>",
    }) |body| try testing.expectEqual(null, is_truncated(body));
}

test "an error's response gives its code, and a page has none" {
    try testing.expectEqualStrings("NoSuchKey", error_code("<Error><Code>NoSuchKey</Code><Message>x</Message></Error>").?);
    try testing.expectEqual(null, error_code(page));
    try testing.expectEqual(null, error_code("<Code>NoSuch"));
}

test "every start of a page gives keys of the page, and ends" {
    for (0..page.len) |len| {
        var keys = ListedKeys.init(page[0..len]);
        for (0..3) |_| {
            const key = (try keys.next(&test_buffer)) orelse break;
            try testing.expect(std.mem.startsWith(u8, key, "a/"));
        } else return error.TestTooManyKeys;
    }
}
