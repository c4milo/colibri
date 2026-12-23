//! What a store writes in XML: the keys of a listing, whether the store has more of them, and the code
//! of an error. It looks for the element that a program needs by its name, and it is no XML parser:
//! it checks nothing else of the document.
//!
//! A store writes the text of an element with XML's references, such as `&amp;`, where the text needs
//! them. This file decodes none. It refuses a key that has one, so a program never takes a wrong key.
const std = @import("std");
const assert = std.debug.assert;

const tags = struct {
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
        /// The key holds an XML reference, which colibri does not decode.
        EscapedKey,
    };

    pub fn init(body: []const u8) ListedKeys {
        return .{ .body = body, .offset = 0 };
    }

    /// The next key, a slice of the body, or null after the last one. After an error, the next call
    /// gives the key after the refused one.
    pub fn next(keys: *ListedKeys) Error!?[]const u8 {
        assert(keys.offset <= keys.body.len);
        const found = find_element(keys.body, keys.offset, tags.key) orelse return null;
        assert(found.end > keys.offset);
        keys.offset = found.end;
        // S3 API Reference, "ListObjectsV2": a key is a string of XML 1.0, which escapes "&" and "<".
        if (std.mem.indexOfScalar(u8, found.text, '&') != null) return error.EscapedKey;
        return found.text;
    }
};

/// Whether the store has more keys than the page gives. The next page starts after the last key.
pub fn is_truncated(body: []const u8) bool {
    const found = find_element(body, 0, tags.is_truncated) orelse return false;
    return std.mem.eql(u8, found.text, "true");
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

test "a page gives its keys in order, and then none" {
    var keys = ListedKeys.init(page);
    try testing.expectEqualStrings("a/0", (try keys.next()).?);
    try testing.expectEqualStrings("a/1", (try keys.next()).?);
    try testing.expectEqual(null, try keys.next());
    try testing.expectEqual(null, try keys.next());
}

test "a key with an XML reference is refused, and the key after it is read" {
    var keys = ListedKeys.init("<Key>a&amp;b</Key><Key></Key><Key>c</Key>");
    try testing.expectError(error.EscapedKey, keys.next());
    try testing.expectEqualStrings("", (try keys.next()).?);
    try testing.expectEqualStrings("c", (try keys.next()).?);
}

test "a page has more keys after it only when the store says true" {
    try testing.expect(is_truncated(page));
    for ([_][]const u8{ "<IsTruncated>false</IsTruncated>", "<IsTruncated>yes</IsTruncated>", "<IsTruncated>true", "" }) |body| {
        try testing.expect(!is_truncated(body));
    }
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
            const key = (try keys.next()) orelse break;
            try testing.expect(std.mem.startsWith(u8, key, "a/"));
        } else return error.TestTooManyKeys;
    }
}
