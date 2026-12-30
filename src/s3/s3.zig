//! The requests of S3, the object storage protocol of Amazon Web Services that other stores speak
//! too (decision 201, design §8 step 146). It builds each request whole in the caller's storage and
//! signs it, and it reads what a store answers. It does no I/O, reads no clock and holds no key: the
//! caller lends its credentials to each call, and sends the request with h11, h2, h3 or `client`.
//!
//! This root is the module's API file (decision 115). It exports the names code outside the
//! module uses: a type under its own name, a function or a constant under the namespace of its
//! file, and no file but `constants`.
const std = @import("std");
const core = @import("core");

pub const constants = @import("constants.zig");

/// Every file of the module. None of these is exported: the names below are.
const files = struct {
    pub const content_checksum = @import("content_checksum.zig");
    pub const endpoint = @import("endpoint.zig");
    pub const entity_tag = @import("entity_tag.zig");
    pub const listing = @import("listing.zig");
    pub const object_range = @import("object_range.zig");
    pub const request = @import("request.zig");
    pub const xml_text = @import("xml_text.zig");
};

/// A bucket of a store, and who signs the requests to it.
pub const Endpoint = files.endpoint.Endpoint;
/// One signed request, whose storage the caller places.
pub const Request = files.request.Request;
/// The object that a write stores.
pub const Write = files.request.Write;
/// The checksum of a content, which a store checks a write against.
pub const Checksum = files.content_checksum.Checksum;
/// What a write asks of the object that is at its key.
pub const Condition = files.request.Condition;
/// The keys that a listing asks for.
pub const Listing = files.request.Listing;
/// Bytes of an object that follow each other.
pub const ObjectRange = files.object_range.ObjectRange;
/// The keys in the body of a listing's response.
pub const ListedKeys = files.listing.ListedKeys;

/// What a store answers besides the content.
pub const response = struct {
    pub const has_checksum = files.content_checksum.is_in_section;
    pub const entity_tag = files.entity_tag.from_section;
    pub const is_entity_tag = files.entity_tag.is_entity_tag;
    pub const is_truncated = files.listing.is_truncated;
    pub const error_code = files.listing.error_code;
};

comptime {
    // chapulin's module exports `ch_assert_fail` from a comptime block, and Zig runs that block
    // only when something references the module (decisions 172 and 174).
    _ = @import("stdx").crypto;
}

test "decision 115: the root exports the names code outside the module uses" {
    const public_names = core.public_names;
    try public_names.expect(@This(), &.{
        "constants", "Endpoint",    "Request",    "Write",    "Checksum", "Condition",
        "Listing",   "ObjectRange", "ListedKeys", "response",
    });
    try public_names.expect(Endpoint, &.{});
    try public_names.expect(Request, &.{ "Error", "put", "get", "delete", "list", "target", "fields", "client_headers" });
    try public_names.expect(Write, &.{});
    try public_names.expect(Checksum, &.{});
    try public_names.expect(Condition, &.{});
    try public_names.expect(Listing, &.{});
    try public_names.expect(ObjectRange, &.{"is_answered_by"});
    try public_names.expect(ListedKeys, &.{ "Error", "init", "next" });
    try public_names.expect(response, &.{ "has_checksum", "entity_tag", "is_entity_tag", "is_truncated", "error_code" });
}

test {
    std.testing.refAllDecls(files);
    _ = @import("request_test.zig");
    _ = constants;
}
