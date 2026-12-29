//! AWS Signature Version 4, which signs the requests of the services of Amazon Web Services
//! (decision 210, design §8 step 165). It signs one request in the caller's storage. It does no I/O,
//! reads no clock and holds no key: the caller lends its credentials to each call, and sends the
//! request with h11, h2, h3 or `client`. S3 signs its requests in its own way, and `s3` builds them.
//!
//! This root is the module's API file (decision 115). It exports the names code outside the
//! module uses: a type under its own name, a function or a constant under the namespace of its
//! file, and no file but `constants`.
const std = @import("std");
const core = @import("core");

pub const constants = @import("constants.zig");

/// Every file of the module. None of these is exported: the names below are.
const files = struct {
    pub const endpoint = @import("endpoint.zig");
    pub const presign = @import("presign.zig");
    pub const request = @import("request.zig");
    pub const request_target = @import("request_target.zig");
    pub const signature = @import("signature.zig");
    pub const signing_time = @import("signing_time.zig");
};

/// A service in a region, and who signs the requests to it.
pub const Endpoint = files.endpoint.Endpoint;
/// The request that a program wants to sign.
pub const Message = files.request.Message;
/// One signed request, whose storage the caller places.
pub const Request = files.request.Request;

/// Signs a GET, and returns its URL with the signature in the query.
pub const presign = files.presign.presign;
/// The request that `presign` signs, and how long it is valid.
pub const PresignOptions = files.presign.PresignOptions;

/// What `s3` signs its own requests with. A program calls `Request.sign`.
pub const signature = struct {
    pub const Error = files.signature.Error;
    pub const sign = files.signature.sign;
};

comptime {
    // chapulin's module exports `ch_assert_fail` from a comptime block, and Zig runs that block
    // only when something references the module (decisions 172 and 174).
    _ = @import("stdx").crypto;
}

test "decision 115: the root exports the names code outside the module uses" {
    const public_names = core.public_names;
    try public_names.expect(@This(), &.{ "constants", "Endpoint", "Message", "Request", "presign", "PresignOptions", "signature" });
    try public_names.expect(Endpoint, &.{});
    try public_names.expect(Message, &.{});
    try public_names.expect(Request, &.{ "Error", "sign", "target", "fields", "client_headers" });
    try public_names.expect(PresignOptions, &.{});
    try public_names.expect(signature, &.{ "Error", "sign" });
}

test {
    std.testing.refAllDecls(files);
    _ = @import("presign_test.zig");
    _ = @import("request_test.zig");
    _ = @import("signature_test.zig");
    _ = constants;
}
