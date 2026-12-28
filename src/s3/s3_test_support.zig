//! What the tests of `s3` share: the bucket, the key and the time of the examples in the Amazon S3
//! API Reference, and a context that draws no random bytes.
const stdx = @import("stdx");
const Context = stdx.crypto.Context;
const Endpoint = @import("endpoint.zig").Endpoint;

pub const RandomSource = @FieldType(Context, "random");

pub const host = "examplebucket.s3.amazonaws.com";
/// 2013-05-24T00:00:00Z, in seconds since the Unix epoch and as a signature writes it.
pub const unix_seconds: u64 = 1_369_353_600;
pub const timestamp = "20130524T000000Z";
pub const session_token = "a/session+token==";

pub fn endpoint() Endpoint {
    return .{
        .host = host,
        .region = "us-east-1",
        .access_key_id = "AKIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .crypto = stdx.crypto.init(.detect(), no_random),
    };
}

/// A source that halts the test: a signature draws no random bytes.
const no_random: RandomSource = .{ .ptr = undefined, .fillFn = halt };

fn halt(_: *anyopaque, _: []u8) void {
    @panic("a signature drew random bytes");
}
