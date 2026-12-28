//! What the tests of `sigv4` share: the key and the time of AWS's Signature Version 4 test suite, the
//! session token of its `post-sts-header-before`, and a context that draws no random bytes.
const stdx = @import("stdx");
const Context = stdx.crypto.Context;
const Endpoint = @import("endpoint.zig").Endpoint;

const RandomSource = @FieldType(Context, "random");

pub const host = "example.amazonaws.com";
/// 2015-08-30T12:36:00Z, in seconds since the Unix epoch and as a signature writes it.
pub const unix_seconds: u64 = 1_440_938_160;
pub const timestamp = "20150830T123600Z";
pub const session_token = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";

pub fn endpoint() Endpoint {
    return .{
        .host = host,
        .region = "us-east-1",
        .service = "service",
        .access_key_id = "AKIDEXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        .crypto = stdx.crypto.init(.detect(), no_random),
    };
}

/// A source that halts the test: a signature draws no random bytes.
const no_random: RandomSource = .{ .ptr = undefined, .fillFn = halt };

fn halt(_: *anyopaque, _: []u8) void {
    @panic("a signature drew random bytes");
}
