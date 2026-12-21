//! websocket: the WebSocket protocol (RFC 6455) with permessage-deflate (RFC 7692), client and
//! server, as decision 191 rules it. Design §8 step 122 builds it.
//!
//! The module does no I/O and holds no clock. Its opening handshake is HTTP/1.1's upgrade, which
//! h11 carries (decision 109 as amended): `handshake` reads and checks the fields of that request
//! and response, and `deflate` the extension's offer and answer. `Connection` is the protocol
//! after the 101 (Switching Protocols): frames over the bytes of h11's tunnel.
//!
//! websocket imports `core`, `http`, and stdx's `deflate`, `utf8`, `codec` and `platform`. A
//! client's masking keys and its handshake's nonce are values the caller draws.
//!
//! This root is the module's API file (decision 115). It exports the names code outside the
//! module uses: a type under its own name, a function or a constant under the namespace of its
//! file, and no file but `constants`.
const std = @import("std");

pub const core = @import("core");
pub const http = @import("http");
pub const constants = @import("constants.zig");

/// Every file of the module. None of these is exported: the names below are.
const files = struct {
    pub const frame = @import("frame/frame.zig");
    pub const handshake = @import("handshake.zig");
    pub const deflate = @import("deflate.zig");
    pub const deflate_offer = @import("deflate_offer.zig");
    pub const connection = @import("connection/connection.zig");
};

pub const Connection = files.connection.Connection;
pub const Role = files.connection.Role;
pub const Kind = files.connection.Kind;
pub const Close = files.connection.Close;
pub const CloseCode = files.connection.CloseCode;

/// A frame's header (RFC 6455 §5.2) and its mask (§5.3), for a program that frames bytes itself.
pub const frame = struct {
    pub const Header = files.frame.Header;
    pub const MaskKey = files.frame.MaskKey;
    pub const Opcode = files.frame.Opcode;
    pub const Read = files.frame.Read;
    pub const ReadError = files.frame.ReadError;
    pub const header_len = files.frame.header_len;
    pub const mask = files.frame.mask;
    pub const read_header = files.frame.read_header;
    pub const write_header = files.frame.write_header;
};

/// The fields of the opening handshake (RFC 6455 §4), over the request and the response that
/// h11 reads and writes.
pub const handshake = struct {
    pub const Accept = files.handshake.Accept;
    pub const Key = files.handshake.Key;
    pub const Nonce = files.handshake.Nonce;
    pub const Protocols = files.handshake.Protocols;
    pub const Request = files.handshake.Request;
    pub const RequestError = files.handshake.RequestError;
    pub const ResponseError = files.handshake.ResponseError;
    pub const accept_of = files.handshake.accept_of;
    pub const check_accept = files.handshake.check_accept;
    pub const key_of = files.handshake.key_of;
    pub const names = files.handshake.names;
    pub const protocols = files.handshake.protocols;
    pub const read_request = files.handshake.read_request;
    pub const response_protocol = files.handshake.response_protocol;
    pub const status_of = files.handshake.status_of;
    pub const version = files.handshake.version;
};

/// permessage-deflate (RFC 7692): its offer and its answer in the handshake, the pool of the
/// decoders that compressed messages take, and the encoder that a sender places.
pub const deflate = struct {
    pub const Agreed = files.deflate_offer.Agreed;
    pub const CpuFeatures = files.deflate.CpuFeatures;
    pub const Encoder = files.deflate.Encoder;
    pub const Error = files.deflate.Error;
    pub const Header = files.deflate.Header;
    pub const Pool = files.deflate.Pool;
    pub const PoolOptions = files.deflate.PoolOptions;
    pub const ResponseError = files.deflate_offer.ResponseError;
    pub const Slot = files.deflate.Slot;
    pub const Storage = files.deflate.Storage;
    pub const accept = files.deflate_offer.accept;
    pub const name = files.deflate_offer.name;
    pub const offer = files.deflate_offer.offer;
    pub const read_response = files.deflate_offer.read_response;
    pub const response_len_max = files.deflate_offer.response_len_max;
    pub const write_response = files.deflate_offer.write_response;
};

test "decision 115: the root exports the names code outside the module uses" {
    try core.public_names.expect(@This(), &.{
        "core",  "http",      "constants", "Connection", "Role",    "Kind",
        "Close", "CloseCode", "frame",     "handshake",  "deflate",
    });
}

test "decision 115: a connection's public functions are a program's calls" {
    // Design §8 step 132 adds `receive_into`, `message_len` and `write_data_header`, for a
    // caller that keeps a message's bytes in memory of its own. It adds `Message`,
    // `peek_message` and `take_message`, which read a message of one frame in one call.
    // Design §8 step 142 renames `owes` to `frame_due`, as issue 134 names a check for a frame
    // that waits to go out. The list fails when `owes` comes back.
    try core.public_names.expect(Connection, &.{
        "Options",          "Error",             "Failure",       "Event",
        "Received",         "Message",           "SendError",     "Data",
        "Sent",             "Closed",            "init",          "receive",
        "receive_into",     "message_len",       "peek_message",  "take_message",
        "write_data",       "write_data_header", "write_ping",    "write_pong",
        "write_close",      "frame_due",         "write_pending", "closed",
        "transport_closed",
    });
    try core.public_names.expect(CloseCode, &.{"is_sendable"});
}

test "decision 115: each namespace lists what it exports" {
    try core.public_names.expect(frame, &.{
        "Header", "MaskKey", "Opcode", "Read", "ReadError", "header_len", "mask", "read_header", "write_header",
    });
    try core.public_names.expect(handshake, &.{
        "Accept",        "Key",               "Nonce",        "Protocols", "Request", "RequestError",
        "ResponseError", "accept_of",         "check_accept", "key_of",    "names",   "protocols",
        "read_request",  "response_protocol", "status_of",    "version",
    });
    try core.public_names.expect(deflate, &.{
        "Agreed",      "CpuFeatures",   "Encoder",          "Error",          "Header", "Pool",
        "PoolOptions", "ResponseError", "Slot",             "Storage",        "accept", "name",
        "offer",       "read_response", "response_len_max", "write_response",
    });
}

test "decision 158: a pool takes its options, and its init is a program's call" {
    try core.public_names.expect(deflate.Pool(.{}), &.{ "init", "storage" });
    try core.public_names.expect(deflate.Storage, &.{"free_count"});
}

test {
    // Every file's tests run, whether or not the root exports a name of it.
    std.testing.refAllDecls(files);
    // Every name the root exports resolves, in each namespace it declares.
    _ = core.public_names.reference(@This(), &.{ "core", "http" });
    _ = @import("connection/connection_receive.zig");
    _ = @import("connection/connection_send.zig");
    _ = @import("connection/connection_test.zig");
    _ = @import("connection/connection_close_test.zig");
    _ = @import("connection/connection_deflate_test.zig");
    _ = @import("connection/connection_into_test.zig");
    _ = @import("connection/connection_message_test.zig");
}
