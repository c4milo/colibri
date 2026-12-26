//! colibri's server (decision 100, design §8 steps 17 and 21): HTTP responses behind one set of
//! calls for h11, h2 and h3. An `Engine` holds the connections one thread serves (decision 119):
//! the TCP connections a program accepts, which serve h11 or h2, the version chosen by ALPN over TLS and
//! by a connection's first bytes in cleartext (decision 117), and the QUIC connections behind one
//! UDP socket, which serve h3 (decision 103).
//!
//! A program makes one `Config` and one `Engine` for each thread that serves, in storage it
//! owns. It calls `accept` for each TCP socket its listener accepts, and passes what each socket
//! read, and each datagram its UDP socket read, to `receive`. `receive` returns at most one event:
//! a request's head, bytes of its content, its trailer section, its ending, or one of the
//! engine's own events, which `event.zig` lists. The program answers each request by its id with `respond`, `write_body` and `write_trailers`, and
//! sends what `send_stream` and `send_datagram` write. colibri makes no system call and reads no
//! clock: time is a value the caller passes.
//!
//! The engine runs each TLS handshake itself, so a program that uses this module links chapulin,
//! one that serves cleartext alone too. A program that wants no chapulin uses `h11` or `h2`
//! directly.
//!
//! When `Config` names content codings and an `EncoderPool`, a final response the caller marks
//! `codable` goes out coded in the coding its request's Accept-Encoding accepts (decision 101).
//! The pool is storage the caller places, and connections share it.
const std = @import("std");
const http = @import("http");
const h11 = @import("h11");
const quic = @import("quic");

/// The module's named limits and sizes (decision 35). It is the one file the root exports whole:
/// every other name below is a type a program names (design §8 step 17f).
pub const constants = @import("constants.zig");

/// Every file a name below comes from. None of these is exported: the names below are.
const files = struct {
    pub const event = @import("event.zig");
    pub const quic_connection = @import("quic/quic_connection.zig");
    pub const engine = @import("engine/engine.zig");
    pub const connection_errors = @import("connection/connection_errors.zig");
    pub const alt_svc = @import("alt_svc.zig");
    pub const coding_pool = @import("coding/coding_pool.zig");
    pub const deadline = @import("deadline.zig");
    pub const close_reason = @import("close_reason.zig");
    pub const protocols = @import("protocols.zig");
    pub const limits = @import("limits.zig");
    pub const path_parameters = @import("path_parameters.zig");
    pub const router = @import("router/router.zig");
    pub const router_pool = @import("router/router_pool.zig");
    pub const middleware = @import("middleware.zig");
    pub const response = @import("response/response.zig");
    pub const request_context = @import("request_context.zig");
    pub const request_body_stream = @import("request_body_stream.zig");
    pub const form_file = @import("form_file.zig");
    pub const trace = @import("trace.zig");
};

/// What a program configures a server with, once: the engine copies it at `init` (decisions 119
/// and 158).
pub const Config = files.engine.Config;
pub const Protocols = files.protocols.Protocols;
pub const Limits = files.limits.Limits;
pub const Timeout = files.deadline.Timeout;
pub const Timeouts = files.deadline.Timeouts;
pub const CloseReason = files.close_reason.CloseReason;
pub const Limit = files.close_reason.Limit;
pub const Engine = files.engine.Engine;
pub const Capacity = files.engine.Capacity;
/// The instant `Engine.init` takes, as two readings of it: the Unix seconds and the program's
/// monotonic nanoseconds (decision 158 ruling 2 as amended).
pub const Timestamp = files.engine.Timestamp;
/// What `Engine.receive` takes: `.none`, the `StreamBytes` a program's TCP socket read, or a
/// `Datagram` its UDP socket read.
pub const Input = files.engine.Input;
pub const Datagram = files.engine.Datagram;
pub const StreamBytes = files.engine.StreamBytes;
pub const LogProvider = files.engine.LogProvider;
/// RFC 9959's Careful Resume (decision 149): where `Config.resumes` keeps the saved sets, a set,
/// and the bounds of `Config.resume_bounds`, which the client names the same.
pub const ResumeProvider = quic.ResumeProvider;
pub const ResumeState = quic.ResumeState;
pub const ResumeBounds = quic.ResumeBounds;
/// A datagram `Engine.send_datagram` wrote, with its ECN codepoint and the address it goes to.
pub const Sent = files.quic_connection.Sent;
/// An address and port as the program names a peer (decision 72): `Address.init(octets, port)`.
pub const Address = quic.PeerAddress;
/// The ECN field of a datagram's IP header, by RFC 9000 §13.4's names, which a program reads and
/// sets when `Config.ecn` is set (decision 68).
pub const Ecn = quic.Ecn;
pub const StartError = files.connection_errors.StartError;
pub const SendError = files.connection_errors.SendError;
pub const Header = files.event.Header;
pub const RequestHandle = files.event.RequestHandle;
pub const RequestId = files.event.RequestId;
pub const ConnectionHandle = files.event.ConnectionHandle;
pub const Version = files.event.Version;
pub const Headers = files.event.Headers;
pub const Event = files.event.Event;
pub const Request = files.event.Request;
pub const RequestBody = files.event.RequestBody;
pub const Trailers = files.event.Trailers;
pub const CancelReason = files.event.CancelReason;
pub const Finished = files.event.Finished;
pub const Result = files.event.Result;
pub const Writable = files.event.Writable;
pub const Timer = files.event.Timer;
pub const Wake = files.event.Wake;
pub const Ended = files.event.Ended;
pub const ResponseHeader = files.event.ResponseHeader;
pub const ResponseBody = files.event.ResponseBody;
/// The response a route writes: a status, headers, and a body through a `std.Io.Writer`
/// (decision 127). A function route and each callback of a stream route write one.
pub const Response = files.response.Response;
/// The request's own object, which each router callback takes after the program's context
/// (decision 163).
pub const RequestContext = files.request_context.RequestContext;
/// The stream of a request's body, which a stream route's `on_data` reads (decision 163 ruling 6).
pub const RequestBodyStream = files.request_body_stream.RequestBodyStream;
/// The piece of a form's file part that a stream route's `on_file` gets (decision 180).
pub const FormFile = files.form_file.FormFile;
/// What the function `trace` of a route table gives: the tracer of the requests' spans, and the
/// instant (decision 203).
pub const Trace = files.trace.Trace;
pub const ReceiveResult = files.event.ReceiveResult;
pub const Alternative = files.alt_svc.Alternative;
/// A response's status code, which `ResponseHeader.status` and `Response.status` take (decision
/// 158 ruling 5).
pub const Status = http.Status;
/// The content codings a server applies (decision 101).
pub const Coding = http.content_coding.Coding;
/// The pool of encoders the connections code responses with, which the caller places:
/// `EncoderPool(.{})`, or one of other `EncoderPoolOptions`. The caller calls its `init` once, and a
/// configuration holds it as `Encoders`, from `encoders()`.
pub const EncoderPool = files.coding_pool.EncoderPool;
pub const EncoderPoolOptions = files.coding_pool.EncoderPoolOptions;
pub const Encoders = files.coding_pool.Encoders;
/// The pool of decoders h11 removes the `gzip` and `deflate` transfer codings of a request with
/// (decision 91), which the caller places: `DecoderPool(.{ .count = count })` for `count` decoders,
/// or `DecoderPool(.{})`. The caller calls its `init` once, and a configuration holds it as
/// `Decoders`, from `storage()`.
pub const DecoderPool = h11.coding.Pool;
pub const DecoderPoolOptions = h11.coding.PoolOptions;
pub const Decoders = h11.coding.Storage;
/// The CPU features each codec of a configuration's pools runs on, which `Config.cpu_features`
/// states (decision 169): `CpuFeatures.detect()` asks the CPU, as colibri never does itself.
pub const CpuFeatures = files.coding_pool.CpuFeatures;
/// The parameters of a path that a route table matched, which the program places and reads with
/// `get` (decision 122).
pub const PathParameters = files.path_parameters.PathParameters;

/// What a router's `handle` did with an event: it took it, or hands it back (decision 127).
pub const Handled = files.router_pool.Handled;

/// A router: a route table the compiler builds, which calls the program's functions in `handle`,
/// and whose `match` names the route of a method and a path (decisions 122, 127 and 158). A type
/// function named after its file is exported under its own name.
pub const Router = files.router.Router;
/// The sizes of a `Router`: its requests at once, and the memory of each (decision 158 ruling 4).
pub const RouterOptions = files.router.Options;

/// What a router's middleware returns (decision 127 ruling 5).
pub const middleware = struct {
    pub const Next = files.middleware.Next;
};

test "design §8 step 17f: the root exports its constants and the types a program names" {
    // Design §8 step 21a adds `Protocols` and `Limits` (decision 117), 21b.2 `ConnectionHandle`,
    // `Writable` and `Ended`, and 21b.3 `Capacity`, `Input` and `Datagram`. 21b.7 gives the name
    // `Config` to the type `EndpointConfig` named, which `QuicConfig` folded into in 21b.3, and
    // takes a TCP connection's own configuration out of the root (decision 119). 21d takes out
    // `Connection` and `QuicConnection`, which the engine holds, and `Error` and `Protocol`,
    // which only their calls return (decision 121). 21e adds `PathParameters` and `router`
    // (decision 122). 23.2 renames `StreamOctets`, `Field`, `Id`, `Fields`, `Body`, `Content` and
    // `Received` to `StreamBytes`, `Header`, `RequestId`, `Headers`, `RequestBody`,
    // `ResponseBody` and `ReceiveResult` (decision 126). 23.3 renames `Versions`, `Deadline` and
    // `Deadlines` to `Protocols`, `Timeout` and `Timeouts`, and 23.6 takes out `Security`. 23.7 puts
    // `Finished` and `Result` in place of `Done` and `Cancelled`. 25.2 adds `ResponseWriter`, 25.3 `Handled`, and 25.5 `middleware`. 35d adds `ResumeProvider`, `ResumeState` and `ResumeBounds`. 45g puts
    // `Engine` in place of `Endpoint` and `EndpointOf`, the options of each pool in place of each
    // `Default*` name, and `Router` and `RouterOptions` in place of `router` (decision 158). 45h
    // adds `Instant`, and 45i `Status`. v0.16.0 renames `Instant` to `Timestamp`
    // (https://github.com/c4milo/colibri/issues/131). 50c adds `RequestContext` (decision 163),
    // and 50d renames `Response` to `ResponseHeader` and `ResponseWriter` to `Response` (decision
    // 163 ruling 7). 50f adds `RequestBodyStream` (decision 163 ruling 6), and 85 `FormFile`
    // (decision 180). 125 adds `Timer` (decision 192), and 144 `Wake` and
    // `RequestHandle` (decision 199). 148 adds `Trace` (decision 203).
    const public_names = @import("core").public_names;
    try public_names.expect(@This(), &.{
        "constants",          "Config",           "Protocols",          "Limits",         "Timeout",
        "Timeouts",           "CloseReason",      "Limit",              "Engine",         "Capacity",
        "Timestamp",          "Input",            "Datagram",           "StreamBytes",    "LogProvider",
        "ResumeProvider",     "ResumeState",      "ResumeBounds",       "Sent",           "Address",
        "Ecn",                "StartError",       "SendError",          "Header",         "RequestHandle",
        "RequestId",          "ConnectionHandle", "Version",            "Headers",        "Event",
        "Request",            "RequestBody",      "Trailers",           "CancelReason",   "Finished",
        "Result",             "Writable",         "Timer",              "Wake",           "Ended",
        "ResponseHeader",     "ResponseBody",     "Response",           "RequestContext", "RequestBodyStream",
        "FormFile",           "Trace",            "ReceiveResult",      "Alternative",    "Status",
        "Coding",             "EncoderPool",      "EncoderPoolOptions", "Encoders",       "DecoderPool",
        "DecoderPoolOptions", "Decoders",         "CpuFeatures",        "PathParameters", "Handled",
        "Router",             "RouterOptions",    "middleware",
    });
}

test "decision 121: StartError names what Engine.init returns, and no other error" {
    // A switch names each member of the set once. A member added to a set, or taken out of it,
    // stops the test from compiling. The engine changes chapulin's refusal of a TCP connection's
    // session into a null `accept`, so `init` never returns `TlsRefused`.
    const names = struct {
        fn of(comptime Set: type, failure: Set) []const u8 {
            return switch (failure) {
                error.TimeoutInvalid => "TimeoutInvalid",
                error.NoVersion => "NoVersion",
                error.IdentityRefused => "IdentityRefused",
                error.TooManyCertificates => "TooManyCertificates",
                error.TooManySuites => "TooManySuites",
                error.SuitesUnavailable => "SuitesUnavailable",
                error.IdentityRepeated => "IdentityRepeated",
                error.IdentityUnfilled => "IdentityUnfilled",
                error.IdentityUnavailable => "IdentityUnavailable",
            };
        }
    };
    const Returned = @typeInfo(@typeInfo(@TypeOf(Engine(.{}).init)).@"fn".return_type.?).error_union.error_set;
    inline for (.{ StartError, Returned }) |Set| {
        inline for (@typeInfo(Set).error_set.?) |member| {
            try std.testing.expectEqualStrings(member.name, names.of(Set, @field(Set, member.name)));
        }
    }
}

test {
    // Every file's tests run, whether or not the root exports a name of it.
    std.testing.refAllDecls(files);
    // Every name the root exports resolves.
    _ = @import("core").public_names.reference(@This(), &.{});
    // The TCP connection each slot of the engine holds. The root exports no name of it, and its
    // own test block runs its test files.
    _ = @import("connection/connection.zig");
    _ = @import("connection/tls_session.zig");
    _ = @import("protocols.zig");
    _ = @import("reason.zig");
    _ = @import("expect.zig");
    _ = @import("done.zig");
    _ = @import("rate.zig");
    _ = @import("quic/quic_response.zig");
    _ = @import("quic/quic_request.zig");
    _ = @import("quic/quic_connection_test.zig");
    _ = @import("quic/quic_connection_flow_test.zig");
    _ = @import("quic/quic_connection_limit_test.zig");
    _ = @import("quic/quic_deadline_test.zig");
    _ = @import("quic/quic_deadline_credit_test.zig");
    _ = @import("quic/quic_body_test.zig");
    _ = @import("quic/quic_sends_test.zig");
    _ = @import("quic/quic_settle_test.zig");
    _ = @import("quic/quic_drain_test.zig");
    _ = @import("quic/quic_coding_test.zig");
    _ = @import("quic/quic_continue_test.zig");
    _ = @import("quic/quic_head_test.zig");
    _ = @import("engine/engine_stateless.zig");
    _ = @import("engine/engine_slots.zig");
    _ = @import("engine/engine_routes.zig");
    _ = @import("engine/engine_routes_test.zig");
    _ = @import("engine/engine_ready.zig");
    _ = @import("engine/engine_deadline_heap.zig");
    _ = @import("engine/engine_requests.zig");
    _ = @import("engine/engine_test.zig");
    _ = @import("engine/engine_state_test.zig");
    _ = @import("engine/engine_congestion_test.zig");
    _ = @import("engine/engine_resume_test.zig");
    _ = @import("engine/engine_config.zig");
    _ = @import("engine/engine_writable_test.zig");
    _ = @import("engine/engine_tcp_test.zig");
    _ = @import("engine/engine_tls_sessions.zig");
    _ = @import("engine/engine_tls_buffer_test.zig");
    _ = @import("engine/engine_staged_close_test.zig");
    _ = @import("engine/engine_tcp_send_test.zig");
    _ = @import("engine/engine_tcp_output_test.zig");
    _ = @import("engine/engine_place_test.zig");
    _ = @import("engine/engine_tunnel_test.zig");
    _ = @import("engine/engine_tcp_output_tls_test.zig");
    _ = @import("engine/engine_tcp_writable_test.zig");
    _ = @import("engine/engine_timer_test.zig");
    _ = @import("engine/engine_wake_test.zig");
    _ = @import("engine/engine_client_address_test.zig");
    _ = @import("engine/engine_empty_poll_test.zig");
    _ = @import("quic/quic_connection_h3_space.zig");
    _ = @import("coding/coding_ring.zig");
    _ = @import("coding/coding_rules.zig");
    _ = @import("coding/coding_fields.zig");
    _ = @import("coding/coding_response.zig");
    _ = @import("router/router_table.zig");
    _ = @import("router/router_test.zig");
    _ = @import("router/router_parameter_test.zig");
    _ = @import("router/router_fuzz_test.zig");
    // The route checks of `build/router_check.zig` compile `router_match.zig` without the route
    // tables that this test embeds, so the server's root names it.
    _ = @import("router/router_radix_test.zig");
    _ = @import("router/router_refusal_test.zig");
    _ = @import("router/router_slash_test.zig");
    _ = @import("response/response_internal.zig");
    // `zig build router-hidden-check` runs `router/router_hidden_test.zig` and
    // `router/router_quota_test.zig`, each in a binary of its own, because each compile takes
    // about a minute (the owner's rulings of 2026-10-14).
}
