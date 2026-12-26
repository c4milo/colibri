//! `colibri.TraceExporter`: it sends the spans of a program to an OpenTelemetry collector on the
//! same host (decision 203, design §8 step 148): OTLP, as protobuf over HTTP/1.1
//! (https://opentelemetry.io/docs/specs/otlp/#otlphttp).
//!
//! It holds the tracer that the program's spans go into, and a client. The program calls `poll` in
//! each round of its loop. By default the client is `.hosted`, and the program's loop drives `http` as
//! it drives any hosted client. With `.reactor = .attached` it runs on the program's Rotor reactor
//! (decision 205), and `poll` is all that the program calls. So the program needs no thread and no
//! second loop.
//!
//! A collector that is away stops nothing. A request that failed goes out again a few times, and
//! then its spans are lost. The spans are lost too when the ring is full. `poll` tells the
//! program both, and the program writes its log.
const std = @import("std");
const assert = std.debug.assert;
const trace = @import("stdx").trace;
const client = @import("client");
const constants = @import("constants.zig");
const host = @import("host.zig");
const client_module = @import("client.zig");
const rotor_host_attached = @import("rotor_host_attached.zig");
const TraceCollector = @import("trace_collector.zig").TraceCollector;

/// The path that takes spans (OTLP, "OTLP/HTTP Request").
const path = "/v1/traces";
const content_type: client.Header = .{ .name = "content-type", .value = "application/x-protobuf" };
/// RFC 6585 §4: 429, which RFC 9110 does not define.
const too_many_requests: client.Status = @enumFromInt(too_many_requests_code);
const too_many_requests_code = 429;

/// What an exporter holds, fixed at build time, and who runs its client's reactor (decision 207).
pub const TraceExporterOptions = struct {
    /// The spans that ended and wait: a power of two.
    ring_bytes: usize = constants.limits.trace_ring_bytes_default,
    /// The body of one request.
    batch_bytes: usize = constants.limits.trace_batch_bytes_default,
    /// Who drives the client that sends them: `.hosted` or `.attached` (decision 205).
    reactor: host.ReactorKind = .hosted,
};

/// What an exporter starts from.
pub const TraceExporterConfig = struct {
    collector: TraceCollector,
    /// The name of the service in each trace: OpenTelemetry's `service.name`.
    service: []const u8,
    /// Bytes of the system's random source, which the tracer makes its IDs from. Two processes
    /// with the same bytes make the same IDs.
    random: *const [trace.constants.random_len]u8,
    cpu_features: client.CpuFeatures,
    /// Two readings of the instant of `init`: the loop's clock, and the nanoseconds since
    /// 1970-01-01T00:00:00Z.
    now_ns: u64,
    unix_ns: u64,
};

/// What an `.attached` exporter starts from: `TraceExporterConfig`, with the place on the reactor, whose
/// clock gives the instant. A program writes it as a literal, so it has no public name (decision 156
/// ruling 2).
const AttachedConfig = struct {
    /// The program's reactor, which ticked once, and the scheduling group of the client's turns. The
    /// reactor holds `Client.operations_max` operations for the exporter.
    loop: *rotor_host_attached.SharedLoop,
    group: rotor_host_attached.SchedulingGroup,
    collector: TraceCollector,
    service: []const u8,
    random: *const [trace.constants.random_len]u8,
    cpu_features: client.CpuFeatures,
    /// The nanoseconds since 1970-01-01T00:00:00Z at the reactor's instant.
    unix_ns: u64,
};

/// What `poll` tells the program, for its log.
pub const TraceExporterEvent = union(enum) {
    /// The collector does not take the spans, which are lost from now on.
    failed: Failure,
    /// The collector takes the spans again.
    recovered,
    /// So many spans more had no place in the ring, and are lost.
    dropped: u64,

    pub const Failure = enum {
        /// No connection, or no answer in time.
        no_answer,
        /// The collector asked for the same spans later, each time.
        busy,
        /// The collector refused the spans, such as with 400.
        refused,
    };
};

/// Its memory is large, and it does not move.
pub fn TraceExporter(comptime options: TraceExporterOptions) type {
    comptime host.refuse(options.reactor, .private, "colibri: a TraceExporter has no loop of its own; its reactor is .hosted or .attached (decision 205)");
    comptime assert(options.batch_bytes >= trace.constants.batch_len_min and options.batch_bytes > constants.limits.trace_resource_bytes_max);
    return struct {
        const Self = @This();

        /// The type of `http`. The program's loop drives a `.hosted` one.
        pub const Client = client_module.Client(.{ .quic = false, .requests = 1, .connection_requests = 1, .reactor = options.reactor });
        const is_attached = options.reactor == .attached;
        const Config = config_type(options.reactor);
        pub const InitError = Client.InitError || error{ServiceTooLong};

        /// The tracer of the program's spans. `server.Trace` and `client.RequestSpan` take it.
        tracer: trace.Tracer,
        http: Client,
        address: client.Address,
        /// The request that is out, and when the exporter gives it up.
        sent: ?struct { id: client.RequestId, deadline_ns: u64 },
        has_finished: bool,
        /// The client reads and writes both until the request finished.
        request: client.Request,
        response: client.Response,
        /// How many times the request went out, or 0 when `body` holds no spans.
        attempts: u32,
        /// When the next look for spans is.
        next_ns: u64,
        /// Why the last request failed, or null. `is_reported` is whether the program knows.
        failure: ?TraceExporterEvent.Failure,
        is_reported: bool,
        /// A request ended since the last look at the spans that had no place, and those that
        /// the program knows of.
        has_settled: bool,
        dropped: u64,
        resource_len: usize,
        resource: [constants.limits.trace_resource_bytes_max]u8,
        body: [options.batch_bytes]u8,
        answer: [constants.limits.trace_answer_bytes_max]u8,
        ring: [options.ring_bytes]u8 align(trace.constants.record_align),

        /// Starts the tracer and the client. The program then gives a `.hosted` client to its loop. It
        /// keeps the exporter in place, and the text of `config.collector` too.
        pub fn init(self: *Self, config: *const Config) InitError!void {
            const resource = trace.encode_resource(&self.resource, .{ .@"service.name" = config.service }) catch return error.ServiceTooLong;
            self.resource_len = resource.len;
            self.address = config.collector.address;
            self.sent = null;
            self.has_finished = false;
            self.attempts = 0;
            const now_ns = started_ns(config);
            self.next_ns = now_ns;
            self.failure = null;
            self.is_reported = false;
            self.has_settled = false;
            self.dropped = 0;
            self.tracer.init(&self.ring, config.random, &.{ .unix_offset = unix_offset(now_ns, config.unix_ns) });
            return start_client(self, config);
        }

        /// Ends a request that has its answer, and sends the spans that ended since the last one.
        /// The loop calls it in each round, with its clock and the time since 1970, both in
        /// nanoseconds. The clock of an `.attached` exporter is its reactor's. The two clocks drift
        /// apart, so each call corrects the times of the spans that end after it. It only hands a request to `http`, so the loop turns a `.hosted` one
        /// after it and before it waits. The program calls it again, at the latest, as `wait` says.
        pub fn poll(self: *Self, now_ns: u64, unix_ns: u64) ?TraceExporterEvent {
            self.tracer.set_unix_offset(unix_offset(now_ns, unix_ns));
            end_request(self, now_ns);
            if (self.sent == null and now_ns >= self.next_ns) next_request(self, now_ns);
            return next_event(self);
        }

        /// When the program calls `poll` again at the latest.
        pub fn wait(self: *const Self) host.Wait {
            const sent = self.sent orelse return .{ .at_ns = self.next_ns };
            return if (self.has_finished) .now else .{ .at_ns = sent.deadline_ns };
        }

        /// Sends no more spans: those that wait are lost. The loop runs until `http` has
        /// stopped, and the program then calls `http.deinit`. It calls `poll` no more.
        pub fn stop(self: *Self, now_ns: u64) void {
            if (self.sent) |sent| {
                if (!self.has_finished) cancel(self, sent.id, now_ns);
                self.sent = null;
            }
            self.http.shutdown();
        }

        /// The client calls it when the request has its answer, or never gets one.
        pub fn on_finished(self: *Self, _: *Client, _: client.Finished) void {
            self.has_finished = true;
        }
    };
}

fn config_type(comptime kind: host.ReactorKind) type {
    return if (kind == .attached) AttachedConfig else TraceExporterConfig;
}

/// The instant of `init`, for a `config` of either kind.
fn started_ns(config: anytype) u64 {
    return if (@TypeOf(config) == *const TraceExporterConfig) config.now_ns else config.loop.now_ns();
}

/// A collector that reads nothing holds the last bytes of a request that the exporter gave up. The
/// client then closes the connection, so the next request gets a new one (decision 206).
const timeouts: client.Timeouts = .{ .read_ns = constants.limits.trace_timeout_ns };

/// Starts the client of `exporter`, a pointer to a `TraceExporter`.
fn start_client(exporter: anytype, config: anytype) @TypeOf(exporter.*).Client.InitError!void {
    const destination: client.Destination = .{ .addresses = (&exporter.address)[0..1], .port = config.collector.port };
    const pool: client.Config = .{ .authority = config.collector.authority, .protocols = .{ .h2 = false, .h3 = false }, .cpu_features = config.cpu_features, .timeouts = timeouts };
    // In cleartext no certificate has dates to judge, so each client starts at second 0.
    if (@TypeOf(exporter.*).is_attached) {
        return exporter.http.init(&.{ .loop = config.loop, .group = config.group, .destination = destination, .pool = pool, .unix_seconds = 0 }, exporter);
    }
    return exporter.http.init(&.{ .destination = destination, .pool = pool, .now = .{ .unix_seconds = 0, .monotonic_ns = config.now_ns } }, exporter);
}

// The steps of `poll`. `exporter` is a pointer to a `TraceExporter`.

fn end_request(exporter: anytype, now_ns: u64) void {
    const sent = exporter.sent orelse return;
    if (!exporter.has_finished) {
        if (now_ns < sent.deadline_ns) return;
        cancel(exporter, sent.id, now_ns);
    }
    exporter.sent = null;
    settle(exporter, outcome(exporter), now_ns);
}

/// The client's own instant can be later than that of the loop's round (decision 159,
/// rule 6).
fn cancel(exporter: anytype, id: client.RequestId, now_ns: u64) void {
    if (@TypeOf(exporter.*).is_attached) return exporter.http.cancel(id);
    exporter.http.cancel(id, @max(now_ns, exporter.http.latest_ns));
}

fn next_request(exporter: anytype, now_ns: u64) void {
    exporter.next_ns = now_ns + constants.limits.trace_interval_ns;
    if (exporter.attempts == 0 and !take_spans(exporter, now_ns)) return;
    send(exporter, now_ns);
}

/// Makes a request of the spans that ended, and returns whether there are any.
fn take_spans(exporter: anytype, now_ns: u64) bool {
    var batch: trace.Batch = undefined;
    batch.init(&exporter.body, exporter.resource[0..exporter.resource_len]) catch unreachable;
    // More spans than one request holds: the next one follows as soon as this one ended.
    if (batch.take(&exporter.tracer) == .full) exporter.next_ns = now_ns;
    const body = batch.finish() orelse return false;
    exporter.request = .{ .method = "POST", .path = path, .headers = &.{content_type}, .body = body };
    return true;
}

fn send(exporter: anytype, now_ns: u64) void {
    assert(exporter.sent == null and exporter.attempts < constants.limits.trace_attempts_max);
    exporter.attempts += 1;
    exporter.has_finished = false;
    exporter.response = .{ .body = &exporter.answer };
    const id = exporter.http.request(&exporter.request, &exporter.response) catch return settle(exporter, .no_answer, now_ns);
    exporter.sent = .{ .id = id, .deadline_ns = now_ns + constants.limits.trace_timeout_ns };
}

/// Why the collector did not take the spans, or null when it did.
fn outcome(exporter: anytype) ?TraceExporterEvent.Failure {
    if (!exporter.has_finished) return .no_answer;
    switch (exporter.response.result) {
        // A long answer says no more than its status does.
        .response, .too_large => {},
        else => return .no_answer,
    }
    const status = exporter.response.status;
    if (status.class() == .successful) return null;
    return switch (status) {
        // OTLP, "Retryable Response Codes": these ask for the same request again.
        too_many_requests, .bad_gateway, .service_unavailable, .gateway_timeout => .busy,
        else => .refused,
    };
}

/// Ends an attempt. A request that can pass later goes out again after the interval.
fn settle(exporter: anytype, failure: ?TraceExporterEvent.Failure, now_ns: u64) void {
    const can_pass = failure != null and failure.? != .refused;
    if (can_pass and exporter.attempts < constants.limits.trace_attempts_max) {
        exporter.next_ns = now_ns + constants.limits.trace_interval_ns;
        return;
    }
    exporter.attempts = 0;
    exporter.failure = failure;
    exporter.has_settled = true;
}

/// The next thing that the program does not know. The spans with no place are told once
/// for each request, so a ring that stays full does not fill the program's log.
fn next_event(exporter: anytype) ?TraceExporterEvent {
    if (!exporter.has_settled) return null;
    if (exporter.is_reported != (exporter.failure != null)) {
        exporter.is_reported = exporter.failure != null;
        return if (exporter.failure) |failure| .{ .failed = failure } else .recovered;
    }
    exporter.has_settled = false;
    const dropped = exporter.tracer.dropped_spans();
    if (dropped == exporter.dropped) return null;
    defer exporter.dropped = dropped;
    return .{ .dropped = dropped - exporter.dropped };
}

/// What the tracer adds to an instant of the loop's clock to make it one since 1970.
fn unix_offset(now_ns: u64, unix_ns: u64) i64 {
    return @bitCast(unix_ns -% now_ns);
}

test "decision 115: a trace exporter's calls" {
    const public_names = @import("core").public_names;
    try public_names.expect(TraceExporter(.{}), &.{ "Client", "InitError", "init", "poll", "wait", "stop", "on_finished" });
}

test {
    _ = @import("trace_exporter_test.zig");
    if (host.rotor_present) _ = @import("rotor_host_attached_traces_test.zig");
}
