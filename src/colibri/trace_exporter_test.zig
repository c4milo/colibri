//! The tests of the trace exporter (decision 203, design §8 step 148) over a fake host, which is
//! the collector too: it reads the bytes of each request, and answers with the status that the
//! test chose. The tests open no socket.
const std = @import("std");
const trace = @import("stdx").trace;
const constants = @import("constants.zig");
const host = @import("host.zig");
const exporter_module = @import("trace_exporter.zig");
const TraceCollector = @import("trace_collector.zig").TraceCollector;

const testing = std.testing;
const TraceExporterEvent = exporter_module.TraceExporterEvent;

/// A small ring and a small batch, so that a test can fill each one.
const ring_bytes = 16_384;
const batch_bytes = 4096;
const Exporter = exporter_module.TraceExporter(.{ .ring_bytes = ring_bytes, .batch_bytes = batch_bytes });
const Work = trace.Span(.{ .scope = .{ .name = "test" }, .name = "work" });

const operations_len = 16;
const turns_max = 32;
const captured_max = 65_536;
/// Any byte: the tracer makes its IDs from a run of it.
const random_byte = 7;
const decimal = 10;
/// The first look sends a request, and the second one reads how it ended.
const looks = 2;
const started_ns: u64 = 5_000_000_000;
/// The nanoseconds since 1970 at `started_ns`.
const started_unix_ns: u64 = 1_798_125_600_000_000_000;
const interval_ns = constants.limits.trace_interval_ns;

/// The collector, and the host of the exporter's client.
const Collector = struct {
    exporter: Exporter = undefined,
    now_ns: u64 = started_ns,
    /// What the clock of the host's date gained on the loop's clock since the start.
    gained_ns: u64 = 0,
    /// The answer to each request, or null for a collector that says nothing.
    answer: ?[]const u8 = ok,
    refuses_connection: bool = false,
    /// Whether it leaves each send in flight, as a collector that reads nothing does once the
    /// sockets are full.
    reads_nothing: bool = false,
    stuck_send: ?host.OperationId = null,
    requests: u32 = 0,
    connections: u32 = 0,
    captured: [captured_max]u8 = undefined,
    captured_len: usize = 0,
    /// Where the request that arrives now starts in `captured`, and whether an answer waits for a
    /// receive.
    request_start: usize = 0,
    has_answer: bool = false,
    receive: ?host.Operation = null,

    const ok = "HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 2\r\n\r\n{}";

    fn start(collector: *Collector) !void {
        collector.* = .{};
        try collector.exporter.init(&.{
            .collector = try .parse("http://127.0.0.1:4318"),
            .service = "orders",
            .random = &@splat(random_byte),
            .cpu_features = .none(),
            .now_ns = started_ns,
            .unix_ns = started_unix_ns,
        });
    }

    fn add_span(collector: *Collector) void {
        var span: Work = .start(&collector.exporter.tracer, null, collector.now_ns);
        span.end(&.{ .time = collector.now_ns }, .{});
    }

    /// One look of the exporter, and the turns of its client until it has no work.
    fn poll(collector: *Collector) !?TraceExporterEvent {
        const event = collector.exporter.poll(collector.now_ns, started_unix_ns + collector.gained_ns + (collector.now_ns - started_ns));
        try collector.settle();
        return event;
    }

    fn settle(collector: *Collector) !void {
        var operations: [operations_len]host.Operation = undefined;
        for (0..turns_max) |_| {
            const turned = collector.exporter.http.turn(collector.now_ns, &operations);
            for (operations[0..turned.operations]) |operation| collector.perform(operation);
            if (turned.operations == 0 and turned.wait != .now) return;
        }
        return error.TurnsExhausted;
    }

    fn perform(collector: *Collector, operation: host.Operation) void {
        switch (operation.kind) {
            .connect => {
                collector.connections += 1;
                collector.complete(operation.id, if (collector.refuses_connection) .{ .failed = .refused } else .connected);
            },
            .receive => {
                collector.receive = operation;
                collector.reply();
            },
            .send => |written| {
                if (collector.reads_nothing) {
                    collector.stuck_send = operation.id;
                    return;
                }
                @memcpy(collector.captured[collector.captured_len..][0..written.bytes.len], written.bytes);
                collector.captured_len += written.bytes.len;
                collector.complete(operation.id, .{ .sent = @intCast(written.bytes.len) });
                collector.read_request();
                collector.reply();
            },
            // The collector reads the end of the bytes, and closes its side too.
            .shutdown_send => {
                collector.complete(operation.id, .shut_down);
                collector.end_receive(.{ .received = 0 });
            },
            .close => {
                collector.end_receive(.canceled);
                if (collector.stuck_send) |id| collector.complete(id, .canceled);
                collector.stuck_send = null;
                collector.complete(operation.id, .closed);
            },
            // The one cancel is of a connect, which this host has completed.
            .cancel => {},
            .accept, .receive_datagram, .send_datagram => unreachable,
        }
    }

    /// Counts a request that arrived whole.
    fn read_request(collector: *Collector) void {
        const bytes = collector.captured[collector.request_start..collector.captured_len];
        const head_len = (std.mem.find(u8, bytes, "\r\n\r\n") orelse return) + "\r\n\r\n".len;
        const name = "content-length: ";
        const value_start = std.ascii.findIgnoreCase(bytes[0..head_len], name).? + name.len;
        const value_len = std.mem.findScalar(u8, bytes[value_start..], '\r').?;
        const body_len = std.fmt.parseInt(usize, bytes[value_start..][0..value_len], decimal) catch unreachable;
        if (bytes.len < head_len + body_len) return;
        collector.requests += 1;
        collector.request_start = collector.captured_len;
        collector.has_answer = collector.answer != null;
    }

    /// Answers the request that arrived whole.
    fn reply(collector: *Collector) void {
        if (!collector.has_answer) return;
        const answer = collector.answer orelse return;
        const receive = collector.receive orelse return;
        collector.has_answer = false;
        @memcpy(receive.kind.receive.buffer[0..answer.len], answer);
        collector.end_receive(.{ .received = @intCast(answer.len) });
    }

    fn end_receive(collector: *Collector, result: host.Completion.Result) void {
        const receive = collector.receive orelse return;
        collector.receive = null;
        collector.complete(receive.id, result);
    }

    fn complete(collector: *Collector, id: host.OperationId, result: host.Completion.Result) void {
        collector.exporter.http.complete(&.{ .id = id, .result = result }, collector.now_ns);
    }

    /// Stops the exporter as a program does: its loop drives the client until it has stopped.
    fn stop(collector: *Collector) !void {
        collector.exporter.stop(collector.now_ns);
        for (0..turns_max) |_| {
            try collector.settle();
            if (collector.exporter.http.stopped()) return collector.exporter.http.deinit();
            var operations: [operations_len]host.Operation = undefined;
            collector.now_ns = collector.exporter.http.turn(collector.now_ns, &operations).wait.at_ns;
        }
        return error.TurnsExhausted;
    }

    /// The bytes that came since the last call.
    fn take(collector: *Collector) []const u8 {
        const bytes = collector.captured[0..collector.captured_len];
        collector.captured_len = 0;
        collector.request_start = 0;
        return bytes;
    }
};

threadlocal var test_collector: Collector align(@alignOf(Collector)) = .{};

fn holds(bytes: []const u8, text: []const u8) bool {
    return std.mem.find(u8, bytes, text) != null;
}

test "decision 203: the spans that ended go out as one OTLP request" {
    const collector = &test_collector;
    try collector.start();
    // With no span there is no request, and the exporter looks again after the interval.
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(0, collector.connections);
    try testing.expectEqual(host.Wait{ .at_ns = started_ns + interval_ns }, collector.exporter.wait());
    collector.add_span();
    collector.add_span();
    collector.now_ns += interval_ns - 1;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(0, collector.requests);
    collector.now_ns += 1;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(1, collector.requests);
    try testing.expectEqual(host.Wait.now, collector.exporter.wait());
    const sent = collector.take();
    for ([_][]const u8{ "POST /v1/traces HTTP/1.1\r\n", "127.0.0.1:4318\r\n", "application/x-protobuf\r\n", "service.name", "orders" }) |text| try testing.expect(holds(sent, text));
    try testing.expectEqual(2, std.mem.count(u8, sent, "work"));
    // The time of a span is the time since 1970, as OTLP's fixed64.
    try testing.expect(holds(sent, &std.mem.toBytes(std.mem.nativeToLittle(u64, started_unix_ns))));
    // The answer ends the request, and the next one goes out on the same connection.
    try testing.expectEqual(null, try collector.poll());
    collector.add_span();
    collector.now_ns += interval_ns;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(2, collector.requests);
    try testing.expectEqual(1, collector.connections);
}

test "decision 203: a span has the date of the host, when its two clocks drift apart" {
    const collector = &test_collector;
    try collector.start();
    collector.gained_ns = 1;
    try testing.expectEqual(null, try collector.poll());
    collector.add_span();
    collector.now_ns += interval_ns;
    try testing.expectEqual(null, try collector.poll());
    try testing.expect(holds(collector.take(), &std.mem.toBytes(std.mem.nativeToLittle(u64, started_unix_ns + 1))));
}

test "decision 203: an answer longer than the exporter keeps still says that the spans arrived" {
    const collector = &test_collector;
    try collector.start();
    collector.answer = "HTTP/1.1 200 OK\r\ncontent-length: 1025\r\n\r\n" ++ "{" ** (constants.limits.trace_answer_bytes_max + 1);
    try testing.expectEqual(null, try event_of(collector, constants.limits.trace_attempts_max));
    try testing.expectEqual(constants.limits.trace_attempts_max, collector.requests);
}

test "decision 203: more spans than one request holds go out one request after another" {
    const collector = &test_collector;
    try collector.start();
    for (0..120) |_| collector.add_span();
    var spans: usize = 0;
    for (0..turns_max) |_| {
        // The clock stands still: a full batch asks for the next one at once.
        try testing.expectEqual(null, try collector.poll());
        spans += std.mem.count(u8, collector.take(), "work");
    }
    try testing.expectEqual(120, spans);
    try testing.expect(collector.requests > 1);
}

test "decision 203: a busy collector gets the same request again, and the program learns nothing" {
    const collector = &test_collector;
    try collector.start();
    collector.answer = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n";
    collector.add_span();
    try testing.expectEqual(null, try collector.poll());
    const first = try testing.allocator.dupe(u8, collector.take());
    defer testing.allocator.free(first);
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(1, collector.requests);
    collector.answer = Collector.ok;
    collector.now_ns += interval_ns;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqualStrings(first, collector.take());
    try testing.expectEqual(null, try collector.poll());
    collector.now_ns += interval_ns;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(2, collector.requests);
}

/// What `poll` gives in `rounds` calls, an interval apart, each of which has a new span.
fn event_of(collector: *Collector, rounds: usize) !?TraceExporterEvent {
    var found: ?TraceExporterEvent = null;
    for (0..rounds) |_| {
        collector.add_span();
        for (0..looks) |_| {
            const event = try collector.poll() orelse continue;
            try testing.expectEqual(null, found);
            found = event;
        }
        collector.now_ns += interval_ns;
    }
    return found;
}

test "decision 203: the program receives once that the collector is away, and once that it is back" {
    const collector = &test_collector;
    try collector.start();
    collector.refuses_connection = true;
    const attempts = constants.limits.trace_attempts_max;
    try testing.expectEqual(null, try event_of(collector, attempts - 1));
    try testing.expectEqual(TraceExporterEvent{ .failed = .no_answer }, (try event_of(collector, 1)).?);
    try testing.expectEqual(attempts, collector.connections);
    try testing.expectEqual(null, try event_of(collector, attempts * 2));
    collector.refuses_connection = false;
    try testing.expectEqual(.recovered, (try event_of(collector, attempts * 2)).?);
    try testing.expectEqual(null, try event_of(collector, attempts));
}

test "decision 203: a request that the collector refuses does not go again" {
    const collector = &test_collector;
    try collector.start();
    collector.answer = "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n";
    collector.add_span();
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(TraceExporterEvent{ .failed = .refused }, (try collector.poll()).?);
    collector.now_ns += interval_ns;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(1, collector.requests);
}

test "decision 203: a collector that says nothing loses the request at its deadline" {
    const collector = &test_collector;
    try collector.start();
    collector.answer = null;
    collector.add_span();
    try testing.expectEqual(null, try collector.poll());
    const deadline_ns = started_ns + constants.limits.trace_timeout_ns;
    try testing.expectEqual(host.Wait{ .at_ns = deadline_ns }, collector.exporter.wait());
    collector.now_ns = deadline_ns - 1;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(1, collector.requests);
    collector.now_ns = deadline_ns;
    try testing.expectEqual(null, try collector.poll());
    _ = collector.take();
    collector.answer = Collector.ok;
    collector.now_ns += interval_ns;
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(2, collector.requests);
}

test "decision 206: a collector that reads nothing holds up one connection, and not the next one" {
    const collector = &test_collector;
    try collector.start();
    collector.reads_nothing = true;
    collector.add_span();
    try testing.expectEqual(null, try collector.poll());
    try testing.expect(collector.stuck_send != null);
    collector.now_ns += constants.limits.trace_timeout_ns;
    try testing.expectEqual(null, try collector.poll());
    collector.reads_nothing = false;
    // The connection ends by then, and the same spans go out on a new one.
    collector.now_ns += constants.limits.trace_timeout_ns;
    for (0..2) |_| {
        _ = try collector.poll();
        collector.now_ns += interval_ns;
    }
    try testing.expectEqual(2, collector.connections);
    try testing.expectEqual(1, collector.requests);
}

test "decision 203: the program learns how many spans had no place" {
    const collector = &test_collector;
    try collector.start();
    for (0..1000) |_| collector.add_span();
    const dropped = collector.exporter.tracer.dropped_spans();
    try testing.expect(dropped > 0);
    try testing.expectEqual(null, try collector.poll());
    try testing.expectEqual(TraceExporterEvent{ .dropped = dropped }, (try collector.poll()).?);
    try testing.expectEqual(null, try collector.poll());
}

test "decision 203: an exporter stops while a request is out, and its client stops" {
    const collector = &test_collector;
    try collector.start();
    collector.answer = null;
    collector.add_span();
    try testing.expectEqual(null, try collector.poll());
    try collector.stop();
    // One that sends nothing stops too.
    try collector.start();
    try collector.stop();
}

test "decision 203: a service's name has a bound" {
    const collector = &test_collector;
    const long: [constants.limits.trace_resource_bytes_max]u8 = @splat('s');
    try testing.expectError(error.ServiceTooLong, collector.exporter.init(&.{
        .collector = try TraceCollector.parse("http://127.0.0.1:4318"),
        .service = &long,
        .random = &@splat(random_byte),
        .cpu_features = .none(),
        .now_ns = started_ns,
        .unix_ns = started_unix_ns,
    }));
}
