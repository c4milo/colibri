//! Example: a program runs a `colibri.Server`, a `colibri.Client` and work of its own on one Rotor
//! reactor, on one thread. The program owns the reactor and ticks it. Each object is `.attached`
//! (decision 205): it joins the reactor at `init`, and the program writes no adapter.
//!
//! A reactor shares its thread between scheduling groups. This program makes two:
//! - `serving` has 800 shares, for the server and the client.
//! - `background` has 200 shares, for a long job.
//!
//! So while both have work, the job gets a fifth of the turns, and a request waits for a few slices of
//! the job at most.
//!
//! The run goes in this order:
//! 1. The program makes the reactor and its groups, and ticks it once with a wait of 0, which gives its
//!    clock a reading.
//! 2. The server binds 127.0.0.1 and port 0. The client gets the port that the system chose.
//! 3. The job starts: it adds up a buffer, one slice in each run of its task.
//! 4. The program's timer fires each 2 ms, and each time the client sends a GET to the server.
//! 5. The program calls `shutdown` on each object, ticks until `stopped()` holds, and calls `deinit`.
//!
//! Run it with `zig build example-colibri_attached_rotor`, or every example with `zig build
//! examples`.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const colibri = @import("colibri");
const server = colibri.server;
const client = colibri.client;
const stdx = @import("stdx");
const platform = stdx.platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const Server = colibri.Server(.{ .tcp_connections = 2, .quic_connections = 0, .reactor = .attached });
const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = requests_max, .reactor = .attached });
var attached_server: Server align(@alignOf(Server)) = undefined;
var attached_client: Client align(@alignOf(Client)) = undefined;

/// The program's reactor. Its loop holds every operation of both objects and the program's timer.
const Reactor = rotor.Reactor(rotor.Loop);
const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + Client.operations_max + 1 } };
var reactor_memory: [Reactor.memory_bytes(&reactor_options)]u8 align(rotor.memory_alignment) = undefined;
var reactor: Reactor align(@alignOf(Reactor)) = undefined;
var events: [reactor_options.loop.operations]rotor.Event align(@alignOf(rotor.Event)) = undefined;

/// The shares of the two groups. A group with more shares runs more often while both have work.
const serving_shares = 800;
const background_shares = 200;

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .get, "/greeting", greet },
    },
};
const Router = server.Router(void, routes, .{ .requests = 2, .response_buffer_bytes = 256, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = undefined;
var router_context: void = {};

const greeting = "hello from an attached reactor\n";
/// RFC 9110 §15.3.1: 200 (OK), and §15.6.1: 500 (Internal Server Error).
const ok: client.Status = .ok;
const internal_server_error: server.Status = .internal_server_error;

const ipv4_loopback = [_]u8{ 127, 0, 0, 1 };
var addresses: [1]client.Address align(@alignOf(client.Address)) = undefined;

const requests_max = 3;
const timer_ns = 2 * std.time.ns_per_ms;
/// The program's own operation. Its `user_data` comes back in the event of the tick.
const timer_data = 1;
/// The longest wait of one tick, and the time that the run may take.
const tick_wait_ns_max = 100 * std.time.ns_per_ms;
const run_ns_max = 10 * std.time.ns_per_s;

/// What the program keeps for its requests. The client calls `on_finished` when one ends.
const Exchanges = struct {
    request: client.Request = .{ .method = "GET", .path = "/greeting" },
    responses: [requests_max]client.Response = undefined,
    bodies: [requests_max][64]u8 = undefined,
    sent: u32 = 0,
    finished: u32 = 0,

    pub fn on_finished(self: *Exchanges, _: *Client, _: client.Finished) void {
        self.finished += 1;
    }

    fn send(self: *Exchanges) !void {
        self.responses[self.sent] = .{ .body = &self.bodies[self.sent] };
        _ = try attached_client.request(&self.request, &self.responses[self.sent]);
        self.sent += 1;
    }
};
var exchanges: Exchanges align(@alignOf(Exchanges)) = .{};

/// The program's long job: the sum of a buffer. Each run of the task adds up one slice and queues the
/// next run, so the reactor can serve requests between two slices.
const Job = struct {
    task: rotor.Task = .init(Job, "task", on_run),
    group: rotor.SchedulingGroup,
    at: usize = 0,
    sum: u64 = 0,

    const slice_bytes = 64 * 1024;
    var input: [256 * slice_bytes]u8 align(@alignOf(u64)) = undefined;

    fn on_run(self: *Job) void {
        for (input[self.at..][0..slice_bytes]) |byte| self.sum += byte;
        self.at += slice_bytes;
        if (self.at == input.len) return;
        // The task is not queued while it runs, so the reactor always has its place.
        reactor.schedule_in(self.group, &self.task) catch unreachable;
    }
};

pub fn main() !void {
    try reactor.init(&reactor_memory, &reactor_options);
    defer reactor.deinit();
    const serving = try reactor.reserve_scheduling_group(serving_shares);
    const background = try reactor.reserve_scheduling_group(background_shares);
    // The clock of a reactor has no reading before its first tick, and each `init` needs one.
    _ = try reactor.tick(&events, 0);

    const cpu_features: platform.CpuFeatures = .detect();
    // A cleartext client judges no date, so the example names a fixed second in place of a reading
    // of the system's clock.
    const unix_seconds = 1_800_000_000;
    router.init();
    try attached_server.init(&.{
        .loop = reactor.shared(),
        .group = serving,
        .unix_seconds = unix_seconds,
        .engine = .{ .cpu_features = cpu_features },
    }, &router, &router_context);
    addresses = .{.init(&ipv4_loopback, 0)};
    try attached_client.init(&.{
        .loop = reactor.shared(),
        .group = serving,
        .destination = .{ .addresses = &addresses, .port = attached_server.port() },
        .pool = .{ .cpu_features = cpu_features, .authority = "localhost", .protocols = .{ .h2 = false, .h3 = false } },
        .unix_seconds = unix_seconds,
    }, &exchanges);

    @memset(&Job.input, 1);
    var job: Job = .{ .group = background };
    try reactor.schedule_in(background, &job.task);
    try start_timer();
    const start_ns = reactor.now_ns();
    while (exchanges.finished < requests_max or job.at < Job.input.len) {
        try tick(start_ns);
    }

    attached_client.shutdown();
    attached_server.shutdown();
    while (!attached_client.stopped() or !attached_server.stopped()) {
        try tick(start_ns);
    }
    attached_client.deinit();
    attached_server.deinit();

    if (job.sum != Job.input.len) return error.SumWrong;
    for (&exchanges.responses) |*response| {
        if (response.result != .response or response.status != ok) return error.ResponseWrong;
        if (!std.mem.eql(u8, greeting, response.body_received())) return error.ResponseWrong;
    }
    std.debug.print("colibri_attached_rotor: {d} GETs answered, and {d} bytes added up, on one thread\n", .{ requests_max, job.sum });
}

/// One tick of the program's reactor. The objects take their turns and get their events inside it,
/// so only the events of the program's own operations come back.
fn tick(start_ns: u64) !void {
    if (reactor.now_ns() - start_ns > run_ns_max) return error.RunTooLong;
    const count = try reactor.tick(&events, tick_wait_ns_max);
    for (events[0..count]) |event| {
        assert(event.user_data == timer_data);
        try exchanges.send();
        if (exchanges.sent < requests_max) try start_timer();
    }
}

fn start_timer() !void {
    const submitted = reactor.submit(&.{rotor.Operation.timer(timer_data, timer_ns, 0)}, &.{});
    // The reactor's options count one operation for the timer.
    assert(submitted == 1);
}

fn greet(_: *void, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", "text/plain");
    try response.body().writeAll(greeting);
    try response.end();
}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = internal_server_error;
}
