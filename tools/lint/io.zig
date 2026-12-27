//! io: colibri owns no I/O (CLAUDE.md non-negotiable 1, invariant 2). No socket, no file
//! descriptor, no poll, no thread. Frames and heads are written into storage the caller owns and
//! parsed out of bytes the caller has already read, so every function that would block returns
//! what it wants instead.
//!
//! Over every `.zig` file under `src/` but not under `src/testing/`, not `src/sim/run_main.zig` and
//! not one of `colibri_io_paths`, the rule flags a chain that starts with one of
//! `forbidden_prefixes` at a dot boundary: `std.posix`, `std.fs`, `std.net`, `std.Thread`, `std.Io`
//! and `std.process`. `src/testing/` holds the test-only entry points of design §9, and it is
//! exempt. Of `src/colibri/`, only the Rotor adapter, `rotor_host*.zig`, binds
//! sockets, and only the tests of `.private` and `.attached` on loopback open them (decisions 159 and
//! 204). The rest of
//! `src/colibri/` is the driver, which does no I/O, so the rule reads it.
//!
//! `std.Io.Writer` and `std.Io.Reader`, every name under them, and `std.Io.Limit`, the count
//! they take, are not findings. They are interfaces over memory, and decision 127 has a route read a request body through one and write
//! a response body through the other. A program may pass one that does I/O, which is its own.
//!
//! The rule reads what a file names, not what it reaches. A module that received another module
//! from build/modules.zig can call through it, and this rule cannot see where that call ends up.
//! The module graph is what bounds that; this rule is what stops a file under `src/` reaching the
//! host through `std` directly.
//!
//! The rule is pepegrillo's `forbidden_references` (decision 36). This file holds colibri's configuration of it
//! and the fixtures that pin that configuration.

const std = @import("std");
const pepegrillo = @import("pepegrillo");
const lint = pepegrillo.lint;
const forbidden_references = lint.rules.forbidden_references;

/// A chain that starts with one of these at a dot boundary is a finding. Each names a way to
/// reach the host: the syscall surface, the filesystem, the network, threads, the `std.Io`
/// interface every blocking call now takes, and the process table.
const forbidden_prefixes = [_][]const u8{
    "std.posix",
    "std.fs",
    "std.net",
    "std.Thread",
    "std.Io",
    "std.process",
};

/// The two interfaces a body goes through, and their count type (decision 127). An empty prefix matches each last segment.
const memory_interfaces = [_]forbidden_references.Exception{
    .{ .prefix = "std.Io.Writer", .last_segment_prefixes = &.{""} },
    .{ .prefix = "std.Io.Reader", .last_segment_prefixes = &.{""} },
    .{ .prefix = "std.Io.Limit", .last_segment_prefixes = &.{""} },
};

/// The files of `src/colibri/` that do I/O (decisions 159 and 205). The first eight are colibri's
/// Rotor adapter of `.private` and `.attached`, which binds the sockets and runs or joins the loop. The
/// other nine are tests of the two kinds on loopback: each opens a socket to the object. The rest of
/// `src/colibri/` is the driver, which does no I/O. pepegrillo's `Scope` names whole paths, so a new
/// file of the adapter joins this list.
const colibri_io_paths = [_][]const u8{
    "src/colibri/rotor_host.zig",
    "src/colibri/rotor_host_address.zig",
    "src/colibri/rotor_host_end.zig",
    "src/colibri/rotor_host_entropy.zig",
    "src/colibri/rotor_host_attached.zig",
    "src/colibri/rotor_host_attached_datagrams.zig",
    "src/colibri/rotor_host_submit.zig",
    "src/colibri/rotor_host_udp.zig",
    "src/colibri/rotor_host_attached_loop_check_test.zig",
    "src/colibri/rotor_host_attached_test.zig",
    "src/colibri/rotor_host_attached_quic_test.zig",
    "src/colibri/rotor_host_attached_streams_test.zig",
    "src/colibri/rotor_host_client_test.zig",
    "src/colibri/rotor_host_server_test.zig",
    "src/colibri/client_tcp_test.zig",
    "src/colibri/client_test_support.zig",
    "src/colibri/server_tcp_test.zig",
    "src/colibri/loop_check_test.zig",
};

/// The configuration. It reads `src/`, and exempts `src/testing/`, the test-only entry points of
/// docs/design.md §9, and `colibri_io_paths`.
pub const config: forbidden_references.Config = .{
    .name = "io",
    .scope = .{
        .extensions = &.{lint.paths.zig_extension},
        .include_directories = &.{"src"},
        .exclude_directories = &.{"src/testing"},
        .exclude_paths = &([_][]const u8{"src/sim/run_main.zig"} ++ colibri_io_paths),
    },
    .prefixes = &forbidden_prefixes,
    .exceptions = &memory_interfaces,
    .reason = "colibri owns no I/O (invariant 2)",
};

const Rule = forbidden_references.Rule(config);
pub const name = Rule.name;
pub const check = Rule.check;

// Tests. Each fixture pins one shape from the header.

const testing = std.testing;
const harness = lint.harness;

fn findings_of(
    arena: std.mem.Allocator,
    path: []const u8,
    source: [:0]const u8,
) ![]const lint.report.Finding {
    return harness.run(arena, Rule, path, source);
}

const passing_fixture: [:0]const u8 =
    \\const std = @import("std");
    \\const core = @import("core");
    \\
    \\/// Parses one frame head out of bytes the caller has already read.
    \\pub fn parse_head(bytes: []const u8) !Head {
    \\    if (bytes.len < head_len) return error.ShortBuffer;
    \\    return .{ .length = std.mem.readInt(u24, bytes[0..3], .big) };
    \\}
    \\
    \\/// Writes one frame head into storage the caller owns.
    \\pub fn write_head(head: Head, into: []u8) !usize {
    \\    if (into.len < head_len) return error.ShortBuffer;
    \\    std.mem.writeInt(u24, into[0..3], head.length, .big);
    \\    return head_len;
    \\}
;

const failing_fixture: [:0]const u8 =
    \\const std = @import("std");
    \\
    \\pub fn serve(port: u16) !void {
    \\    const address = try std.net.Address.parseIp("127.0.0.1", port);
    \\    const socket = try std.posix.socket(2, 1, 0);
    \\    const thread = try std.Thread.spawn(.{}, run, .{socket});
    \\    thread.join();
    \\    _ = address;
    \\}
;

test "io passes a file that parses bytes the caller read" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const findings = try findings_of(arena_state.allocator(), "src/h2/frame.zig", passing_fixture);
    try harness.expect_messages(findings, &.{});
}

test "io flags the network, the syscall surface and threads" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const findings = try findings_of(arena_state.allocator(), "src/h2/frame.zig", failing_fixture);
    try harness.expect_messages(findings, &.{
        "reference to std.net.Address.parseIp: colibri owns no I/O (invariant 2)",
        "reference to std.posix.socket: colibri owns no I/O (invariant 2)",
        "reference to std.Thread.spawn: colibri owns no I/O (invariant 2)",
    });
    try testing.expectEqual(4, findings[0].line);
}

test "io flags every prefix on its list, in a parameter type as well as a body" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const findings = try findings_of(arena_state.allocator(), "src/quic/quic.zig",
        \\fn send(socket: std.posix.socket_t, file: std.fs.File, count: u32) void {}
        \\const reader = std.Io.File.Reader;
        \\const argv = std.process.args;
        \\const listener = std.net.Server;
        \\const worker = std.Thread;
    );
    try harness.expect_messages(findings, &.{
        "reference to std.posix.socket_t: colibri owns no I/O (invariant 2)",
        "reference to std.fs.File: colibri owns no I/O (invariant 2)",
        "reference to std.Io.File.Reader: colibri owns no I/O (invariant 2)",
        "reference to std.process.args: colibri owns no I/O (invariant 2)",
        "reference to std.net.Server: colibri owns no I/O (invariant 2)",
        "reference to std.Thread: colibri owns no I/O (invariant 2)",
    });
}

test "io does not flag a name that merely starts with the same letters" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const findings = try findings_of(arena_state.allocator(), "src/quic/quic.zig",
        \\const bytes = constants.std_posix_bytes;
        \\const written = std.fmt.bufPrint(&buffer, "{d}", .{1});
        \\const order = std.mem.readInt(u32, bytes[0..4], .big);
    );
    try harness.expect_messages(findings, &.{});
}

test "decision 127: io passes std.Io.Writer and std.Io.Reader, and flags the rest of std.Io" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const findings = try findings_of(arena_state.allocator(), "src/server/server.zig",
        \\fn body(writer: *std.Io.Writer, reader: *std.Io.Reader) std.Io.Writer.Error!void {}
        \\const vtable: std.Io.Writer.VTable = .{ .rebase = std.Io.Writer.failingRebase };
        \\const limit = std.Io.Limit.unlimited;
        \\const file = std.Io.File;
        \\const io = std.Io;
    );
    try harness.expect_messages(findings, &.{
        "reference to std.Io.File: colibri owns no I/O (invariant 2)",
        "reference to std.Io: colibri owns no I/O (invariant 2)",
    });
}

test "io exempts src/testing/ and the Rotor adapter, and reads nothing outside src/" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expect(config.scope.applies("src/quic/quic.zig"));
    try testing.expect(!config.scope.applies("src/testing/endpoint.zig"));
    try testing.expect(!config.scope.applies("./src/testing/deep/endpoint.zig"));
    try testing.expect(config.scope.applies("src/colibri/server.zig"));
    try testing.expect(config.scope.applies("src/colibri/client_loop.zig"));
    try testing.expect(!config.scope.applies("src/colibri/rotor_host.zig"));
    try testing.expect(!config.scope.applies("src/colibri/rotor_host_udp.zig"));
    try testing.expect(!config.scope.applies("tools/lint/main.zig"));
    try harness.expect_messages(try findings_of(arena, "src/testing/endpoint.zig", failing_fixture), &.{});
    try harness.expect_messages(try findings_of(arena, "tools/graph_check.zig", failing_fixture), &.{});
}
