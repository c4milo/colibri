//! Runs one TLS 1.3 handshake as the server, against a client that is not colibri's, and then
//! moves one record each way through the vtable. The second half of design §8 step 5's check.
//!
//! What it proves, which the client half cannot: colibri's `tls.record.Server` over chapulin,
//! behind colibri's `tls_provider.Provider`, completes a handshake with Go's `crypto/tls`, the two agree on "h2"
//! (RFC 9113 §3.1), and the record phase works from the server side — `decrypt_record` opens what
//! the peer sealed, `encrypt_record` seals the answer, and the peer's `close_notify` arrives as
//! the end of its data rather than as a failure (RFC 9846 §6.1).
//!
//! What it does not do is speak h2. That follows once the handshake and the records are proved,
//! because it is the same session with `attach_tls` on top.
const std = @import("std");
const entropy = @import("../entropy.zig");
const tls = @import("tls");
const tls_provider = @import("tls_provider");
const constants = @import("../constants.zig");
const check_file = @import("check_file.zig");
const server_identity = @import("server_identity.zig");
const check_socket = @import("check_socket.zig");
const platform = @import("stdx").platform;

comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}

const exit_usage = check_file.exit_usage;
const exit_failed = check_file.exit_failed;

/// The server and its configuration, placed outside any stack frame: the server carries
/// chapulin's session, which is larger than a stack frame should hold.
var server: tls.record.Server align(@alignOf(tls.record.Server)) = undefined;
var config: tls.record.ServerConfig align(@alignOf(tls.record.ServerConfig)) = undefined;
/// The identity and the cookie key the server loads once.
var identity_storage: server_identity.Storage align(@alignOf(server_identity.Storage)) = undefined;
/// The bytes this run reads from the socket, and the plaintext it opens them into.
var input: check_socket.Input align(@alignOf(check_socket.Input)) = .{};
var plaintext_storage: [constants.tls_record_buffer_len]u8 = undefined;
/// The bytes the server writes: one record, or its whole handshake flight, which an ML-DSA-87
/// identity makes longer than a record.
var output_storage: [@max(constants.tls_record_buffer_len, constants.tls_flight_len_max)]u8 = undefined;

/// What the run was asked to do.
const Arguments = struct {
    port: u16,
    /// The prefix of the files `tools/h2_interop/tls_identity.go` wrote.
    identity_prefix: []const u8,
    /// The prefixes of an RSA and of an ML-DSA-87 identity's PEM files, presented beside the
    /// P-256 one, or null.
    rsa_prefix: ?[]const u8 = null,
    mldsa87_prefix: ?[]const u8 = null,
};

/// The options that name the RSA and the ML-DSA-87 identities' prefixes (decision 147).
const rsa_option = "rsa=";
const mldsa87_option = "mldsa87=";
/// The options there are, each of which may appear once.
const options_count: usize = 2;

fn parse(init: std.process.Init.Minimal) Arguments {
    var arguments = std.process.Args.Iterator.init(init.args);
    _ = arguments.next();
    const port_text = arguments.next() orelse usage();
    var asked: Arguments = .{
        .port = std.fmt.parseUnsigned(u16, port_text, decimal) catch usage(),
        .identity_prefix = arguments.next() orelse usage(),
    };
    for (0..options_count) |_| {
        const option = arguments.next() orelse break;
        if (std.mem.startsWith(u8, option, rsa_option)) {
            asked.rsa_prefix = option[rsa_option.len..];
        } else if (std.mem.startsWith(u8, option, mldsa87_option)) {
            asked.mldsa87_prefix = option[mldsa87_option.len..];
        } else usage();
    } else if (arguments.next() != null) usage();
    return asked;
}

/// Reports what the handshake negotiated, and refuses anything but h2.
fn report() void {
    const held = server.provider();
    const alpn = held.negotiated_alpn() orelse {
        // RFC 9113 §3.1: without "h2" there is no HTTP/2 to speak, and colibri's `attach_tls`
        // refuses the session rather than guessing.
        std.debug.print("tls-accept: the client offered no protocol this server speaks\n", .{});
        std.process.exit(exit_failed);
    };
    const negotiated = held.negotiated_parameters().?;
    std.debug.print(
        "tls-accept: complete alpn={s} version=0x{x:0>4} suite=0x{x:0>4} group=0x{x:0>4}\n",
        .{ alpn, negotiated.version, negotiated.cipher_suite, negotiated.group },
    );
    if (!std.mem.eql(u8, alpn, "h2")) std.process.exit(exit_failed);
    if (!admitted(negotiated.cipher_suite)) {
        std.debug.print("tls-accept: colibri does not admit suite 0x{x:0>4}\n", .{negotiated.cipher_suite});
        std.process.exit(exit_failed);
    }
}

/// RFC 9846 §7.5: prints the keying material exported under the label and context the peer also
/// uses. `tools/tls_accept.sh` compares it with the value the peer printed, and two ends that
/// disagree derived different secrets from one handshake.
fn report_exporter() void {
    const held = server.provider();
    var exported: [constants.tls_exporter_len]u8 = undefined;
    held.export_keying_material(
        constants.tls_exporter_label,
        constants.tls_exporter_context,
        &exported,
    ) catch |failure| {
        std.debug.print("tls-accept: the exporter refused: {t}\n", .{failure});
        std.process.exit(exit_failed);
    };
    std.debug.print("tls-accept: exporter {x}\n", .{exported[0..]});
}

/// RFC 9113 §9.2 and [decision 45](../../../docs/decisions.md): `attach_tls` refuses a suite
/// colibri does not admit, so a handshake that completed on one is not a session h2 could use.
/// Printing the codepoint is not enough; this is what makes the run fail on it.
fn admitted(suite: u16) bool {
    for (tls_provider.constants.policy.cipher_suites_admitted) |candidate| {
        if (suite == candidate) return true;
    }
    return false;
}

pub fn main(init: std.process.Init.Minimal) !void {
    const asked = parse(init);
    server_identity.seed(&identity_storage);
    var identity = try server_identity.load(asked.identity_prefix, &identity_storage, &.{&tls_provider.constants.protocol.alpn_h2});
    if (asked.rsa_prefix) |prefix| try server_identity.add_pem(prefix, .rsa_pss_rsae_sha256, &identity_storage, &identity);
    if (asked.mldsa87_prefix) |prefix| try server_identity.add_pem(prefix, .mldsa87, &identity_storage, &identity);
    config.init(identity) catch |failure| {
        std.debug.print("tls-accept: the configuration was refused: {t}\n", .{failure});
        std.process.exit(exit_failed);
    };
    // chapulin's boot check: every provisioned key signs and verifies under its own public key.
    config.check() catch {
        std.debug.print("tls-accept: chapulin refused the identity\n", .{});
        std.process.exit(exit_failed);
    };
    const socket = try accept_one(asked.port);
    defer _ = std.c.close(socket);

    // The server issues no ticket, so it reads no clock: chapulin's 0 for none.
    server.start(&config, 0) catch {
        std.debug.print("tls-accept: chapulin refused the configuration\n", .{});
        std.process.exit(exit_failed);
    };
    try run_handshake(socket);
    report();
    report_exporter();
    try echo_once(socket);
    try await_close(socket);
    std.debug.print("tls-accept: records ok, peer closed cleanly\n", .{});
}

/// Hands what the peer sends to the server's handshake and writes back its flight, until the
/// handshake completes. The socket blocks, which decision 46 permits here: this check serves one
/// connection and exits, and is not one of design §9's endpoints.
fn run_handshake(socket: std.c.fd_t) !void {
    // Bounded: each pass reads at least one byte, and a handshake is a few records.
    for (0..check_socket.handshake_reads_max) |_| {
        try input.read_more(socket);
        const progress = server.handshake(input.unread(), &output_storage) catch |failure| {
            std.debug.print("tls-accept: {t} (alert {?d})\n", .{ failure, if (server.alert()) |description| @intFromEnum(description) else null });
            // RFC 9846 §6.2: the alert that says why goes to the client before the close.
            check_socket.write_all(socket, output_storage[0..server.failure_written()]) catch {};
            std.process.exit(exit_failed);
        };
        try check_socket.write_all(socket, output_storage[0..progress.written]);
        input.take(progress.consumed);
        if (progress.complete) return;
    }
    std.debug.print("tls-accept: the handshake did not complete in {d} reads\n", .{
        check_socket.handshake_reads_max,
    });
    std.process.exit(exit_failed);
}

/// Opens one record the peer sealed and seals the same bytes back (RFC 9846 §5.2). It is the
/// smallest exchange that drives both halves of the record phase.
fn echo_once(socket: std.c.fd_t) !void {
    const held = server.provider();
    const record = try input.read_record(socket);
    const opened = held.decrypt_record(record, &plaintext_storage) catch {
        std.debug.print("tls-accept: the peer's record did not open\n", .{});
        std.process.exit(exit_failed);
    };
    if (opened.content != .application_data or opened.plaintext_len == 0) {
        std.debug.print("tls-accept: the peer's record held no application data\n", .{});
        std.process.exit(exit_failed);
    }
    input.take(opened.consumed);
    // The provider seals the answer where it lies, after a record's header (decision 182).
    const answer = plaintext_storage[0..opened.plaintext_len];
    @memcpy(output_storage[tls_provider.constants.protocol.record_header_len..][0..answer.len], answer);
    const written = try held.encrypt_record(&output_storage, answer.len);
    try check_socket.write_all(socket, output_storage[0..written]);
}

/// Reads what the peer sends next and requires it to be the `close_notify` RFC 9846 §6.1 makes
/// the end of its data. A provider that classified the record as an alert must name a
/// description, which is what colibri's `connection_tls.on_alert` relies on.
fn await_close(socket: std.c.fd_t) !void {
    const held = server.provider();
    const record = try input.read_record(socket);
    const opened = held.decrypt_record(record, &plaintext_storage) catch {
        std.debug.print("tls-accept: the peer's close did not open\n", .{});
        std.process.exit(exit_failed);
    };
    if (opened.content != .alert) {
        std.debug.print("tls-accept: expected an alert, got {s}\n", .{@tagName(opened.content)});
        std.process.exit(exit_failed);
    }
    const report_held = held.take_alert() orelse {
        std.debug.print("tls-accept: the alert carried no description\n", .{});
        std.process.exit(exit_failed);
    };
    // RFC 9846 §6.1: only close_notify ends the peer's data. A user_canceled would mean the peer
    // still has a close_notify to send, which this run does not wait for.
    if (tls_provider.alert.verdict(report_held) != .end_of_data) {
        std.debug.print("tls-accept: the peer closed with {s}, not close_notify\n", .{
            @tagName(report_held.description),
        });
        std.process.exit(exit_failed);
    }
}

/// Listens on `port` and takes the one connection this run serves. The socket stays blocking,
/// because this check serves one connection and exits.
fn accept_one(port: u16) !std.c.fd_t {
    const listener = std.c.socket(std.c.AF.INET, std.c.SOCK.STREAM, 0);
    if (listener < 0) return error.SocketFailed;
    defer _ = std.c.close(listener);
    var reuse: c_int = 1;
    _ = std.c.setsockopt(listener, std.c.SOL.SOCKET, std.c.SO.REUSEADDR, &reuse, @sizeOf(c_int));
    const address: std.c.sockaddr.in = .{
        // The wire is network byte order whatever the host's is.
        .port = std.mem.nativeToBig(u16, port),
        .addr = @bitCast(loopback),
    };
    if (std.c.bind(listener, @ptrCast(&address), @sizeOf(std.c.sockaddr.in)) < 0) return error.BindFailed;
    if (std.c.listen(listener, 1) < 0) return error.ListenFailed;
    // With a port of 0 the kernel chose one (https://github.com/c4milo/colibri/issues/94).
    var bound: std.c.sockaddr.in = undefined;
    var bound_len: std.c.socklen_t = @sizeOf(std.c.sockaddr.in);
    if (std.c.getsockname(listener, @ptrCast(&bound), &bound_len) < 0) return error.NameFailed;
    // The peer reads the port from this line and connects once it is out, so the run never races
    // the listener.
    std.debug.print("tls-accept: listening on port {d}\n", .{std.mem.bigToNative(u16, bound.port)});
    const accepted = std.c.accept(listener, null, null);
    if (accepted < 0) return error.AcceptFailed;
    return accepted;
}

fn usage() noreturn {
    std.debug.print("usage: tls-accept <port> <identity-prefix> [rsa=<prefix>] [mldsa87=<prefix>]\n", .{});
    std.process.exit(exit_usage);
}

/// The address the run listens on. The peer runs on this machine.
const loopback: [ipv4_octets]u8 = .{ loopback_first, 0, 0, 1 };
/// How many bytes an IPv4 address has (RFC 791 §3.1).
const ipv4_octets: usize = 4;
/// The first byte of 127.0.0.0/8, which RFC 1122 §3.2.1.3 reserves for the local host.
const loopback_first: u8 = 127;

/// The radix every number on the command line is written in.
const decimal: u8 = 10;
