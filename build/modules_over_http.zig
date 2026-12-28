//! The library modules that import `http` and no protocol module: `h11`, `websocket`,
//! `sigv4` and `s3`. The caller moves the bytes that each one reads and writes. Split from
//! `modules.zig`, which `zig build` reads first.
const std = @import("std");
const modules = @import("modules.zig");

/// Decision 88: `h11` attaches to a finished handshake and checks what ALPN selected. Decisions 90 and
/// 91: stdx decodes the gzip and deflate transfer codings. `codec` carries the streaming contract both
/// decoders share. The CPU features the decoders run on are a type of stdx's `platform` (stdx's decision
/// 40 as amended on 2026-11-24). h11 names the type and never probes.
pub fn h11(
    b: *std.Build,
    core: *std.Build.Module,
    http: *std.Build.Module,
    tls_provider: *std.Build.Module,
    stdx: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const module = add(b, "h11", core, http, stdx, target, optimize);
    module.addImport("tls_provider", tls_provider);
    return module;
}

/// Decision 191: `websocket` reads the handshake's fields from `http`, and compresses messages with
/// stdx's DEFLATE. It imports no h11: the caller moves the tunnel's bytes.
pub fn websocket(
    b: *std.Build,
    core: *std.Build.Module,
    http: *std.Build.Module,
    stdx: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    return add(b, "websocket", core, http, stdx, target, optimize);
}

/// Decision 210: `sigv4` checks its fields with `http`, and signs with stdx's HMAC.
pub fn sigv4(
    b: *std.Build,
    core: *std.Build.Module,
    http: *std.Build.Module,
    stdx: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    return add(b, "sigv4", core, http, stdx, target, optimize);
}

/// Decision 201: `s3` checks and encodes its fields with `http`, and signs with `sigv4` (decision 210).
/// The caller sends the request with the protocol module that it chooses.
pub fn s3(
    b: *std.Build,
    core: *std.Build.Module,
    http: *std.Build.Module,
    signer: *std.Build.Module,
    stdx: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const module = add(b, "s3", core, http, stdx, target, optimize);
    module.addImport("sigv4", signer);
    return module;
}

fn add(
    b: *std.Build,
    comptime name: []const u8,
    core: *std.Build.Module,
    http: *std.Build.Module,
    stdx: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const module = modules.library(b, name, target, optimize);
    module.addImport("core", core);
    module.addImport("http", http);
    module.addImport("stdx", stdx.module("stdx"));
    return module;
}
