//! The library modules that import `http` and no protocol module: `websocket` and `s3`. The caller moves
//! the bytes that each one reads and writes. Split from `modules.zig`, which `zig build` reads first.
const std = @import("std");
const modules = @import("modules.zig");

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

/// Decision 201: `s3` checks and encodes its fields with `http`, and signs with stdx's HMAC. The caller
/// sends the request with the protocol module that it chooses.
pub fn s3(
    b: *std.Build,
    core: *std.Build.Module,
    http: *std.Build.Module,
    stdx: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    return add(b, "s3", core, http, stdx, target, optimize);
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
