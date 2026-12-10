//! colibri's TLA+ models (decision 67), checked by pepegrillo's TLC runner. Every model is a
//! directory of spec/tla/, and the first line of each configuration says whether TLC must find its
//! properties holding or violated. With `walks` first, it writes the walks of
//! spec/tla/h11_server_calls for the replay instead (`tla_walks.zig`, design §8 step 112).
//!
//! Run: `zig build tla`, or `zig build tla -- spec/tla/<model>/<configuration>.cfg` for one, or
//! `zig build tla -- walks <seed> <walks> <depth>`.

const std = @import("std");
const pepegrillo = @import("pepegrillo");
const walks = @import("tla_walks.zig");

const project: pepegrillo.tla.Config = .{
    // tlaplus's last release not marked prerelease. The release publishes no digest for this
    // asset, so the SHA-256 is the one computed on 2026-09-23 (decision 67).
    .tlc_release = "v1.7.4",
    .tlc_sha256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88",
};

/// The bytes the walks are written through: a run writes its lines by the million.
const output_buffer_bytes: usize = 64 * 1024;

pub fn main(init: std.process.Init) !void {
    const arguments = try init.minimal.args.toSlice(init.arena.allocator());
    if (arguments.len < 2 or !std.mem.eql(u8, arguments[1], "walks")) return pepegrillo.tla.main(init, project);
    var output_buffer: [output_buffer_bytes]u8 = undefined;
    var error_buffer: [output_buffer_bytes]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &output_buffer);
    var errors = std.Io.File.stderr().writerStreaming(init.io, &error_buffer);
    const status = try walks.run(init, project, arguments[2..], &out.interface, &errors.interface);
    try errors.interface.flush();
    try out.interface.flush();
    std.process.exit(status);
}

test {
    _ = walks;
}
