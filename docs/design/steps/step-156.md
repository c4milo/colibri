# Design §8 step 156: the option `reactor`, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 207](../../decisions/0207-the-option-reactor-names-who-runs-it.md). No behavior changes.

## What a program must change

| Before | After |
| --- | --- |
| `colibri.Server(.{}, .private)` | `colibri.Server(.{})` or `colibri.Server(.{ .reactor = .private })` |
| `colibri.Server(.{ .tcp_connections = 1 }, .hosted)` | `colibri.Server(.{ .tcp_connections = 1, .reactor = .hosted })` |
| `colibri.Client(.{ .quic = false }, .hosted)` | `colibri.Client(.{ .quic = false, .reactor = .hosted })` |
| `colibri.ClientCapacity` | `colibri.ClientOptions` |
| `colibri.TraceExporterCapacity` | `colibri.TraceExporterOptions` |

`colibri.ServerOptions` is a new public name. The kind `.shared` of steps 151 to 154 was never in a release, and is
`.attached` now.

## Tests

- The test of the root's names lists the three option types.
- A test holds the defaults of `ServerOptions` to those of `server.Capacity`.
- `zig build colibri-loop-check` and `zig build colibri-hosted-check` require each message for a call that a kind
  does not have.
