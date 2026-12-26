# Design §8 step 154: traces from the program's reactor, and a listener that closes at `shutdown`, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts choices 14 and 15 of
[decision 205](../../decisions/0205-a-server-and-a-client-join-the-programs-reactor.md). A program that moves
to `.attached` found both: it kept an adapter for the client of its traces alone, and it closed its listener by
hand at a restart.

## The change

| Name | What it does |
| --- | --- |
| `colibri.TraceExporterOptions.reactor` | who drives the exporter's client: `.hosted`, the default, or `.attached` |

An `.attached` exporter's `init` takes `.loop` and `.group` in place of `.now_ns`. `.private` does not compile.

`src/colibri/server_loop.zig` closes the listener of a `.private` or `.attached` server in the first turn after
`shutdown` that finds no accept on it.

## Tests

- `src/colibri/rotor_host_attached_traces_test.zig` runs an exporter and a collector on one reactor. The collector
  takes the spans, or says nothing until the exporter gives up and sends them again.
- `src/colibri/rotor_host_attached_test.zig` shuts a server down while a request waits, and finds its listener
  closed. The request still gets its answer.
- `zig build colibri-loop-check` requires the message for an exporter of the kind `.private`.

## Mutations

Each one changed the code and ran `zig build test-colibri`, or `zig build colibri-loop-check` for the last:

| Mutation | Result |
| --- | --- |
| A server that shuts down keeps its listener | CAUGHT |
| A `.private` server that shuts down keeps its listener until the end of `run` | CAUGHT |
| `deinit` of an attached server leaves its UDP socket open | CAUGHT |
| An exporter's client has no limit for a silent collector | CAUGHT |
| An attached exporter gives a request up and does not cancel it | CAUGHT |
| An attached exporter's first look is after the reactor's instant | CAUGHT |
| An exporter of the kind `.private` compiles | CAUGHT |
