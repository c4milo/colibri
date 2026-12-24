# server_trace

A server and a client that record their requests as OpenTelemetry spans, and send them to a
collector: a route table's `.trace`, `client.RequestSpan` and `colibri.TraceExporter`.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-server_trace
```

The example checks the spans that arrived, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step.
