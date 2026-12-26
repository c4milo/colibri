# Design §8 step 148: the traces of HTTP requests, 2026-12-24

[Design §8, the build plan](../../design.md#8-build-plan)

Each program that wanted traces had to write the span of a request, the header for the next server and
a sender. The owner asked for them in colibri on 2026-12-24. This step adopts
[decision 203](../../decisions/0203-colibri-traces-http-requests.md), whose choices the owner has not
ruled.

## The change

The names that a program reaches:

| Name | What it does |
| --- | --- |
| the field `trace` of a route table | names the program's function that gives the tracer and the instant of a span |
| `server.Trace` | what that function returns |
| `server.RequestContext.trace_context` | gives the request's span as a parent |
| `server.RequestContext.join_trace` | puts the request into its caller's trace |
| `client.RequestSpan` | records one request to another service: `start`, `header`, `end` |
| `colibri.TraceExporter` | holds the tracer and sends its spans: `init`, `poll`, `wait`, `stop`, and the client `http` |
| `colibri.TraceExporterCapacity`, `TraceExporterConfig` | size an exporter, and start it |
| `colibri.TraceExporterEvent` | what `poll` tells the program for its log |
| `colibri.TraceCollector` | reads the address of a collector on this host |

The files are `src/server/trace.zig`, `src/server/router/router_pool_trace.zig`,
`src/client/request_span.zig`, `src/colibri/trace_exporter.zig` and
`src/colibri/trace_collector.zig`, with their tests. No module gets a new edge: `server`, `client` and
`colibri` import stdx already. No limit that exists changes.

`server.RequestContext` grows by 16 bytes, for each entry of a router. No row of `zig build
bench-memory` changes.

## Tests

- `router_trace_test.zig` drives a router and reads the OTLP of its spans: their names, their two
  instants, each way to fail, the requests with no route, and the traces that a request joins and does
  not join.
- `request_span.zig` reads the span of a client the same way, and parses the header.
- `trace_exporter_test.zig` hosts the exporter's client against a collector in memory. The collector
  takes spans, is busy, refuses, says nothing or is away.
- `build/router_check.zig` has a case for a `trace` of another type.
- `examples/server_trace` runs a client, a server and a collector. One trace must hold the client's
  span, the server's and the span of a query, and no span may hold a key or a query string.

Jaeger 2.13.0 took the bytes that the example's collector received. It showed the call, the request and
the query as one trace.

## Mutations

32 mutations, against `zig build test-server`, `test-client` or `test-colibri`. 30 were CAUGHT, three of
them after a new test:

- The router takes a request that the program cancelled for one that did not fail. The mutation ran
  again in another form, which exchanges the program and the peer.
- The exporter ignores a new difference between its clock and the time since 1970.
- The exporter takes an answer longer than its buffer for a failure.

Two were NOT CAUGHT, because no result changes:

- `client.RequestSpan.end` does not look first if the span records. stdx makes the same check.
- `TraceCollector.parse` does not check the digits of the port. `absolute_uri` checks them first, so an
  assertion replaced the check.

## The review of 2026-12-24

A code review of the change found three faults, and each one is corrected:

- `TraceCollector.parse` halted the program on a URL with a password. It returns `CollectorInvalid` now.
- A client's span lost the status of an answer that broke after its head.
- No text said that the loop turns `http` after `poll`. Without that turn, no request goes out until
  the next event. The comment of `poll` and docs/usage.md say it now.

The mutations of the first two are CAUGHT, and are in the count above.

A review for simplicity then changed this:

- `http.uri.origin` and `http.uri.ipv4_address` are new, and `https_origin` and `TraceCollector.parse`
  read an origin through them. The same rules stood in two places before.
- The router asks the program for no instant at the end of a span that the tracer does not keep. The
  mutation that asks anyway is CAUGHT.

One proposal is not taken: a plain pointer in `RequestContext` in place of a `Held`. It leaves padding,
and a context that lends nothing is all zero bits (step 50, sub-step 50c).

## Checks met

Run in an x86-64 Linux container, on main's 69c9603 with the change (66b9f549):

- `zig build test --summary all`: 5,012 of 5,014 tests passed and 2 skipped. It runs the lint,
  `router-check` and the comparison of `bench-memory` too.
- `zig build examples`: passes, on that commit with the moved pins.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build test` after the review, on 304bb80: 5,015 of 5,017 tests passed and 2 skipped.
- `zig build examples` passes on de3cc9c0 too, which has stdx adf62086 and its TOML parser.
- Each example pins de3cc9c0, which holds the change (decision 181).

The tests did not run on macOS there, and `zig build verify` and the benchmarks did not run.
