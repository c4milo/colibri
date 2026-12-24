# Decision 203: colibri records HTTP requests as OpenTelemetry spans, and sends them to a collector

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner asked on 2026-12-24 for the traces of HTTP requests in colibri, so that each program that
uses colibri does not write them again. **The owner has not ruled the choices below.** Design §8 step
148 adopted them, and the owner may change or refuse each one.

A *trace* is the tree of the operations that one request caused, also in other programs. A *span* is
one operation of it, with its start and its end. A *collector* is the program of OpenTelemetry that
takes spans from the programs of its host and sends them to where people read them. stdx's module
`trace` makes spans and encodes them. It knows no HTTP and sends nothing.

## The choices

1. **The router makes the span of a request.** A route table may have a field `trace`, beside
   `middleware`. Every request then has one span, also a request that the router answers itself with
   404, 405, 501 or 503.
2. **`trace` is a function of the program.** It takes the program's context and gives a
   `?server.Trace`: the tracer and the instant. The router calls it at the start of each span, and at the
   end of each one that the tracer keeps. So colibri still reads no clock (non-negotiable 3), and null
   switches the traces off while the program runs.
3. **A table with no `trace` pays 16 bytes a request.** `server.RequestContext` has one type for each
   table, so it always holds the place of the span. The entry holds no span and no call runs.
4. **A request starts a new trace, unless the program joins it to its caller's.**
   `ctx.join_trace(traceparent)` does that. colibri never reads the header by itself: who names a trace
   can put spans into the trace of another person, or switch the recording off (W3C Trace Context §7).
   Only the program knows whom it trusts.
5. **`ctx.trace_context()` is the parent of what a route does,** such as a query or a request to
   another service.
6. **`client.RequestSpan` is a value beside a request.** It records the request and gives the
   `traceparent` header. The program adds the header, because a server of another company learns the IDs
   from it.
7. **A span holds names and codes.** A server's span has the method, the route's pattern, the status
   and why the request failed. A client's span has the method, the server's name and port, the status
   and the failure. OpenTelemetry also asks for `url.path`, `url.scheme` and `url.full`. colibri leaves
   them out on purpose, because a path or a query can hold a secret or name a person. A method that
   OpenTelemetry does not list becomes `_OTHER`, so a stranger cannot make a new name for each request.
8. **The status of a span follows OpenTelemetry.** For a server, 5xx is an error, and so is a request
   that the program cancelled. A 4xx and a client that left are not. For a client, 4xx is an error too.
9. **`colibri.TraceExporter` sends the spans** as OTLP, protobuf over HTTP/1.1. It holds the tracer and
   a `.hosted` client, which the program's loop drives beside its server. `follow` starts and ends the
   requests, and tells the program what to log. It uses no thread and no lock.
10. **The collector is on the same host.** `colibri.TraceCollector.parse` takes `http://`, an address of
    127.0.0.0/8 or `[::1]`, and a port. The connection has no TLS, so another address is refused. The
    collector holds the encryption and the password for the way out.
11. **A collector that is away stops nothing.** A request goes out five times, one second apart, and then
    its spans are lost. A full ring loses spans too. `follow` gives each of both to the program once.

## The limits

`src/colibri/constants_limits.zig` holds them:

| Limit | Value | Why |
| --- | --- | --- |
| `trace_ring_bytes_default` | 1 MiB | spans that wait for one second at a few thousand requests a second |
| `trace_batch_bytes_default` | 256 KiB | the body of one request |
| `trace_resource_bytes_max` | 512 | the name of the service, at stdx's 255 bytes, and its framing |
| `trace_answer_bytes_max` | 1,024 | the collector's answer, whose status is all that counts |
| `trace_interval_ns` | 1 s | between two looks for spans |
| `trace_timeout_ns` | 10 s | OTLP's own default |
| `trace_attempts_max` | 5 | sends of one request |

`TraceExporterCapacity` lets a program choose the first two.

## What it beat

- **A middleware that a program names.** A middleware runs for a matched route alone, so the 404s and
  405s have no span. Its `on_finished` also comes before the last middleware ended.
- **Spans in `server.Engine`.** The engine knows no route. A span whose name has no route groups nothing,
  and the path in its place can hold a secret.
- **A clock in the route table.** `ctx.now_ns()` is the instant of the event. A route that computes for a
  long time inside one event would have a span of no length.
- **The header read by default, with a setting that switches it off.** A public server would let strangers
  in until its operator learns of the setting.
- **The client adds the header to each request.** The program could not keep its IDs from a server that it
  does not trust.
- **A package of its own over colibri.** The router's span needs a place in the entry, which a package
  cannot add.
- **A connection with TLS to a collector elsewhere.** Each program would then hold the password of the
  store of the spans.

## What stays unbuilt

Each one waits for a program that needs it: an exporter for the `.private` kind, whose loop runs one
object; `tracestate`; a last send when the program stops, so up to one second of spans is lost; and
metrics.
