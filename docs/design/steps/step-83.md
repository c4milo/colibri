# Design §8 step 83: a route names the most bytes of its request body, 2026-11-29

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 178](../../decisions/0178-a-route-names-the-most-bytes.md),
[#170](https://github.com/c4milo/colibri/issues/170)). The owner: "Let callers define per route
the max upload limit." A stream route's body had no limit, so a route that took an upload read
as many bytes as a client sent.
- **The public name.** A route's options gain `.request_body_max`, a `?u64` whose default is
  null, beside `.path` and `.query` (`router_call.RouteOptions`). A route of an upload, such as
  `examples/server_form.zig`'s, names it. No type and no call is added.
- **What the router does.**
  - At the head, after the middleware ran, a request whose Content-Length states more than the
    limit gets 413, and the route gets no call. A Content-Length that no `u64` holds counts as
    the most.
  - At each body event it adds the event's bytes to the entry's count, and past the limit it
    answers 413, or cancels a response whose head went out (decision 163).
  - A route with no option is as before.
- **What it costs.** The entry holds the count, 8 bytes. A route that names no limit compiles
  no count and no check.
- **The checks**, on x86-64 Linux on 2026-11-29:
  - `src/server/router/router_limit_test.zig`: a stream route reads a body of the limit, and
    one byte more gets 413 with no call for it; a Content-Length of the limit is taken, one
    more gets 413 at the head, and one that no `u64` holds too; a route with no option takes a
    longer body; the count starts again with each request of an entry; a function route gets
    the smaller of its limit and the entry's memory.
  - `zig build test-server` passed 809 tests and skipped 1.
  - Mutations of `router_pool.zig`, each measured against `zig build test-server`: 8, each
    CAUGHT. The check at the head or in the body removed, or made `>=`; the count holding the
    last event alone; the count not reset; a length that no `u64` holds read as 0; a request
    with no Content-Length read as the most.
  - `tools/forms_interop.sh`'s route `POST /small` takes 1,024 bytes: curl's form of 5,000 bytes
    gets 413 over h11 and h2.
