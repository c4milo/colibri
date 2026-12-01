# Design §8 step 93: a stream route's window opens once it reads, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 184](../../decisions/0184-a-stream-routes-window-opens-once-it-reads.md),
[#173](https://github.com/c4milo/colibri/issues/173)). A stream route that kept every byte of its
body got the h2 window of a route that reads, up to 64 MiB, so a client could send most of it
before the router's 413. No public name changes.

## What changes

- **`admit_body`**, at a request's head, gives a stream route with `on_data` the bound that it
  gives a function route: the least of the Content-Length, the route's `.request_body_max` and
  the router's `request_body_bytes`. It marks the body `opens_on_read`.
- **`router_pool_stream.on_body`** counts the bytes it gives `on_data` and the bytes the route
  holds after the call. When the route holds fewer, it read a byte, and the router calls
  `expect_body` once with the route's own limit, or with no bound. The bytes a route holds are
  those the router keeps and, through a wrapper, those the wrapper's stream stored.
- **`router_pool_body.zig`** gains `opens_on_read`, `form_route` and `held_before_read`, the
  rules of which bound applies to which route. They moved out of `router_pool.zig`, which stays
  under 500 lines.
- A route with `.form`, and a stream route with no `on_data`, open at their head as before.

## Check

`zig build test-server`. In `router_limit_test.zig` the test that pinned a stream route's opening
at its head becomes three:

- at its head, a stream route with `on_data` gets no more than the router holds, a body that ends
  in its first piece gets nothing more, and a route with no `on_data` opens as before;
- once `on_data` reads a byte, the engine gets the route's whole bound, once;
- a route that keeps every byte gets no more, through a wrapper too, until it reads one.

The test engine counts the calls of `expect_body`, so a second opening fails a test.

## What it costs

curl posted 256 KiB to 32 MiB to the test-only server's forms route through
`tools/h2_windows/delay_relay.py`, at a round trip of 50 ms over TLS, on a container of 4 x86-64
cores. The medians of five rounds, in turns with a build of the commit before this step, differ by
2 ms at most: 0.170 s and 0.170 s at 256 KiB, 0.173 s and 0.172 s at 1 MiB, 0.177 s and 0.177 s
at 4 MiB, 0.225 s and 0.227 s at 32 MiB. Decision 184 records the alternative it beat, whose
uploads took up to 3.06 times as long.

## Mutations

Each against `zig build test-server`, each CAUGHT:

- a stream route that reads gets no bound at its head, as before;
- the router never marks a route to open on its read;
- a body that ended still opens the window;
- a route that kept every byte opens the window;
- the kept bytes leave out a wrapper's stored ones;
- the window opens again at each read;
- a stream route with no `on_data` counts as one that reads.
