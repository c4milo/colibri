# Decision 184: a stream route's window opens once it reads

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-01 (design §8 step 93). It amends ruling 3 of
[decision 179](0179-h2-grows-its-receive-windows-from.md) as amended, for a stream route with
`on_data`.

Issue [#173](https://github.com/c4milo/colibri/issues/173) found that a stream route which keeps
every byte of its body until the body ends got the window of a route that reads as the bytes
arrive. At the route's head, the router opened the h2 stream's window to the route's whole bound,
64 MiB for a route with no `.request_body_max`. The kept bytes fill the router's
`request_body_bytes`, and the router then answers 413. By then a client may have sent most of the
64 MiB, which colibri reads and drops. Memory stays bounded, and the cost is bandwidth.
connect-zig's unary methods are such routes.

Decision 179 holds that colibri holds none of a body's bytes, so a window guards no memory of
colibri's. That is true of the engine. The router holds a function route's body, and the bytes
that a stream route keeps, in `request_body_bytes`. The router chose the window from the kind of
route alone, and it cannot tell a route that reads from one that keeps.

The ruling: a stream route with `on_data` gets, at its head, the window that a function route
gets: the least of the Content-Length, its `.request_body_max` and `request_body_bytes`. Once a
call of `on_data` reads a byte, the router opens the window to the route's whole bound, as
decision 179 did at the head. A route that keeps every byte never reads one before the body ends,
so its window never passes what the router holds.

- A byte counts as read when the route holds fewer bytes after the call than the router gave it:
  the bytes it kept, and through a wrapper the bytes that the wrapper's stream stored.
- The router opens the window once. A body that ended needs no more.
- A route with `.form`, whose bytes the router reads itself, and a stream route with no `on_data`,
  whose body the router drops, open at their head as before.

## What it costs

The owner asked for numbers before the ruling. curl posted 256 KiB to 32 MiB to the test-only
server's forms route through `tools/h2_windows/delay_relay.py`, with a round trip of 50 ms, over
TLS. The route reads through `on_data`, and its `request_body_bytes` is 8 KiB. Medians of five
rounds, in turns in one run, on a container of 4 x86-64 cores:

| Upload | The window opens at the head | It opens once `on_data` reads |
| --- | ---: | ---: |
| 256 KiB | 0.170 s | 0.170 s |
| 1 MiB | 0.173 s | 0.172 s |
| 4 MiB | 0.177 s | 0.177 s |
| 32 MiB | 0.225 s | 0.227 s |

curl sends its first DATA frame with the head, inside the window of 65,535 bytes that each stream
starts with. So the first call of `on_data` comes in the same round trip as the head, and the
window opens as early as before.

## What it does not catch

A route that reads its first piece and then keeps every byte gets the whole window. Such a route
changes its behavior on purpose, and the router reads the first piece alone.

## Alternatives

- **Credit that follows the route's reads.** colibri gives h2 credit back for a byte only once the
  route reads it, as the client does with `hold_credit`, and the window grows from there by
  decision 179's rule. It is right for every route, with no guess. It lost on the numbers: the same
  uploads took 1.61, 2.19, 2.76 and 3.06 times as long, 2 to 9 more round trips, as each window
  grew from 65,535 bytes. Ruling 3 as amended rejected that growth for a server's streams.
- **A route option, `.buffers_body = true`.** The route says that it keeps its body, and the router
  then bounds its window as a function route's. It costs nothing, but each program must know to
  set it, and a route without it keeps the hole. The owner found it a patch over the design.
- **No change.** Memory stays bounded, and each request of such a route may cost 64 MiB of
  bandwidth.
