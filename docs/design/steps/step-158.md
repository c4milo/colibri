# Design §8 step 158: a refused request ends in the next turn, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

A connection refuses a request when it writes it, for example when a header value has a line break. It then ends
the request as `.invalid` and writes no byte. So no completion follows, and `colibri.Client` waited with the end
unreported: `on_finished` came with the next completion or deadline of any request. With no other request and no
deadline it never came.

A program found it on `.attached`. It has the same cause on each kind of `reactor`, and over h11, h2 and h3.

## The change

- `client.ConnectionPool.has_unreported_end` tells whether an exchange ended and `receive` has not reported it.
  A program that drives a pool itself needs it for the same reason ([usage](../../usage.md)).
- A turn of `colibri.Client` asks it once, after the last write. When the answer is true, the turn asks for the
  next one at once.
- A pool whose last `receive` reported nothing, and which has sent nothing since, answers with one compare. So an
  idle turn costs no scan of the exchanges.

## Tests

`fake_host_wait_test.zig` refuses a request on an open connection over each protocol, and requires the next turn
to be asked for at once and to report the end.

| Mutation | Verdict |
| --- | --- |
| The turn does not ask the pool | CAUGHT |
| The pool does not look at the QUIC connection | CAUGHT |
| The pool does not look at the TCP connections | CAUGHT |
