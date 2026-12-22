# Decision 199: a program wakes a request that waits

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

**The owner has not ruled this decision.** Design §8 step 144 adopted it on 2026-12-22, and the
owner may change it or refuse it. It extends [decision 192](0192-a-request-has-one-timer.md), and
answers https://github.com/c4milo/colibri/issues/130.

A route may need something that the program gets later: a row of a database, the reply of another
server, or a change that a live stream reports. The route returns, the loop goes on, and the
program then has to run the route again. Before this decision only the peer or the request's timer
ran a route again, so a route polled with its timer.

## The choices

1. **A request has a handle that outlives it.** `ctx.handle()` returns a `server.RequestHandle`:
   the router's entry, and a generation that advances when the request finishes. It is 64 bits, so
   a program keeps it as one word (`token`, `from_token`). A handle of a request that ended names
   nothing. The word 0 names no request.
2. **`wake` runs the route's `next` again.** `server.Router.wake`, and `wake` of a
   `colibri.Server` of each kind, return whether the request is open. Several calls before `next`
   runs bring one run.
3. **The wake is an event of the engine.** `server.Engine.wake(id)` marks the request, and a later
   `receive` reports `server.Event.wake`. So a route may wake another request, or its own, and no
   route runs inside another.
4. **The timer still holds the response.** Decision 127 cancels a response that a route neither
   writes nor ends after the body's end, and decision 192 excepts one whose timer is set. This
   decision adds no exception. So each wait has an end that the route chose.
5. **`ctx.now_ns()` is the instant of the event that the callback handles.** A route adds a span
   to it for a deadline that it gives to something else. colibri still reads no clock.
6. **The router wakes a route that has more to write.** One event calls `next` at most
   `response_pieces_max` times. A route that wrote at each call, under a timer, then waited for
   its timer with no `writable` to come. The router now wakes it. This changes what decision 192
   did.

## What it beat

- **A route that runs inside the call of `wake`.** A route could then run inside another one, or
  inside itself.
- **The `RequestId` as the handle.** It names a request of the engine, and finding the router's
  entry by it takes a search. It is 16 bytes, and a database's completion often carries 8.
- **A wait with no end.** A program that loses a completion would hold the request, its entry and
  its connection for good.
- **A callback that takes the program's event.** The handler that waits reads what it waits for
  from the program's own state, so `wake` alone is enough. A handler that a build step turns into
  a state machine also needs `wake` alone.

## What it costs

- `server.Event` gains the member `wake`. A program whose `switch` over an event has no `else`
  does not compile until it names `wake`, so the release that holds this decision breaks such a
  program.
- Each poll of a slot compares the count of its wakes with 0. A request's entry keeps its size, and
  each connection's table grows by one count. `docs/performance.md` holds the sizes.
- A request context holds 16 bytes more: the handle, and a pointer to the engine's instant.
