# Decision 192: a request has one timer

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

**The owner has not ruled this decision.** Design §8 step 125 adopted it on 2026-12-19, and the
owner may change it or refuse it. It extends
[decision 191](0191-websocket-over-an-http11-upgrade.md).

A dependent needs it. Connect over WebSocket gives each call a deadline that the server holds.
When the deadline passes, the server sends the end of the stream with the code
`deadline_exceeded`, and then a Close frame. A server also sends Pings at an interval, and it
bounds its wait for the peer's Close frame. Decision 191 left each of these to the program's own
clock. A route of `server.Router` has none: the router passes it no instant, and a program on
`colibri.Server` holds no loop. So a route could not end a call whose peer sends nothing.

[Decision 199](0199-a-program-wakes-a-request-that-waits.md) changes one part, on 2026-12-22: a
route whose `next` wrote at each call of one event, under its timer, runs again with no wait for
the timer.

## The choices

1. **The engine keeps one timer for each open request.** `server.Engine.set_timer(id, after_ns)`
   sets it, and null drops it. A second call replaces the timer. The timer ends with the
   request.
2. **The span counts from the engine's last `receive`.** `set_timer` takes no instant. A program
   calls it while it handles an event, and that event came from a `receive` at an instant. The
   sum saturates. A timer at the last instant of the clock is no timer, since no call reaches
   that instant.
3. **The timer is a deadline of the engine.** colibri sets no timer of a loop (design §4.2), and
   this one is no exception: `deadline_ns` counts it from the call that set it. The program
   calls `on_instant` at that instant, as for each deadline. The next `receive` then reports
   `server.Event.timer`, a `server.Timer` with the request's id and its word. The event comes
   once, at the timer's instant or later (decision 110).
4. **A route sets the timer through its response.** `server.Response.set_timer(after_ns)` sets
   it, and a stream route's `on_timer` runs once when it has passed. No call comes after the
   response ended. A route sees no clock, so a route that counts time adds the spans of the
   timers that passed.
5. **The router holds a response that waits for its timer.** Once the request body ended, the
   router ends the response of a route with no `next`, and it cancels a response that `next`
   neither writes nor ends (decision 127). It does neither while the response's timer is set.
   When the timer passes and `on_timer` sets none, the router goes on as at the body's end. A
   route with no `on_timer` gets no call there.
6. **The timer holds for h11, h2 and h3,** and for a tunnel as for each other request.

## What it beat

- **A timer of the program's own loop.** `colibri.Server` gives a route no loop, and a route of
  `server.Router` reads no instant. Each dependent would keep a clock beside colibri's deadlines.
- **An instant in each callback.** A route could compare two instants, but a peer that sends
  nothing brings no event, so no callback would run when the instant passes.
- **A deadline of decision 110 on a tunnel.** Such a deadline cancels the request, which closes
  the connection with no last frame. The protocol in the tunnel must send its peer an end of the
  stream and a Close frame (RFC 6455 §7.1.2).
- **A span that counts from the engine's next `receive`.** The step built this first.
  `colibri.Server` reads the engine at a completion or at a deadline alone, so a timer could
  start long after the call that set it.
- **Several timers for one request.** A route that needs two instants keeps both in its state,
  and sets the timer to the sooner one.
- **An optional instant in each entry.** It takes 16 bytes. The last instant of the clock as "no
  timer" takes 8.

## What it costs

- Each open request's entry holds 8 bytes more: 1,024 bytes for each TCP slot and 816 for each
  QUIC slot. The table of `docs/performance.md` holds the sizes.
- The engine stores the instant of each `receive`. Each poll of a slot compares the count of its
  timers with 0, and so does each read of a slot's deadline. Design §8 step 125 holds the
  instructions of one request.
- `server.Event` gains the member `timer`. A program whose `switch` over an event has no `else`
  does not compile until it names `timer`, so the release that holds this decision breaks such
  a program.
- A program's loop must call `on_instant` at `deadline_ns`, as it does for each other deadline.
  A loop that wakes only for bytes never reports a timer.
