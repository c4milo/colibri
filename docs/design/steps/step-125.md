# Design §8 step 125: a request has one timer, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

Step 123 opened a tunnel at the WebSocket upgrade, and decision 191 left each deadline of a
tunnel to the program's clock. A route of `server.Router` has no clock. This step builds
[decision 192](../../decisions/0192-a-request-has-one-timer.md), which the owner has not ruled:
the engine keeps one timer for each open request. Step 124, the client's half of the upgrade, was
built after this step.

## Goal

A program sets a timer for a request it holds, and the engine reports once when the timer has
passed. A stream route of `server.Router` sets it through its response, and its `on_timer` runs.
The program's loop sets no timer of its own for it: it calls `on_instant` at `deadline_ns`, as
it does for each deadline (design §4.2).

## The public names

Each name serves a program that holds a request open past its body and must act for its peer at
an instant: a Ping at an interval, the end of a stream at a call's deadline, a bound on its wait
for the peer's Close frame (RFC 6455 §5.5.2, §7.1.2).

- `server.Engine.set_timer(id, after_ns)` sets the timer of request `id`, and null drops it. It
  returns `RequestUnknown` for an id that names no open request. A program that calls the engine
  needs it.
- `server.Event` gains the member `timer`, a `server.Timer` with the request's `id` and its
  `user_data`. The root exports `Timer`. A program whose `switch` over an event has no `else`
  names it.
- `server.Response.set_timer(after_ns)` does the same for a route's request. A route of
  `server.Router` holds no engine, so it needs the call on its response.
- A stream route may declare `on_timer(context, *RequestContext, *State, *Response) !void`. The
  router refuses other parameters at compile time, and `zig build router-check` holds the
  message.

## The change

- `src/server/engine/engine_requests.zig`: an entry holds `timer_ns`, the instant the timer
  passes at. The last instant of the clock, `no_timer`, means no timer, so the field takes 8
  bytes and not 16. The table counts the entries with a timer in `timers`, and `remove` drops a
  request's timer with the request.
- `src/server/engine/engine_state.zig`: each `receive` stores its instant in `received_ns`.
  `set_timer` adds the span to that instant with a sum that saturates, and marks the slot's
  deadline stale, so `deadline_ns` counts the timer from that call.
- `src/server/engine/engine_state_events.zig`: `sooner` gives the sooner of a connection's
  deadline and its requests' timers, and `timer_of` reports the first timer that has passed and
  drops it. Each reads the entries only while `timers` is above 0. A slot's poll asks `timer_of`
  after the connection's own events and before `writable`, over TCP and over QUIC.
- `src/server/response/response.zig`: `set_timer` calls the sink and keeps `timer_set`.
- `src/server/router/router_pool_stream.zig`: at the `timer` event, `run_timer` clears
  `timer_set` and calls `on_timer` when the route declares it and the response has not ended.
  While `timer_set` holds, the router does not end a route with no `next` at the body's end, it
  does not cancel a response that `next` neither wrote nor ended, and it calls `next` no more
  until the timer passes. When the timer has passed and the body ended, `settle` goes on as at
  the body's end (decision 127).
- `src/colibri/server_pump.zig`: a `timer` event steps its request's entry, so a route's bytes
  leave in the same turn.
- Each other `switch` over `server.Event` names `timer`: the test-only servers, the simulator's
  worlds and the two example peers that read every event.

## What the hostile checks reach

The driver of the engine hostile check (step 108) and of the secure one (step 113) gains a
step, `request_timer` (`src/sim/engine_hostile_program.zig`). It sets the timer of a request it
holds, or of a stale id, with a span from `timer_spans`: null, 0, a microsecond, a millisecond,
a second, an hour, and the last instant of the clock.

- After each call that sets a timer, `deadline_ns` must be at or before the timer's instant.
- A `timer` event must name a request whose timer the driver set, at or after its instant. Each
  other one is the violation `TimerWrong`.
- The endpoint ledger of the trace runs sets no timer, so a `timer` event there is the violation
  `TimerUnset`.

`Counts.timers` counts the `timer` events, and each check's test requires it above 0.

| Check | Seeds | Timers | Census CRC-32 |
| --- | --- | --- | --- |
| `--engine-hostile-check` | 256 | 2,100 | `0x0cceafba` to `0x4dce74f1` |
| `--engine-secure-hostile-check` | 256 | 402 | `0x02dbd529` to `0xbaedfc94` |
| `--engine-hostile-check 4096` | 4,096 | 31,426 | `0xe4442103` |
| `--engine-secure-hostile-check 4096` | 4,096 | 6,837 | `0x80e464f3` |

Each census is the same in Debug and in ReleaseSafe, and no run reported a violation. The census
of the first two moved because the driver draws one more step. No other census moves.

The new step changed what each seed draws, and seed `0xb88` of the secure check then failed
with `HonestFailed`. The timer did not cause it: a connection over TLS read a frame after its
close_notify. The commit before this step fixes it, and
[step 113](step-113.md#what-it-found-on-2026-12-19) records it.

## The memory

An entry of the request table grows by 8 bytes, and the table by its count of timers. A TCP
slot grows by 1,024 bytes and a QUIC slot by 816. `server.Engine(.{})` grows from 49,795,072
bytes to 49,824,512. `zig build bench-memory` prints the sizes, and
`docs/performance.md` holds them.

## The cost of one request

`bench/call/run_time.sh` counts the instructions of one h11 request through `server.Engine` and
`server.Router` under callgrind (step 104). The counts below are from its `inside` half, run with
no container on the x86-64 Linux machine of this step, with valgrind 3.22.0, on the commit
before this step and on this step. They are a filter's numbers and no document publishes them
(decision 32).

| Input | Before | This step |
| --- | --- | --- |
| `wrk` | 9,813 | 9,842 |
| `get` | 11,983 | 12,012 |
| `post` | 18,061 | 18,120 |

Each `receive` stores its instant. Each poll of a slot and each read of a slot's deadline
compares the table's count of timers with 0, and a request that ends drops its timer. The judge
has not measured it.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-19.

- `zig build test` passes: the lint, each module's tests and each `-check` step.
- `zig build sim -- --engine-hostile-check` and `--engine-secure-hostile-check`, in Debug and
  with `-Drelease`: the census above.
- `zig build bench-memory`, and `bench/call/run_time.sh`'s `inside` half with no container: see
  above.
- Not run: `tools/ci.sh`, the interop scripts, and `zig build sim -- --hostile-from`.

Mutations, each measured against `zig build test-server`, and each CAUGHT. The tests are in
`engine_requests.zig`, `engine_timer_test.zig` and `router_timer_test.zig`.

| Where | Mutation, each alone |
| --- | --- |
| The request table | A second timer does not drop the first. A request that ends keeps its timer's count. Null sets a timer of zero. A timer at the end of the clock counts |
| `set_timer` | It reads the span as an instant. Its sum wraps. It leaves the slot's old deadline in the heap |
| `receive` | It does not keep its instant |
| `timer_of` | A timer passes a nanosecond late. A timer passes at the next poll. A timer that passed stays set. The event carries no `user_data` |
| `sooner` | The deadline takes the first timer, or the latest, and not the soonest |
| A slot's deadline | It counts no timer, over TCP and over QUIC |
| A slot's poll | It reports no timer, over TCP and over QUIC |
| `Response.set_timer` | It does not mark the response. It marks it for null. It sets no timer. The sink passes a span of its own |
| The router at a `timer` event | It drops the event. A timer that passed still holds the response. `on_timer` runs after the response ended. It ends the response while the body is open. It does not go on after `on_timer`. A failed `on_timer` is not acted on |
| The router at the body's end | It ends a response that waits for its timer. It cancels one. It calls `next` again and again while the timer is set |

Five more ran against `zig build test-sim-run`, which runs both hostile checks and the trace
runs, and each is CAUGHT:

- the engine reports a timer a millisecond early;
- `set_timer` leaves the slot's old deadline in the heap;
- a timer that passed stays set;
- the endpoint ledger takes a timer that no program set;
- the engine counts a span from its start and not from its last `receive`.

Three conditions changed no behaviour under a mutation, so they went: a test of the ended
response in `run_timer`'s second condition, and the tests of `no_timer` in `timer_of` and in
`sooner`, which the count of timers and the clock's last instant make redundant.

## What is open

- The owner has not ruled decision 192.
- No example sets a timer yet. It comes with the WebSocket example, whose server sends a Ping at
  an interval. `docs/usage.md` states the rules in prose until then.
- The release that holds this step breaks a dependent whose `switch` over `server.Event` has no
  `else`.
