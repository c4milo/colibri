# Design §8 step 166: a fetch reads the clock before its first turn, 2026-12-28

[Design §8, the build plan](../../design.md#8-build-plan)

The loop of a `.private` client keeps the instant of its last tick, and a pass takes its turn at that
instant. The loop does not tick between two calls of `fetch`. So the first turn of a `fetch` had the
instant at which the `fetch` before it ended.

With `timeouts.read_ns` ([decision 206](../../decisions/0206-a-client-has-a-read-timeout.md)), the time
of the new request started at that old instant. When the pause between the two calls was longer than the
timeout, the timeout had ended by the next tick. The client then closed a connection that still worked. A
POST ended `closed`, because the pool never sends it twice.

## The change

- `client_loop.begin` ticks once with no wait when an earlier `fetch` made the loop. The tick reads the
  clock, and the driver gets a completion for each operation that ended in the pause.
- `fetch` and `run` call `begin` before their first turn, and now `deinit` does too when it stops the loop.
- Each such call makes one more tick, which is one system call on Linux. The cost of a pass does not change.

No public name changes. `.attached` and `.hosted` do not change. The program's reactor gives `.attached`
the instant of each turn, and the program passes it to `.hosted`.

## What stays

- A handler that blocks the loop for longer than `read_ns`, and then makes a request in the same turn, can
  still see that request end at once. The turn keeps the instant at which it started.
- A request that was sent before the pause, and got no byte in it, keeps its time. The pause counts, because
  the server sent nothing.
- Over QUIC, a connection that the server dropped in the pause, after its idle timeout (RFC 9000 §10.1), can
  still take the next request. A POST on it ends `closed` after one more idle timeout. It did so before this
  step too.

## Tests

`src/colibri/client_fetch_test.zig`, on 127.0.0.1, with a read timeout of 1 s and a pause of 1.2 s:

- A `fetch` of a POST after the pause gets its answer on the connection of the first `fetch`.
- A POST made after the pause gets its answer from `run`, and from `deinit`.
- An answer that arrives in the pause goes to its request.

Mutations, against `zig build test-colibri`:

- `begin` does not tick when the loop exists: CAUGHT. The POST ends `closed`.
- `deinit` does not call `begin`: CAUGHT. The POST ends `closed`.
- The tick of `begin` drops its events: CAUGHT. The run does not end, and the watchdog halts the test.

## Checks met

Run in an x86-64 Linux container:

- `zig build test`: passes.

No test makes the tick of `begin` fail. No Mac ran the tests, and no benchmark ran.
