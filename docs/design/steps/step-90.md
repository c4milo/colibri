# Design §8 step 90: a hosted turn says when the program may act, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 183](../../decisions/0183-a-turn-returns-now-when-the-program-may-act.md),
[#158](https://github.com/c4milo/colibri/issues/158)). The example `colibri_hosted` halted when
its client's turn finished the last exchange, because the example then waited on the server's next
deadline. A `.hosted` turn now returns `.now` when the program may have something to do, and a
host can convert any `Wait` into a wait of at most its loop's limit.

## The names that change

- `colibri.Wait` gains `timeout_ns(wait, now_ns, max_ns) u64`, which a program's loop calls before
  it waits. The root's test lists it.
- No other public name changes. `Turn.wait` takes the value `.now` in two more cases.

## What changes

- **The client.** A turn that called the program's `on_finished` or `on_connected` returns `.now`.
  `client_loop.turn` clears the mark `handler_ran` at its start, `handle` and `finish` set it
  when the handler's function ran, and `wait` reads it. The erased handler's `on_finished` and
  `on_connected` return whether the program's function ran. The end of a `fetch` sets the mark
  too (2026-12-26). Before that, each `fetch` returned up to 50 ms after its answer. The test
  `decision 183: the end of a fetch makes the host turn again at once` without the line of
  `finish` that sets the mark: `CAUGHT`.
- **The server.** `server_loop.wait` returns `.now` while a `shutdown` waits for a turn to pass it
  on: a route, or another thread, asked for it after the start of the turn.
- **colibri's Rotor host** calls `Wait.timeout_ns` with `stop_wait_ns_max` in place of its own
  `wait_of`, whose test moves to `host.zig`.
- **The usage guide**, in "What the host does", states two rules: read what your handler changed
  before you wait, and cap each wait at your loop's limit.
- **`examples/colibri_shared_rotor/`** calls `timeout_ns` with its tick's longest wait, and the
  usage guide quotes the line.
- **The tests.** `fake_host_pair_test.zig` splits into its fixture,
  `fake_host_pair_test_support.zig`, and its tests, so that `fake_host_wait_test.zig` runs over the
  same fake host. The fixture records each round's waits, and holds a route `/stop` that asks the
  server for `shutdown`.

## Check

`zig build test-colibri`, with three new tests in `fake_host_wait_test.zig` and one in `host.zig`:

- a client's turn that called `on_finished` returns `.now`, and a quiet turn after it does not;
- a client's turn that called `on_connected` returns `.now`;
- a server's turn in which a route asked for `shutdown` returns `.now`;
- `timeout_ns` gives 0 for `.now`, the time to the instant, and at most `max_ns`.

## Mutations

Each against `zig build test-colibri`, each CAUGHT:

- a client's turn ignores that its handler ran;
- `on_finished` does not mark the turn;
- `on_connected` does not mark the turn;
- a turn does not clear the mark;
- a server's turn ignores a `shutdown` asked in it;
- `timeout_ns` waits `max_ns` for `.now`;
- `timeout_ns` does not cap an instant;
- `timeout_ns` waits no time for `.none`.
