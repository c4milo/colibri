# Decision 183: a turn returns `.now` when the program may act

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-01 (design §8 step 90). Issue
[#158](https://github.com/c4milo/colibri/issues/158) showed a trap in the `.hosted` kind of
[decision 159](0159-colibriclient-and-colibriserver-take-a-host.md). The example
`colibri_hosted` turned both objects, and then waited for the `Wait` that the turns returned. Its
client's turn had finished the last exchange, so no completion was left to come. The `Wait` named
the server's next deadline, which is longer than Rotor waits in one tick, and Rotor halted. A
`Wait` says what colibri needs next. It does not say what the program's handler changed in the
turn. The owner asked how to keep users out of the trap, and ruled four points:

1. **A client's turn that called the program's handler returns `.now`.** `on_finished` and
   `on_connected` can change what the program waits for. The host then turns again at once, and
   the program reads its state before it waits. The next turn calls no handler, so it returns its
   own `Wait`. A turn that ends a `fetch` returns `.now` too, although no handler runs: the
   program that called `fetch` waits for that end.
2. **A server's turn in which a route asked for `shutdown` returns `.now`.** A turn passes a
   `shutdown` on at its start. A `shutdown` that a route asked for after that start waited for
   the next turn, which came at the next completion or deadline. On `.hosted` that may never come.
   On `.private` it took up to `stop_wait_ns_max`, 50 ms. The server's `wait` now returns `.now`
   until a turn passes the `shutdown` on. A client's handler that asks for `shutdown` runs in a
   turn that point 1 already ends with `.now`.
3. **The usage guide states two rules of a host.** Read what your handler changed before you
   wait. And you may turn before the instant that a `Wait` names, so cap each wait at the longest
   wait that your loop takes at once.
4. **`Wait.timeout_ns(now_ns, max_ns)`** converts a `Wait` into how long a host waits: 0 for
   `.now`, the time left to the instant for `.at_ns`, and `max_ns` for `.none`, each at most
   `max_ns`. colibri's own Rotor host calls it with `stop_wait_ns_max`, in place of its own
   `wait_of`. `examples/colibri_shared_rotor/` calls it with its tick's longest wait.

## What it costs

- One more turn after each client turn that called the handler. That turn has no new
  completion: it reads the pool's events, steps no socket, and returns.
- One atomic load in each server `wait`.

## What it does not change

- The operations, the completions and the kinds of decision 159 stay as they are.
- `.none` still means that the host waits for the next completion. `timeout_ns` gives `max_ns`
  for it, since a turn before a completion is harmless.

## Alternatives

- **The program checks its state after each turn, and colibri has no rule.** The example of #158
  was written with care and still missed it. A rule in colibri covers each program, for one turn.
- **Each turn that called a route returns `.now` too.** It lost for the server: a busy server runs
  a route in most turns, so it would turn twice for each turn of work. A server's program seldom
  waits on what a route did, and a route that asks for `shutdown` is point 2.
- **colibri caps `.at_ns` at a limit of its own.** It lost: the cap belongs to the host's loop,
  which colibri does not know. `timeout_ns` takes the cap as an argument.
