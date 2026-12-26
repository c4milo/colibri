# Design §8 step 151: a server and a client join the program's own Rotor reactor, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

A program that runs a server beside a client, or beside work of its own, on one thread had to write an
adapter from `.hosted` to Rotor. This step adds the kind `.attached` over TCP and adopts
[decision 205](../../decisions/0205-a-server-and-a-client-join-the-programs-reactor.md).

## The change

| Name | What it does |
| --- | --- |
| `colibri.Server(.{ .reactor = .attached })` | A server on the reactor of the program. Its configuration is `ServerConfig` with `loop` and `group`. |
| `colibri.Client(.{ .reactor = .attached })` | A client on it. Its configuration is `ClientConfig` with `loop` and `group`. |
| `error.LoopNotTicked`, `error.PollersFull` | Why `init` refuses a reactor. |

No name of `.private` or `.hosted` changed.

- `src/colibri/rotor_host_attached.zig` joins an object to the reactor. It holds one Rotor completion for
  each place of the operation table, the task and the poller.
- `src/colibri/pending_sockets.zig` picks the sockets of a turn and counts its events. On `.attached` it stops
  at `sockets_per_turn_max` and at `events_per_half_turn_max`, and the next turn goes on with the rest. On
  the other kinds it takes them all.
- `src/colibri/rotor_host.zig` keeps what both kinds do: open, bind, submit, and turn an event into a
  completion.
- `examples/colibri_attached_rotor/` runs a server, a client, a timer and a long job on one reactor. It has
  no adapter now.

## Tests

`src/colibri/rotor_host_attached_test.zig` runs both objects on one reactor over loopback:

- 40 connections, more than a turn steps, each answered twice.
- A route of the server that makes a request of the client.
- h2 over TLS, and the private key wiped after `deinit`.
- A deadline of the server that ends the wait of a tick.
- Other work that never ends: the objects go on, and a turn that did much gives the whole next tick to
  that work.
- `wake` and `cancel` between two ticks.
- Objects with nothing to do, which let the tick wait as long as the program asked.
- `deinit` that closes the listener, and a second pair that joins the same reactor.
- Each refusal of `init`, which keeps no socket and no key.

Unit tests of `server_pump.zig` and `pending_sockets.zig`, and one with a real client, hold the bound on
the events of a turn.

`zig build colibri-loop-check` compiles each call that `.attached` refuses, and runs each halt.

## Mutations

Each one changed the code in a copy of the tree, and ran `zig build test-colibri`:

| Mutation | Result |
| --- | --- |
| No turn follows an event | CAUGHT |
| The poller forgets the wait of the turn | CAUGHT |
| The poller bounds no tick | CAUGHT |
| The poller stays on the reactor after `deinit` | CAUGHT |
| The listener stays open after `deinit` | CAUGHT |
| A server or a client says `stopped()` with a turn queued | CAUGHT |
| `request`, `cancel`, `wake`, or either `shutdown` asks for no turn | CAUGHT |
| `cancel` takes the instant of the last turn | CAUGHT |
| `init` does not check the clock, or keeps the socket when it fails | CAUGHT |
| A turn steps every socket, starts at the first one again, or forgets what is left | CAUGHT |
| A turn pays nothing, or more than one run may | CAUGHT |
| A turn that left work pays for its operations alone | CAUGHT |
| A read or a step goes on past the last event of its turn, on a server or a client | CAUGHT |
| The events of a turn have no bound, or are not counted | CAUGHT |
| An object with nothing to do, or a handler that ran, asks for a turn at each tick | CAUGHT |
| A `shutdown` that a handler called waits for the next event | CAUGHT |
| A full server takes no connection after a socket frees | CAUGHT |
| A `wake` with a stale handle asks for a turn | CAUGHT |

## Checks met

- `zig build test`, `zig build example-colibri_attached_rotor` and `bash tools/doc_snippets.sh` pass on
  x86-64 Linux.
- `.private` pays nothing for the new kind. A `.private` client on 8 connections sent 2,000 and 10,000
  h11 requests to a `.private` server under callgrind, on x86-64 Linux. The two trees differ by less than
  0.1% in each of 3 runs, about 35,500 instructions a request for both sides together. Rotor ran on epoll
  there, since callgrind 3.22 does not follow io_uring. The numbers are not published (decision 32).
