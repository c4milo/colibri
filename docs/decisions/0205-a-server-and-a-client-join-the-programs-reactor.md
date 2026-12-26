# Decision 205: an `.attached` server or client joins the program's own Rotor reactor

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-26, who approved a written design of it: a program puts its servers, its
clients and its own work on one loop of one thread. This decision amends
[decision 159](0159-colibriclient-and-colibriserver-take-a-host.md), which kept every Rotor type out of
colibri's public API. Design §8 step 151 adopts it over TCP, and
step 152 over QUIC. [Decision 207](0207-the-option-reactor-names-who-runs-it.md) named the kind `.attached`, which was
`.shared` first.

Context:

- Programs run several parts on one thread: a server, a client of another service, a database pool and
  jobs of their own. None of them may hold a lock or a second thread.
- `.private` cannot do that, because `run` keeps the thread until `shutdown`.
- `.hosted` can, and each program then writes the same adapter to Rotor. The one of
  `examples/colibri_attached_rotor/` was 140 lines, and it is easy to get wrong: it owns the descriptors,
  the cancels and the wait of each tick.
- Rotor's reactor has what such a program needs since decision 159: scheduling groups with shares, tasks,
  and pollers that bound the wait of a tick.

## The choices

1. **A third kind, `.attached`, stands beside `.private` and `.hosted`.** `colibri.Server(.{ .reactor = .attached })`
   and `colibri.Client(.{ .reactor = .attached })` take `reactor.shared()` and a scheduling group in their
   configuration. `.hosted` stays as it is, so a program on libuv, libxev or `std.Io` loses nothing.
2. **Only a build with `.rotor = true` has it.** Without Rotor, the kind does not compile, and the message
   names the line to add. So the API of a program that passes no Rotor still names no Rotor type.
3. **The program ticks the reactor.** An object registers one task, which takes a turn, and one poller,
   which bounds the wait of the tick at the object's next deadline. The events of the object end inside the
   tick, and never come back to the program.
4. **A turn has two bounds.** It steps at most `sockets_per_turn_max` sockets. Each half of it, the read
   of the engine's or the pool's events and then the steps, handles at most `events_per_half_turn_max`
   events, since an event can run a route or a handler of the program. The sockets go in rounds: a round
   holds the ones that waited when it began, and the next turn goes on with the rest of it. So a busy
   socket never keeps another one from its step. A turn that leaves work asks for another one at once,
   behind the tasks that already wait. The bounds apply to `.attached` alone, since the other kinds have
   nothing to give way to.
5. **A turn pays for its work.** It charges its group one unit for each operation that it wrote, and one
   for each datagram that it took. A turn that left work reached a bound, so it pays the most that Rotor
   takes for one run. A group that has to send units waits while the other groups run, so the shares hold for the
   work and not for the count of turns.
6. **A call between two ticks asks for a turn.** `request`, `cancel`, `wake`, `set_destination` and
   `shutdown` queue the task, so the next tick does not wait. `cancel(id)` takes the reactor's instant.
7. **`stopped()` is false while a turn is queued,** because the reactor still names the object's memory.
   `deinit` before `stopped()` halts, as on `.hosted` (decision 159, rule 2), and so does a call that
   asks for a turn after `deinit`.
8. **A full reactor halts the program,** with a message that names `Options.operations`. The program
   sizes the reactor from each object's `operations_max`, so a full one is an error of the program, and not
   of a peer (decision 187).
9. **`init` refuses a reactor that is not ready:** `error.LoopNotTicked` before its first tick, when its
   clock has no reading, and `error.PollersFull` when it has no place for the object's poller.
10. **Datagrams wait for a turn.** A datagram can bring a request, and a request runs a route. So the tick
    only queues the event of each datagram, and a turn takes at most `datagrams_per_turn_max` of them
    before its sockets. The datagrams of a turn handle at most `events_per_half_turn_max` events too. The
    bytes stay in the receive buffer that the kernel wrote, so nothing is copied. While every buffer is in
    use, the kernel keeps what arrives, and drops what its queue cannot hold.
11. **A full reactor loses a datagram, and does not halt.** Choice 8 holds for each other operation. A
    lost datagram is what a network does too, and QUIC sends its content again (RFC 9002 §6).
12. **An object that opens a UDP socket holds one buffer group of the reactor.** Rotor has 16 of them and
    takes none back, so `init` returns `error.BufferGroupsFull` for one more. A program that makes such
    objects again and again on one reactor uses them up. An `init` that fails after it took a group
    keeps that group too.
13. **An `.attached` server may serve HTTP/3 alone,** with `.tcp_connections = 0`. It opens a UDP socket and no
    listener. So a program can give HTTP/3 a reactor and a thread of its own. `.private` still needs a TCP
    connection, since no program asked for more. With port 0, a socket without SO_REUSEPORT finds the
    port. With the option, Linux may choose a port that another server of the user holds.
14. **A trace exporter may have the kind `.attached`.** `colibri.TraceExporter(.{ .reactor = .attached })` runs its
    client on the reactor, so a program with traces needs no adapter for that client alone. The program
    still calls `poll`, since the exporter reads no date (non-negotiable 3). The default stays
    `.hosted`, so no program changes. Design §8 step 154 adopts it.
15. **A server that shuts down closes its listener once no accept holds it.** With an open listener the
    kernel completes the connect of a new peer, which then waits for a server that never takes it, up to
    the 30 seconds of `drain_ns`. This holds for `.private` too. A `.hosted` server's program closes its
    own listener.

## The limits

| Limit | Value | Why |
| --- | --- | --- |
| `sockets_per_turn_max` | 32 | Half of the 64 tasks that Rotor starts in a tick. With more connections than that, a turn over all of them would hold the thread for as long as they all need. |
| `events_per_half_turn_max` | 96 | One answer of a database can wake every request that waits. A step of a small request takes two or three events, so 32 sockets with one each fit. |
| `datagrams_per_turn_max` | 32 | To open a datagram costs about as much as a small step of a TCP socket, so the two bounds are the same. |

## What it beat

- **An adapter of `.hosted` that colibri exports.** The program would still call `turn` and `complete`,
  own the descriptors and compute each wait.
- **The adapter inside Rotor.** Rotor would then know HTTP's sockets and deadlines, and it names no
  protocol.
- **A loop library of its own between the two.** It would hold these same lines, and each program would
  pin one more package.
- **`.attached` in place of `.hosted`,** as decision 156 had it. A program on another loop could not use
  colibri.
