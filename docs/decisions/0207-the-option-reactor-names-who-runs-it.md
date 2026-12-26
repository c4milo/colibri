# Decision 207: the option `reactor` names who runs the reactor of a server or a client

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-26. This decision amends ruling 1 of
[decision 156](0156-colibriclient-and-colibriserver-run-on-a.md) and [decision 159](0159-colibriclient-and-colibriserver-take-a-host.md),
which gave the kind as a second argument. Design §8 step 156 adopts it.

Context:

- `colibri.Server(.{}, .shared)` did not say what is shared. A reader could think of threads that share
  data, which colibri's objects never do.
- Each kind runs on a reactor: an event loop that waits for the system and runs what is ready. What
  differs is who runs that reactor, and who gives the object its events.

The choices:

1. `colibri.Server` and `colibri.Client` take one argument, and its field `reactor` is one of three:

   | Value | Who runs the reactor |
   | --- | --- |
   | `.private`, the default | colibri makes its own on Rotor, and `run` runs it. |
   | `.attached` | The program owns a Rotor reactor and ticks it. The object joins it. |
   | `.hosted` | The program does the I/O, on any loop. |

2. `colibri.ServerOptions` is new. It has the fields of `server.Capacity`, and `reactor`.
3. `ClientCapacity` is `ClientOptions`, and `TraceExporterCapacity` is `TraceExporterOptions`, since each one
   now holds more than sizes. The exporter's field `kind` is `reactor`. Its default stays `.hosted`.

Alternatives that lost:

- `.shared`: the reason above.
- `.reactor` as the name of the kind: each kind has a reactor.
- `.attached` alone as a second argument: it does not say to what.
- A prefix, as in `.reactor_attached`: the field says the same, and each value stays short.

Cost: every program changes the line that names its server or its client.
