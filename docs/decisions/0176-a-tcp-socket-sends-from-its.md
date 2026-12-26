# Decision 176: A TCP socket sends from its connection's output, through `output_stream` and `sent_stream`

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-11-26, for [#137](https://github.com/c4milo/colibri/issues/137) (design
§8 step 79).
- A socket of `colibri.Server` held an output of `output_len` bytes, 49,161, beside the
  engine slot's `output` of the same size. In cleartext, `send_stream` copied the slot's
  bytes into it unchanged.
- `server.Engine.output_stream(connection, now_ns)` returns the bytes a TCP connection has for
  its socket, sealed over TLS, where the engine holds them. The program sends them from there. It
  then calls `sent_stream(connection, sent, now_ns)` with the bytes the send took, 0 for a send
  that failed or never went.
- The engine keeps those bytes in place until `sent_stream`, and the connection writes only
  after them. A program calls `output_stream` once a turn, for a socket with no send in
  flight, so the turn's one send carries every byte its writes made (decision 119 as
  amended). A call before the send starts returns the same bytes from the same front, and
  those written since.
- An h2 stream's send meter waits only on bytes no `output_stream` returned. A read that
  finds such bytes pauses the meter, and the `output_stream` at the same instant takes its
  window back (decision 110 as amended a ninth time, on 2026-11-27).
- The engine reports a connection's `ended` only after the `sent_stream` of each
  `output_stream` that returned bytes, whatever ended the connection. So no later
  connection of the slot writes into bytes that a send still reads.
- Over TLS the records need a buffer of their own. Each TLS session holds one of `output_len`
  bytes in `Config.tls_buffer` (decision 167), and the socket holds none.
- `send_stream` stays, for a program that sends from a buffer of its own. A connection may
  use either call between two sends.
- `colibri.Server`, in both kinds, and the test-only server send through the new calls, so
  the judge prices the change. A client's socket keeps its output: `client.ConnectionPool`
  has no such calls.
- The alternatives refused:
  - The program passes the stream buffers in `server.Config`, as it passes `tls_buffer`. The
    contract is the same, and the program sizes a second buffer. It adds a configuration
    name and a `stream_buffer_len` function, and step 62's ruling turned such sizes away.
  - Wait for chapulin to open and seal records in place
    ([c4milo/chapulin#227](https://github.com/c4milo/chapulin/issues/227)), and change both
    directions at once.
  - Keep the copy.

Amended by the owner on 2026-11-28, as "Do the redesign now", after the judge failed design §8
step 79 on one input ([#169](https://github.com/c4milo/colibri/issues/169), design §8 step 80).
The owner approved the rule of the proposal there, and chose the exact heap first:
- **Bytes that `output_stream` returned are out**, as bytes that `send_stream` copied are. They
  are in flight from that call until `sent_stream`, which ends the send. The issues and the
  commits before 2026-11-29 call them "lent". The ruling above made "out" mean that the
  socket's send had ended. So each send's end moved deadlines, and a connection's `close` came
  one turn after its last bytes left the engine.
- **`half_close` and `close` come when the last bytes go in flight.** The engine reports them
  once the connection has finished and holds no byte that no call returned. So they may come
  while a send is in flight. `ended` still waits for `sent_stream`, so the bytes stay in place
  for that send.
- **After `close` the engine returns no more bytes for the connection.** A send that took part
  of the bytes in flight leaves the rest with the program's socket. The socket sends them from
  where they are, in as many sends as it takes, and the program calls `sent_stream` once they
  are all out or the socket failed. Before a `close`, a count of part of the bytes goes back at
  once, and the next `output_stream` returns the rest again, as before. The proposal did not
  name this case. It follows from its rule that the program lets the send end and then closes.
  The owner ruled it so on 2026-11-29, over two alternatives: the engine returns the rest
  again after a `close`, and the `close` waits for the send's end. Both are among the
  alternatives refused below.
- **When a program calls `output_stream`.** It calls once for each send, for a socket that
  holds no bytes in flight. In cleartext it calls straight after its writes, before its next
  `receive`. The engine then reports no `send` for those bytes, and the program reads a `close`
  that the call brought before it starts the socket's next receive. Over TLS each call seals
  the output into records, which frees the output's space. So it calls last in its turn, once
  every connection was read, and the turn's responses leave in one record (decision 119 as
  amended). A call inside a connection's step let the steps of other connections read what the
  freed space brought, in the same turn and before the socket sent. The judge's second run of
  step 80 lost two inputs over TLS to that.
- **Why once for each send.** After a call the engine may report a `send` at once, for bytes
  that the call had no space for: records past the TLS session's buffer, or a coded response's
  bytes past the output. A second call before the send ended returns no more of them, and the
  engine reports the `send` again. Two connections whose steps answered each such `send` with
  a call woke each other within one turn, and the judge's first run of step 80 failed on 256
  KiB responses over h2 with TLS. The ruling of 2026-11-26 let a program call again before the
  send starts. The engine still returns the same front then, and both loops no longer ask.
- **`sent_stream` of every byte in flight, on an open socket,** drops the bytes, counts them
  for the
  connection's send meter, and stops that meter when the output holds nothing. It starts and
  fires no deadline. INV-31 holds as it was: the call marks the slot's deadline for the next
  `deadline_ns`. In cleartext the engine polls the connection only when space in the output
  can bring an event. Over TLS the send took records of the session's buffer, and the output
  holds what it held. So the engine counts no space and asks for no poll: the poll that
  `output_stream` asked for read the connection as it is.
- **The deadlines** read the same rule: decision 110 as amended a tenth time.
- The alternatives refused:
  - The ruling as it was, with the `close` after `sent_stream`. A socket then arms a receive
    that its close cancels, and h11-one lost 6.9% on the judge.
  - The engine returns the rest of the bytes in flight again after its `close`. It would keep a
    closed connection's output and its TLS records as a second state, and a program would wait
    for a `send` after a `close`.
  - Early wake: the heap may hold an instant before a connection's deadline, so `sent_stream`
    marks nothing. It weakens INV-31 from "equal" to "not later". The owner chose to try the
    exact heap first.

Amended a second time by the owner on 2026-12-21, as "Skip the empty poll", for the gap to
uWebSockets on small WebSocket messages (design §8 step 140):
- **`output_stream` notes when the slot's poll would report nothing.** The call queues the slot,
  so that the poll reports a `half_close` or a `close` that the call brought. In cleartext both
  loops ask for events straight after the call, at the same instant. For a WebSocket echo that
  poll found nothing: a `receive` with no bytes that fired no deadline and read nothing. It cost
  about 400 instructions a turn.
- **The poll at the noted instant returns at once.** The call's test reads the steps of the poll
  in order. The connection is h11 in cleartext, whose `receive` reads nothing with no input. Its
  table holds no timer and no response that waits for space. It has not finished, and it holds no
  byte that no call returned. `begin_send` fired the deadlines of that instant, so the skipped
  `receive` would fire none. h2 and TLS fail the first test.
- **Two steps of the poll need no test.** An unreported `cancelled` of the program's own `cancel`
  stopped the current request, or names a request whose `done` is unreported. A linger runs only
  once the connection stopped, closed or finished. Each leaves the connection finished, or with
  bytes its protocol has yet to write, or with an unreported `done`, which the tests read. The
  test asserts both, since no test could fail without them.
- **A call that changes the connection drops the note.** Each call that queues the slot drops
  it. So does `set_timer`, which queues no slot and may set a timer that has passed.
- **A poll at a later instant runs.** The call still queues the slot. A program that asks for no
  event at the send's instant then reads the connection at a later instant, and that read fires
  the deadlines it reached, as before. A first version left the slot out of the ring and saved
  about 2 instructions a message more. Then 17 of the 256 seeds of `engine_hostile_check` gave
  another digest. In seed 10 a poll at a later instant no longer ran, and a `send` came 123
  simulated seconds later.
- **No event changes.** Each seed of `engine_hostile_check` and `tunnel_flood_check` gives the
  digest it gave before.
