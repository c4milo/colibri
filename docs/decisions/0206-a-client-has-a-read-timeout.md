# Decision 206: A client has a read timeout, off by default

**[Decision 214](0214-the-read-timeout-of-a-client-is-on.md) amends this one: the limit is now 60 s by default.**

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner approved a limit that is off by default on 2026-12-26, in the design of `.attached`
([decision 205](0205-a-server-and-a-client-join-the-programs-reactor.md)). Design §8 step 153 adopted it.

A server can take a request and never answer. Over TCP, nothing told the client. Each program that ran
colibri on its own loop wrote a limit of its own, and no two were the same.

The choices:
1. `client.Timeouts.read_ns` is the limit, and null is the default. A stream of events can be silent for
   an hour, and a request can take a long time to answer. Only the program knows its longest pause.
2. The pool applies the limit to each TCP connection, as it does for the handshake
   ([decision 204](0204-a-client-bounds-the-tls-handshake.md)). So each kind of `colibri.Client` has it.
3. The time runs only while the server has the next step. It stops in these cases:
   - No request is open.
   - Each written request waits for the program's next piece, and so do the requests behind them.
   - The program holds a piece of a response, because the connection then reads nothing.
   - A websocket tunnel is open and has no piece to send. An upgrade with no answer yet has the limit.
4. A new byte from the server starts the time again, and so do the bytes of a request's content. A byte that
   the program gives again, because the connection left it, does not. The bytes of a request's head do
   not. The system takes them for a dead server too, so a program that sends one request after another
   would never reach the limit.
5. A request that did not go out ends `refused`, and one that went out ends `closed`. The client closed the
   connection, so a body that runs until the server's close (RFC 9112 §6.3) is cut short, and ends
   `closed` too. The pool sends an idempotent request once more on a new connection (RFC 9110 §9.2.2)
   when no byte of its answer arrived, so such a request can take two limits.
6. A connection that closes has the limit too, and so has the socket of a `colibri.Client` whose peer takes
   none of the last bytes. So a server that takes no byte cannot hold a slot or a `shutdown`.
7. A turn of a `colibri.Client` reads what arrived before it applies a deadline. So a loop that wakes late
   does not end a connection whose answer waits in its socket. On `.attached` a turn has a bound, so past 32
   sockets with an answer the rest can still end.
8. A `colibri.TraceExporter` sets it to `trace_timeout_ns` for its own client. A collector that reads
   nothing would else hold the one connection, and no later span would leave.
9. The time of a request that is made after a pause of the program does not include the pause. A `.private`
   loop does not tick between two calls, so `fetch`, `run` and `deinit` read the clock before their first
   turn. A request that was sent before the pause keeps its time, unless a byte arrived in the pause
   ([step 166](../design/steps/step-166.md), 2026-12-28).

QUIC has no such limit. Its idle timeout ends a connection whose server sends no packet (RFC 9000 §10.1).
A server that
acknowledges packets and never answers is not silent over QUIC. Over TCP it is, because the program cannot see
TCP's acknowledgments.

Alternatives that lost:
- The names `silence_ns` and `idle_ns`. The owner ruled on 2026-12-26 that the first is odd. The second is the
  server's limit for a connection with no request. This limit runs only while a request is open. nginx calls it
  `proxy_read_timeout`: the longest wait between two reads, and not the time of the whole response.
- A limit on each whole request. It ends a large download that works, and a program can apply it with
  `cancel`.
- A limit that is on by default. It would close healthy streams of events in programs that exist.

A content byte counts when the connection hands it to the program's socket, and not when the server takes it.
So a limit shorter than the time that the network needs for a full send buffer ends a healthy upload.

Cost: 32 bytes for each TCP connection of a client, and 32 in the pool's fixed part. With no limit, each
read and each write of a connection takes one more branch.
