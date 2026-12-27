# Decision 208: a `colibri.Client` sends and reads a body in pieces

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner has not ruled this decision. Design §8 step 160 adopts it.

Context:

- `client.ConnectionPool` streams both bodies of an exchange since
  [decision 153](0153-a-client-that-runs-on-a.md) ruling 7. A program calls `write_body` and `release_body`, and reads
  the events `headers`, `body` and `body_taken`.
- `colibri.Client` had none of these, and its `request` halted on a streamed exchange. So a program on
  `.private` or `.attached` could not keep a two-way gRPC call open. It also could not read a body of
  unknown length in pieces.

## The choices

1. **`colibri.Client` has the pool's two calls, with the same names and arguments.** `write_body(id, piece, end)`
   hands the next piece of a request's body, and `release_body(id)` gives a piece of a response's body back. So a library
   that streams over the pool streams over the client with the same code.
2. **The handler has one function for each event.** `on_headers` and `on_body_taken` take the request's id, and
   `on_body` takes a `client.Event.Piece`. A handler that streams nothing declares none of them and does not change.
3. **`request` halts when the function that a streamed body needs is missing.** A streamed request needs
   `on_body_taken`, and a streamed response needs `on_body`. Without it the exchange could never finish. The
   message names the function. `on_headers` is optional.
4. **A socket receives nothing while the program holds a piece over h11 or h2.** The bytes that arrived stay in the
   client, and the rest waits at the server. So the client reads the server's close only after the last piece, and
   the close loses no byte. A receive in that time could read the close first, which ends the connection and drops
   what the program has not read. The same holds for a socket whose turn on `.attached` reached its bound.
   `release_body` and `cancel` step each socket with no receive in flight, because no completion follows them.
   `ConnectionPool.holds_body` tells whether the program still holds a piece of a connection.
5. **Only the server's close completes a body that runs until it** (RFC 9112 §8). A program calls
   `ConnectionPool.transport_closed` when it read that close, and the new `ConnectionPool.transport_failed` when a
   send or a receive ended with an error, or when it closed the socket itself. After a failure the exchange ends `closed`, because more bytes
   could follow. After a close it ends `closed` too while the program holds a piece or bytes wait unread. Over TLS the
   server's `close_notify` says that no byte follows (RFC 9112 §9.8), so the body is whole once each byte is read.
6. **`shutdown` waits for a streamed exchange, as for any other.** An exchange that the program keeps open never
   ends by itself. The program ends it with a last piece, or calls `cancel`.

Alternatives that lost:

- One function that takes a `client.Event`: a program would then read events that the client handles itself.
- The step of one socket alone, by the connection that carries the exchange. The pool does not name that
  connection to its caller. A client looks at two flags of each socket.
- A receive that goes on, with the server's close kept for later. The pool would need a second kind of close, and the
  socket would read on for a program that does not.
- An error in place of the halt of choice 3. The handler's type is known when the program is built, so the same
  call fails each time it runs.

Cost: three pointers in each client. While the program holds a piece, the client does not detect the server's close.
A program that calls `transport_closed` for each end, as before this decision, still builds, and still cannot tell a
body that an error cut short in cleartext.
