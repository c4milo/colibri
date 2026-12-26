# Decision 204: A client bounds the TLS handshake of a TCP connection

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

**The owner has not ruled this decision.** Design §8 step 150 adopted it on 2026-12-26.

[Decision 153](0153-a-client-that-runs-on-a.md) ruling 9 bounds the TCP connect. Nothing bounded the TLS
handshake after it. A server that takes the connect and then says nothing kept its connection without
end, also after the program cancelled each request. In a client with one TCP connection, each later request
waited behind it, and `shutdown` did not end.

The choices:
1. `client.Timeouts.handshake_ns` is the limit. Null turns it off, and 0 ends each handshake at once.
2. The default is 10 s, `client.constants.policy.handshake_timeout_ns`. It is the default of Go's
   `http.DefaultTransport` too.
3. The pool applies the limit, through `deadline_ns` and `on_instant`. So `colibri.Client` has it, and so has
   each program that runs a pool on its own loop, when that loop calls `on_instant`.
4. `start_tcp` takes no instant, so the time runs from the first `receive` or `send_stream` after it.
   In `colibri.Client` that is in the turn of the connect.
5. A handshake past its limit ends as one whose transport closed, and the pool reports `close`. The pool then
   tries what it has left, another TCP connection or QUIC, as after a failed connect. A request that waits
   ends `refused` once nothing is left, because no byte of it went out on the late connection. So the limit
   is for each connection, and not for a request.

QUIC needs no such limit: its idle timeout bounds the handshake (RFC 9000 §10.1).

Alternatives that lost:
- One limit for the connect and the handshake together. It would change what `connect_ns` means for the
  programs that set it.
- A limit that the program's loop applies, as it does for `connect_ns`. The loop owns the connect, but the pool
  owns the handshake. Each program with a loop of its own would have to write the limit again.

Cost: 16 bytes for each TCP connection of a client, and 32 in the pool's configuration. A program that needs
more than 10 s for a handshake must set the limit.
