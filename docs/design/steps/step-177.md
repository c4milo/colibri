# Design §8 step 177: a TLS alert no longer leaves a request waiting, 2027-01-01

[Design §8, the build plan](../../design.md#8-build-plan)

A server can end a TLS connection with an alert and keep the TCP connection open. The client then has nothing to send,
so no completion follows, and by default it has no deadline. The turn did not ask for the next one, and without other
activity the request never ended. On `.private` the end came up to 50 ms late, because that loop waits
`stop_wait_ns_max` at most.

A request could wait forever in two cases:

- In the handshake, for each request.
- After the handshake, for a request that the pool can send again, such as a GET. The pool did not open the next
  connection.

A program found the first one on `.attached`. `.attached` and `.hosted` had both cases.

## The cause

[Step 158](step-158.md) added `has_unreported_end`, which a turn asks after its last write. It looked only at the
exchanges that a connection holds. In both cases above the request waits in the pool, and the connection holds none.

## The change

`client.ConnectionPool.has_unreported_end` is also true in two cases:

- A connection ended, and the pool has not read that yet.
- The pool has read it, and can close the connection. An alert that the client has to send goes out first.

It stays false while the program holds a piece of a response, and in the closing period of QUIC. A host would
otherwise turn the client again and again.

No type and no call is new.

## Tests

- `src/client/pool/pool_unreported_end_test.zig` has an alert in the handshake, an alert after a GET went out, a held
  piece, a QUIC Version Negotiation packet, and the closing period of QUIC.
- `src/colibri/client_handshake_deadline_test.zig` has a server that sends `handshake_failure` and keeps the connection
  open. Its host turns the client only when the client asks.

## Mutations

Each one runs `zig build test-client`.

| Mutation | Result |
| --- | --- |
| A connection that the pool can close does not count | CAUGHT |
| An end that the pool has not read does not count | CAUGHT |
| A held piece does not matter | CAUGHT |
| An end that the pool has read counts until the close | CAUGHT |
| The pool does not look at the QUIC connection | CAUGHT |
| The pool does not look at the TCP connections | CAUGHT |
