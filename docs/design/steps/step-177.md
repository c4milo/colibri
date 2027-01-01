# Design §8 step 177: a failed handshake ends its request in the next turn, 2027-01-01

[Design §8, the build plan](../../design.md#8-build-plan)

A server can refuse the TLS handshake with an alert and keep the TCP connection open. The client reads the alert, and
the connection fails. It has no byte to send, so no completion follows, and a failed handshake has no deadline. The
turn then asked for no other turn, and the request never ended. On `.private` the end came late, because that loop
never waits longer than `stop_wait_ns_max`.

A program found it on `.attached`. `.hosted` has it too.

## The cause

[Step 158](step-158.md) added `has_unreported_end`, which a turn asks after its last write. It looked only at the
exchanges that a connection holds. During a handshake a request waits in the pool, and the connection holds none. The
pool ends the request, or opens another connection, only in a `receive` after the failure.

## The change

- `client.ConnectionPool.has_unreported_end` is also true when a connection ended and the pool did not close it yet.
- It uses the same condition as the close itself. So an alert that the client has to send goes out first, and the
  answer is false again after the next `receive`.

No type and no call is new.

## Tests

`src/colibri/client_handshake_deadline_test.zig` has a server that sends `handshake_failure` and keeps the connection
open. Its host turns the client only when the client asks.

## Mutations

Each one runs `zig build test-colibri test-client`.

| Mutation | Result |
| --- | --- |
| The pool does not look at the connections that ended | CAUGHT |
| The close does not wait for the last bytes | CAUGHT |
| The pool closes a connection that did not report its end | CAUGHT |
