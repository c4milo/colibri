# Design §8 step 176: the client says whether a server accepted a TCP connection, 2027-01-01

[Design §8, the build plan](../../design.md#8-build-plan)

A server can close the connection in the TLS handshake and send no alert. Such a request ended `refused`, with no
alert. A request whose connect failed ended in the same way. So a program could not tell its user whether the server
is down or its TLS is wrong.

## The change

No type and no call is new. Two structs get a field:

| Field | What it holds |
| --- | --- |
| `client.Response.tcp_connected` | whether a server accepted a TCP connection in the attempt that ended the request |
| `colibri.Client.FetchResult.tcp_connected` | the same, for a `fetch` |

- It is true for each request that a TCP connection carried, also when the server then refused the request.
- When no connection took the request, it says whether a connect succeeded. `handshake_alert` then names the alert, if
  one ended the handshake ([step 175](step-175.md)).
- It belongs to one attempt. A connect that succeeded in an earlier attempt does not count.
- QUIC does not count, because it has no connect before its handshake. A request that QUIC carried has false.

The program calls `start_tcp` only after a connect succeeded, so the pool sets a flag for the slot there. The pool sets
the field when it gives the request to a connection, or when it gives up on the request.

Two alternatives were rejected:

- A field `handshake_failed`. A connection can also end in the call that completes its handshake. The field would then
  be false, and the program would again report a server that is not there.
- A new `Result`. `refused` says that the program can send the request again, and that stays true.

## Tests

- `src/client/pool/pool_tls_alert_test.zig` has a server that closes with no alert, one that refuses the connect, and
  one that sends an alert. Other tests refuse one connect of two, and the connect of a request that is sent again.
- `src/client/pool/pool_body_test.zig` has an h2 server that refuses the request with REFUSED_STREAM.
- `src/client/pool/pool_quic_test.zig` has a server that refuses a request over h3, and a QUIC connection and a TCP
  connect that both fail.
- `src/client/pool/pool_tls_test.zig` has a connection that fails in the call that completes its handshake.
- `src/colibri/client_handshake_deadline_test.zig` has a server that says nothing until the time limit.
- `src/colibri/client_fetch_test.zig` reads the field from a `fetch` over loopback, and from one to a port where nothing listens.

## Mutations

The last two mutations run `zig build test-colibri`. The others run `zig build test-client`.

11 mutations, all CAUGHT.

| Mutation | Result |
| --- | --- |
| The pool does not tell the request | CAUGHT |
| A connect of an earlier attempt counts | CAUGHT |
| A refused connect counts | CAUGHT |
| A start does not count | CAUGHT |
| A connection that ended does not count | CAUGHT |
| The pool reads only the first slot | CAUGHT |
| A cleared response keeps the field | CAUGHT |
| A request that a connection carried reports no connect | CAUGHT |
| A request that QUIC carried reports a connect | CAUGHT |
| `fetch` always gives true | CAUGHT |
| `fetch` always gives false | CAUGHT |
