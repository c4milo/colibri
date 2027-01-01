# Design §8 step 175: the client says why a TLS handshake failed, 2026-12-31

[Design §8, the build plan](../../design.md#8-build-plan)

When a TLS handshake failed, the request ended `refused`, with no reason. The TLS session knew the alert (RFC 9846 §6),
and the client dropped it. A program could not tell a refused certificate from a server that shares no key exchange
with the client.

A program that sets `require_pq` refuses every key exchange except X25519MLKEM768. With `handshake_failure` from the
server, it can tell its user that the server may not support X25519MLKEM768.

## The change

No type and no call is new. Two structs get a field:

| Field | What it holds |
| --- | --- |
| `client.Response.handshake_alert` | the alert that ended the TLS handshake over TCP, and which side sent it |
| `colibri.Client.FetchResult.handshake_alert` | the same, for a `fetch` |

Both are a `?tls_provider.AlertReport`, which the package already exports.

- The connection keeps the alert when the handshake fails, because a closed TLS session reports none.
- The pool gives it to each request that it ends because no connection took it.
- An alert belongs to one attempt. A later attempt that ends with no alert reports none.
- QUIC reports none. Its handshake fails with a CONNECTION_CLOSE, which this step does not read.
- Nothing protects the first messages of a handshake, so anyone on the path can send a false alert. A program may show
  the alert to a person. It must not connect with weaker settings because of one.
- A server can send a description that has no name. `@tagName` halts on it, so `docs/usage.md` names
  `std.enums.tagName`.
- An alert after the handshake is not reported. Such a request ends `refused` or `closed`. A server that refuses the
  client's certificate sends its alert at that time.

## Tests

- `src/client/pool/pool_tls_alert_test.zig` runs a pool against a server that does one of these:
  - sends `handshake_failure`, and in a second case also closes at once
  - sends an alert that has no name
  - closes with no alert, or refuses the connect, after an earlier request got an alert
  - closes the connection that took the request, then sends an alert on the next one
  - closes the first of two connections, then sends an alert on the second
- `src/client/pool/pool_tls_test.zig` reads the alert that the client sends for a certificate with another name.
- `src/colibri/client_fetch_test.zig` reads the alert from a `fetch` over loopback.

colibri's server always has X25519MLKEM768. So a program outside the tree ran `fetch` with `require_pq` against
`openssl s_server` 4.1.1 on loopback:

| Server | `result` | Alert | Sent by |
| --- | --- | --- | --- |
| X25519MLKEM768 | `response` | none | |
| X25519 alone | `refused` | `handshake_failure` | server |
| P-256 alone | `refused` | `handshake_failure` | server |
| TLS 1.2 alone | `refused` | `protocol_version` | server |
| A certificate for another name | `refused` | `bad_certificate` | client |
| An expired certificate | `refused` | `certificate_expired` | client |
| An unknown root | `refused` | `unknown_ca` | client |

Without `require_pq`, the server with X25519 alone answered the request.

## Mutations

8 mutations. The first 7 run `zig build test-client`, and the last runs `zig build test-colibri`. The fourth was
NOT CAUGHT until the test of a refused connect ran directly after an alert. All are CAUGHT now.

| Mutation | Result |
| --- | --- |
| The connection keeps no alert | CAUGHT |
| The pool gives the request no alert | CAUGHT |
| The pool reports the alert of an earlier attempt | CAUGHT |
| A slot that opens keeps its last alert | CAUGHT |
| The pool reads only the first connection of the attempt | CAUGHT |
| A cleared response keeps its alert | CAUGHT |
| A connection that starts again keeps its alert | CAUGHT |
| `fetch` gives no alert | CAUGHT |
