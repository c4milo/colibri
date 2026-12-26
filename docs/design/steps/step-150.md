# Design §8 step 150: a limit on the TLS handshake of a client, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

A server that took the TCP connect and then said nothing blocked a client for good. A program that uses
`colibri.Client` found it with a test against such a server. This step adopts
[decision 204](../../decisions/0204-a-client-bounds-the-tls-handshake.md), which the owner has not ruled.

## The change

| Name | What it does |
| --- | --- |
| `client.Timeouts.handshake_ns` | how long a handshake may take, 10 s by default |
| `client.constants.policy.handshake_timeout_ns` | the default |

`connection_tls.handshake` starts the time of the pool's connection, `Connection.deadline_ns` names its end, and
`Connection.on_instant` ends the late connection.

## Tests

`src/colibri/client_handshake_deadline_test.zig` runs a hosted client, and so its pool, against a peer that
takes each byte and sends none:
- The connection lasts until the limit, and ends at it. The request ends `refused`, and the next one opens
  a new connection.
- A connection whose request the program cancelled ends at the limit too.
- Null sets no limit, and a connection without TLS has none.

The hostile simulator of a pool over TLS draws the limit: the default, 0, a short one and null. So the
CRC-32 of its check goes from 0x0705c237 to 0x4d7ac5ec, in Debug and in ReleaseSafe.

## Mutations

| Fault | Result |
| --- | --- |
| a late handshake does not end | CAUGHT |
| the pool does not name the deadline | CAUGHT |
| the handshake ends one nanosecond late | CAUGHT |
| each read starts the time again | CAUGHT |
| the pool does not pass the limit to its connections | CAUGHT |
