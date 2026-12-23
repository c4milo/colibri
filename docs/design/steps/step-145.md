# Design §8 step 145: a route reads the client's address, 2026-12-23

[Design §8, the build plan](../../design.md#8-build-plan)

A route could not tell which client sent a request. Over TCP colibri never got the address, and
over QUIC it kept the address to itself. This step adopts
[decision 200](../../decisions/0200-a-route-reads-the-clients-address.md), which the owner has not
ruled.

## Goal

A route reads the address and port of its client over h11, h2 and h3, on a server of each kind. A
program that needs a limit by address, or a log, is the user.

## The change

The names a program reaches:

| Name | What it does |
| --- | --- |
| `RequestContext.client_address` | returns the client's `server.Address`, or null |
| `server.Engine.client_address` | the same, for a connection's handle |
| `server.Engine.Accepted.client_address` | the address that a program gives `accept`, null by default |
| `colibri.Completion.Result.accepted_from` | the address that a host gives with an accept |

- `src/server/engine/engine_client_address.zig` chooses the address: the one that `accept` got, or
  the last validated one of a QUIC connection.
- `src/colibri/rotor_host_address.zig` calls getpeername(2) for `.private`.
- `RequestContext` holds a pointer to the engine's state, in place of the pointer to its instant.
- `engine_state.zig` names five calls of `engine_state_tcp.zig` and one of `engine_state_quic.zig`
  as aliases, in place of functions that only pass their parameters on.

No limit changes, and no module takes a new dependency.

## Tests

- `engine_client_address_test.zig` covers h11, h2, TLS and h3, a program that names no address, an
  ended connection, and a slot's next connection.
- The same file moves a QUIC client to another host, and reads the old address until the client
  answers there.
- `fake_host_address_test.zig` reads the address through a hosted server, over TCP and QUIC, and
  completes one accept with no address.
- `server_tcp_test.zig` compares what a route of a `.private` server read with the address of the
  client's own socket on loopback.
- The two hostile checks of the engine ask for the address of each peer, and of ended connections.
  They draw no new number, so no recorded digest changes.
- `examples/colibri_hosted` and `examples/server_exchange` give the address.

## Mutations

The first six ran `zig build test-server`, the next six `zig build test-colibri`, and the last three
`zig build test-sim-run`.

| Mutation | Result |
| --- | --- |
| `accept` keeps no address | CAUGHT, the h11, h2 and TLS tests |
| `accept` with no address leaves the slot's old one | CAUGHT, the test of an ended connection |
| QUIC gives an address that is not validated | CAUGHT, the test of RFC 9000 §9.3.1 |
| An address of no bytes is given | CAUGHT, the test of a program that names none |
| A stale handle reads its slot | CAUGHT, the test of an ended connection |
| `RequestContext.client_address` returns null | CAUGHT, the tests of the routes |
| The driver drops the address of `.accepted_from` | CAUGHT, the hosted and the loopback tests |
| The driver drops a socket of `.accepted` | CAUGHT, the tests of a hosted server |
| `.private` does not ask the system | CAUGHT, the loopback test |
| The port stays in network order | CAUGHT, the test of the system's address |
| The interface of an IPv6 address is dropped | CAUGHT, the test of the system's address |
| The address of a refused getpeername is read | CAUGHT, the test of a socket with no client |
| `accept` keeps no address, under the simulation | CAUGHT, both hostile checks |
| A stale handle reads its slot, under the simulation | CAUGHT, both hostile checks |
| A QUIC connection has no address, under the simulation | CAUGHT, the secure hostile check |

## Checks met

Run in an x86-64 Linux container, on main's 3444a6d1 with the change:

- `zig build test --summary line`: 495 of 495 steps, 4,926 of 4,928 tests passed, 2 skipped.
- `zig build lint` and `zig build fmt`: both pass.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build examples`: each example passes.
- A second commit moves each example's pin to d15308c7, which holds `client_address` (decision 181).

The tests of `colibri` compile for arm64 macOS there. The container cannot run them, and the job
`zig build test (arm64 macOS)` of CI does. `zig build verify` was not run, and no benchmark was.
