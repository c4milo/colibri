# Design §8 step 153: a read timeout for a client, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 206](../../decisions/0206-a-client-has-a-read-timeout.md). Two programs that
run colibri on a loop of their own each wrote such a limit. With it in the pool, both can use `.attached`.

## The change

| Name | What it does |
| --- | --- |
| `client.Timeouts.read_ns` | the read timeout: the longest wait for the next byte of a TCP connection while a request is open; null by default |

`src/client/connection/connection_deadlines.zig` holds the instants that a TCP connection waits for: the end of
the handshake's time, of h11's drop and of the read timeout.

`src/colibri/client_tcp.zig` closes the socket of a connection that is over when its peer takes none of the last
bytes for the limit. A turn of a client now reads what arrived before it applies a deadline.

## Tests

- `src/client/connection/connection_deadlines_test.zig` gives a connection of h11 and of h2 each instant. It
  checks when the time starts, what starts it again, what stops it, and how each request ends.
- `src/colibri/client_handshake_deadline_test.zig` runs a hosted client against a peer that never answers,
  one that takes no byte, and one whose answer meets a late turn.
- The hostile simulators of a pool, in cleartext and over TLS, draw the limit: none, 0 and a short one. An
  honest seed has none. So the CRC-32 of the first check goes from 0x09280643 to 0x91faffca, and of the second from
  0x4d7ac5ec to 0xaa8f066d, in Debug and in ReleaseSafe.

## The reviews

The code review, the security review and the review for simpler code read a first version. They found that it:
- gave a body that a silent server cut short as a whole response;
- closed healthy websocket tunnels, and connections that drained while the program held a piece;
- set no limit on an upgrade that the server never answered;
- kept an old time after a `cancel`, and started it for a request behind an upload that the program owed;
- counted bytes that the program gave again as news of the server;
- left a socket open for a peer that takes no byte;
- ended a connection whose answer waited in its socket when a turn came late.

Each has a test now.

## Mutations

Each one changed the code in a copy of the tree, and ran `zig build test-client`, or `zig build test-colibri` for
the last four:

| Mutation | Result |
| --- | --- |
| The limit ends a nanosecond late | CAUGHT |
| Bytes that arrive do not start the time again | CAUGHT |
| Bytes given again start the time again | CAUGHT |
| An empty call forgets the bytes left | CAUGHT |
| Content that goes out does not start it again | CAUGHT |
| The head of a request starts it again | CAUGHT |
| A call with nothing to wait for keeps the old time | CAUGHT |
| A cancel does not count | CAUGHT |
| A held piece of a response does not stop the time | CAUGHT |
| A piece that the program owes does not stop the time | CAUGHT |
| A request behind an upload starts the time | CAUGHT |
| An upgrade with no answer has no limit | CAUGHT |
| An open tunnel has the limit | CAUGHT |
| A request that is not written yet has no limit | CAUGHT |
| A connection that drains has no limit | CAUGHT |
| A connection that stopped has no limit | CAUGHT |
| The time of the h11 drop does not count | CAUGHT |
| A body until the close is whole at the limit | CAUGHT |
| A stuck socket stays open | CAUGHT |
| The host is not told when a stuck socket closes | CAUGHT |
| The end of a send leaves its start | CAUGHT |
| The deadline comes before the bytes that arrived | CAUGHT |
