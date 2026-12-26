# Design §8 step 152: an `.attached` object speaks HTTP/3, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

Step 151 put servers and clients on the program's reactor over TCP alone. This step adds QUIC, and adopts
choices 10 to 13 of
[decision 205](../../decisions/0205-a-server-and-a-client-join-the-programs-reactor.md).

## The change

| Name | What it does |
| --- | --- |
| `Server(.{ .quic_connections = n, .reactor = .attached })` | It serves h3 beside h2 and h11, on one port. |
| `Server(.{ .tcp_connections = 0, .quic_connections = n, .reactor = .attached })` | It serves h3 alone, and opens no listener. |
| `Client(.{ .quic = true, .reactor = .attached })` | It opens QUIC, TCP or both, as on `.private`. |
| `error.BufferGroupsFull` | Why `init` refuses a reactor whose 16 buffer groups are in use. |

- `src/colibri/rotor_host_attached_datagrams.zig` keeps the events of the datagrams that wait for a turn.
- `src/colibri/rotor_host_attached.zig` gives the driver at most `datagrams_per_turn_max` of them in a turn.
- `src/colibri/server_udp.zig` and `client_udp.zig` stop at the last event of the turn. The engine and the
  pool keep the other events for the next one.
- A server for h3 alone with port 0 asks for a free port with a socket that has no SO_REUSEPORT.
- An object takes a buffer group of the reactor only when it opens a UDP socket.
- The Rotor pin moves to the commit where a reactor holds 32 pollers. It held 8, so 8 objects at most.

## Tests

`src/colibri/rotor_host_attached_quic_test.zig` runs both objects on one reactor over loopback:

- A server for h3 alone answers 101 requests, and each route runs inside a turn. A second pair then joins
  the same reactor.
- One server answers over QUIC and over TCP on one port.
- The datagrams of 100 requests wait while other work runs. One turn then handles a part of them. The
  client reads a part of the 99 responses that wait for it the same way.
- 39 datagrams arrive in one buffer. A turn takes 32, and asks for the turn that takes the other 7.
- A full reactor loses the datagrams of a send, and QUIC sends them again.
- A reactor with no buffer group left refuses a server and a client, which keep no socket and no poller.

`zig build colibri-loop-check` runs a server for h3 alone with no identity, which must halt with colibri's
message.

## Mutations

Each one changed the code in a copy of the tree, and ran `zig build test-colibri`:

| Mutation | Result |
| --- | --- |
| A datagram runs its route in the event, outside a turn | CAUGHT |
| A turn takes datagrams past its last event | CAUGHT |
| Datagrams that are left ask for no turn | CAUGHT |
| A turn takes every datagram that waits | CAUGHT |
| A turn pays nothing for its datagrams | CAUGHT |
| The poller stays after a refused `init`, or the client's socket stays open | CAUGHT |
| The reactor keeps the buffers after `deinit` | CAUGHT |
| The engine's events that a datagram left wait for no turn | CAUGHT |
| The pool's events that a turn left wait for no turn | CAUGHT, once a test read the mark alone |
| A server or a client handles every event of a datagram | CAUGHT |
| `port()` forgets the port that the system chose | CAUGHT |
| A server for h3 alone binds a listener, or accepts | CAUGHT |
| A refused send keeps its record | CAUGHT |
| A second object starts with the datagrams of the memory's last use | CAUGHT |
| An object with no UDP socket takes a buffer group | CAUGHT |
| The socket that finds a free port shares it | NOT CAUGHT |

The last one needs Linux to choose a port that another server holds, which it does at random. A test cannot
make it do so.

## Checks met

- `zig build test`, `zig build example-colibri_attached_rotor` and `bash tools/doc_snippets.sh` pass on
  x86-64 Linux.
- The instructions of one `.private` request go from 35,492 to 35,527, 0.1% more, counted with
  callgrind over epoll.
