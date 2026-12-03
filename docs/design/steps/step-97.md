# Design §8 step 97: a pool's configuration names the requests of each connection, 2026-12-02

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 186](../../decisions/0186-a-pool-names-the-requests-of-each-connection.md)). A
connection of `client.ConnectionPool` held 16 requests at once, whatever the program needed. A
program now names the count, up to 100, as it names the pool's TCP connections and requests. A
load generator needs it: with 16 streams a connection, 512 requests in flight over h2 take 32
connections.

## Public names

No name on a list of `core.public_names.expect` changes. Two structs that a program writes gain a
field, and `client.constants.limits` gains a limit:

- `client.Config.connection_requests`, and the same field of `ConnectionPool.Counts`, which
  `memory_bytes` and `receive_events_without_input_max` take: the requests one connection holds
  at once, 16 by default.
- `colibri.ClientCapacity.connection_requests`, the same count for `colibri.Client`.
- `client.constants.limits.connection_requests_max`, 100: the most a program may name.

A program that runs many streams on one connection needs them, such as a load generator on
`colibri.Client(capacity, .hosted)`. No example names the field yet. Each example builds against
the commit it pins, so one can name the field once main holds this step.

## What changes

- **`Slots`** holds a slice of slots in place of an array of `requests_max`. Its `init` takes the
  memory, which holds from 1 to `connection_requests_max` slots.
- **`Connection.init`** and **`QuicConnection.init`** take the connection's slots. The QUIC
  connection takes a request stream for each slot too, in `quic_connection_streamed.Memory`.
- **`pool_state.Layout`** places, after the pool's exchanges, the slots of each TCP connection,
  the slots of the QUIC connection, and that connection's request streams.
  `ConnectionPool.memory_bytes(counts)` returns the layout's length.
- **`ConnectionPool.init`** gives each connection its slots at once, and not at its start. The
  pool reads a connection's table before the connection starts, to learn whether it holds an
  exchange.
- **`colibri.Client.init`** writes the capacity's `connection_requests` into the pool's
  configuration, as it writes `tcp_connections` and `requests`.
- Each loop over a connection's slots runs to the count of the connection's own slots.
- `h3_events_per_read_max` and `pool_events_per_poll_max` count `connection_requests_max`
  exchanges for a connection, since a connection may hold as many. Each bounds a loop.

## Check

`zig build test-client` and `zig build test-colibri`:

- `slots.zig`: a table holds as many exchanges as the slots it was given, for 1 slot and for 100,
  and refuses one more.
- `pool_memory_test.zig`: `memory_bytes` counts a slot for each request of each connection, and a
  request stream for each request of the QUIC connection. A count of 0, and one past the most,
  are not valid. A pool of the default counts keeps its connection's slots in the caller's
  memory.
- `pool_send_h2_test.zig`: a pool with `connection_requests` at 100 and 104 requests opens one
  h2 connection, which holds 100 and sends a HEADERS frame for each, while 4 wait. A cancel
  gives the oldest of them a slot.
- `quic_connection_test.zig`: an h3 connection with 100 slots takes 100 requests and refuses one
  more, the server answers each, and the last one's stream is the hundredth (RFC 9000 §2.1).
- `pool_quic_test.zig`: in a pool of three TCP connections and QUIC, with `connection_requests`
  at 36, each connection has its own 36 slots, and the QUIC connection alone has request
  streams. Its h3 connection carries 36 of 40 requests at once while 4 wait, and then the rest,
  and no TCP connection opens.
- `colibri/client.zig`: `init` takes the count from the client's capacity, whatever the program
  wrote in its configuration, and a capacity of 0 or past the most is not valid.

`zig build bench-memory` prints the table of `docs/performance.md`, which this step updates, and
`zig build test` holds the two to each other.

Run on a container of 4 x86-64 cores, Linux 6.18, Zig 0.16.0, on 2026-12-02:

- `zig build lint fmt` passed.
- `zig build test` ran 440 of its 442 steps, and 4,520 tests passed with 2 skipped. One step
  failed: `qpack_vectors`. The container's proxy refuses the fetch of the `qifs` package, so the
  step read an empty folder. This step changes no file that the vectors read.
- `zig build examples` passed: each example ran against this tree.
- No script of `tools/` ran: the interop and conformance checks need peers that the container
  does not hold. `tools/ci.sh` runs them.

## What it costs

A slot is 224 bytes and a request stream is 16,488 bytes, most of it the room of the request's
HEADERS frame. Both moved from each connection's struct to the pool's memory:

| What | Before | After |
| --- | --- | --- |
| A TCP connection of a pool | 223,456 | 219,888 |
| A pool's QUIC connection | 824,336 | 556,976 |
| `client.ConnectionPool(.{})`, the fixed part | 842,776 | 575,448 |
| `client.ConnectionPool(.{}).memory_bytes(.{})` | 224,664 | 492,072 |
| Both, a pool at the default counts | 1,067,440 | 1,067,520 |

- A pool at the default counts takes 80 bytes more: the slices, and the alignment of the parts.
- Each request past 16 that a program names for a connection takes 224 bytes for each TCP
  connection. In a pool that holds QUIC it takes 16,712 bytes more for the QUIC connection. A
  pool of one TCP connection and QUIC at 100 requests a connection takes 1,422,624 bytes more
  than at 16.
- No path of a request changes its work. A connection reads its slots through a slice, and each
  loop over them runs to the count the program named. No instrument of `bench/` measured this
  step: `bench/run.sh` counts the server, and the client's loops ran 16 passes before and run
  16 after at the default count.

## Mutations

Each against `zig build test-client`, but the last two, which ran against
`zig build test-colibri`. Each is CAUGHT:

- every connection of a pool gets the pool's first slots;
- a connection gets 16 slots at most;
- the QUIC connection gets 16 request streams at most;
- `init` ignores the configuration's `connection_requests`;
- `Counts.valid` takes a count of 0;
- `Counts.valid` takes a count past the most;
- the layout leaves out the QUIC connection's request streams;
- a table scans its first 16 slots alone;
- a QUIC connection keeps 16 of the slots it was given;
- h2 writes the heads of 16 requests a call;
- h3 opens the streams of 16 requests a call;
- `colibri.Client.init` leaves the pool's `connection_requests` at the default;
- `capacity_valid` checks no `connection_requests`.

The two about one call were NOT CAUGHT at first: the next call wrote the rest, so each request
still went out. Two checks now hold one `send` to the head of each request that waits, over h2
and over h3.

## A client or a server with no QUIC holds no UDP batch, 2026-12-03

A load generator on `colibri.Client` measured a client of TCP alone. It held the UDP sockets of
both families, with their send and receive batches: 1,050,488 bytes. Its pool offers no QUIC
(decision 124), so no host opens a UDP socket for it, and the client never writes the batches. A
`colibri.Server` with no QUIC connection held its one UDP socket the same way. The sockets of one
driver share one set of batches, so one socket takes almost as much as two.

- **`datagram_socket.NoDatagramSockets`** holds no socket and no batch. Its `served` is false at
  comptime, so the compiler leaves out each use of the sockets that reads `served` first. Its
  `open` is `unreachable`.
- **`colibri.Client`** holds it, as `client_loop.NoDatagrams`, when its capacity holds no QUIC.
  `pool_config.offer` offers no QUIC for a pool that holds none, and each kind opens a socket
  only for a pool that offers QUIC.
- **`colibri.Server`** holds it, as `server_loop.NoDatagrams`, when its capacity holds no QUIC
  connection. `server_udp.served` is false for such a server, and each kind opens a socket only
  for a server that serves h3.
- **`open_quic`** reads `served` before it calls the client's sockets, as the server's loop
  already did. A driver with no QUIC then compiles no call to them.

No name on a list of `core.public_names.expect` changes. A test of `zig build test-colibri` holds
the field of a client with no QUIC to 0 bytes, and one holds the server's. `zig build test`
passed on x86-64 Linux.

`@sizeOf` of each object in bytes, on x86-64 Linux:

| Object | Before | After |
| --- | ---: | ---: |
| `colibri.Client(.{ .quic = false }, .hosted)` | 1,377,088 | 326,608 |
| `colibri.Client(.{ .quic = false }, .private)` | 1,391,104 | 340,672 |
| A client of one TCP connection of 100 requests, `.hosted` | 1,401,952 | 351,472 |
| `colibri.Client(.{}, .hosted)` | 3,718,208 | 3,718,208 |
| `colibri.Server(.{ .quic_connections = 0 }, .hosted)` | 4,290,784 | 3,240,304 |
| `colibri.Server(.{ .quic_connections = 0 }, .private)` | 4,359,872 | 3,309,376 |
| `colibri.Server(.{ .tcp_connections = 1, .quic_connections = 0 }, .hosted)` | 1,291,008 | 240,528 |
| `colibri.Server(.{}, .hosted)` | 51,482,608 | 51,482,608 |

An object that holds QUIC keeps its size. A request's path does no other work. Before, `served`
stayed false at run time for an object with no QUIC, so each use of the sockets was a branch not
taken. Now the compiler leaves out the branch.

Each mutation ran against `zig build test-colibri`, and each is CAUGHT:

- a client with no QUIC holds `client_loop.Datagrams`: the test of its field fails;
- `open_quic` calls the sockets before it reads `served`: the client does not compile;
- a server with no QUIC connection holds `server_loop.Datagrams`: the test of its field fails;
- the server's loop hands a completion to the socket before it reads `served`: the server does
  not compile;
- the server's loop writes datagrams before it reads `served`: the server does not compile;
- `NoDatagramSockets.served` is a field that a driver reads at run time: neither the client nor
  the server compiles.
