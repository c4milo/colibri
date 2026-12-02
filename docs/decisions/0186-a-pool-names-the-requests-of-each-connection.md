# Decision 186: a pool's configuration names the requests of each connection

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner asked for it on 2026-12-02 (design §8 step 97). A connection of `client.ConnectionPool`
held 16 requests at once, `client.constants.limits.requests_max`, whatever the program needed.
[Decision 125](0125-clientpool-holds-several-tcp-connections-to.md) lets a program name the TCP
connections and the requests of a pool. It left the requests of one connection fixed, because
each connection held its 16 slots inside its own struct.

That count bounds the streams a program runs on one h2 or h3 connection. A load generator that
needs 512 requests in flight over h2 then opens 32 connections where a server allows 100 streams
on each. A pool opens one h2 connection (RFC 9113 §9.1), so a program whose origin speaks h2 held
16 requests in flight and no more.

The owner asked that a program can set the count. The five points below are how this step does
it. The owner has not ruled on them, and reviews them on the step's branch.

1. **`client.Config.connection_requests`** is the requests one connection holds at once: from 1
   to `client.constants.limits.connection_requests_max`. Its default is `requests_max`, 16, so a
   program that names no count gets the pool it had.
2. **The most is 100**, `connection_requests_max`. It is `h3.constants.limits.request_streams_max`,
   the request streams an h3 connection holds state for (RFC 9114 §6.1), and it is under the 128
   streams an h2 connection holds. So each request of a connection has a stream in either
   protocol. A comptime assert holds the limit to both.
3. **The slots are part of the pool's run-time memory.** `ConnectionPool.memory_bytes(counts)`
   takes `connection_requests` beside `tcp_connections` and `requests` (decision 35 as amended).
   It counts one slot for each request of each connection, and for the QUIC connection one request
   stream for each of its requests. A connection keeps a slice of its slots, and no struct holds
   an array of them.
4. **`colibri.ClientCapacity.connection_requests`** names the count for `colibri.Client`, at
   comptime, as its `tcp_connections` and `requests` are named. `init` writes it into the pool's
   configuration.
5. **h11 keeps its pipeline's depth.** An h11 connection sends at most
   `h11.constants.limits.pipeline_depth_max` requests before a response
   ([decision 88](0088-colibri-builds-http11-as-h11-client.md)). A connection with more slots
   holds the other requests in their slots until the pipeline has room.

## What it costs

- A pool at the default counts takes 80 bytes more than it took. The slots moved from each
  connection's struct to the pool's memory: 224 bytes for each request of each connection, and
  16,488 more for each request of the QUIC connection, whose request stream holds the room of a
  HEADERS frame. A pool of one TCP connection and QUIC at 100 requests a connection takes
  1,422,624 bytes more than at 16. A pool with no QUIC takes 18,816 bytes more for each TCP
  connection.
- Each connection reads its slots through a slice in place of an array inside its struct. The
  loops over a connection's slots run to the count the program named.
- Two named bounds of loops grow with the most, since a connection may hold 100 exchanges:
  `h3_events_per_read_max` from 1,048,641 to 1,048,977, and `pool_events_per_poll_max` from 40
  to 208. Each bounds a loop, and neither sizes memory.

## What it does not change

- `requests_max` stays 16. It is the default of a pool's `requests` and of `connection_requests`.
- `requests` still bounds what the pool holds at once, in every connection together. A program
  that raises `connection_requests` raises `requests` too, or the pool refuses the requests past
  it.
- A server's limit still applies: an h2 connection sends no more streams than
  SETTINGS_MAX_CONCURRENT_STREAMS allows (RFC 9113 §5.1.2), and a QUIC connection no more than
  the server's stream limit (RFC 9000 §4.6). A request past either waits in its slot.
- The pool still opens one h2 connection to an origin (RFC 9113 §9.1).

## Alternatives

- **Raise `requests_max`.** It lost. Each connection's struct would hold the larger array, so a
  pool of 64 h11 connections, each with one request in flight, would pay for 100 slots a
  connection. A program that wants 16 would pay for the one that wants 100.
- **A comptime count in `ConnectionPool(capacity)`.** It lost to decision 125's own reason: a
  program reads its connection count from its command line, and it reads this count the same way.
  A comptime count makes a type for each value.
- **A most above 100.** It lost for now. An h3 connection holds state for 100 request streams,
  and an h2 connection for 128. A higher count needs those two limits raised first, each with
  the memory it takes in every connection, the server's too.
- **Several h2 connections to one origin.** It is a different change: RFC 9113 §9.1 says a client
  should not open more than one, and decision 125 ruling 4 keeps one. A program that wants more
  streams than one connection holds runs several pools.
