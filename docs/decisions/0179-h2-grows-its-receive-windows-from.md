# Decision 179: h2 grows its receive windows from a round trip that its SETTINGS measure

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-11-29 (design §8 step 84). colibri's h2 advertised 65,535 bytes of
credit on each stream and on the connection, RFC 9113 §6.9.2's initial value, and never raised it.
No decision chose that size. A sender then gets at most 64 KiB in each round trip. Through a relay
that held each direction 25 ms, an upload of 32 MiB to colibri's server ran at 1.2 MiB/s. colibri's
client took 0.99 s to download 1 MB, and curl took 0.11 s.

The owner asked what other implementations do, and the session measured nine on the wire and read
the defaults of 28 in their sources (step 84 holds the table):

- Go's net/http, hyper, Kestrel and Jetty serve with fixed windows of 512 KiB to 1 MiB on a stream
  and 1 MiB on the connection. Envoy uses 16 MiB and 24 MiB.
- Clients open wider: Chromium 6 MiB and 15 MiB, Go 4 MiB and 1 GiB, OkHttp 16 MiB and 16 MiB.
- nginx and h2o start at 64 KiB and open the window once a handler reads the body.
- grpc-go and .NET grow their windows from round trips measured with PING, up to 16 MiB. hyper
  does it when a program asks.
- Node.js, Netty, Tomcat and nghttpd keep 65,535, as colibri did.

colibri hands each DATA frame on as it arrives and holds none of its bytes (design §4.1). So a
window guards no memory of colibri's, and the kernel's TCP buffer holds what the peer sends early.

The rulings:

1. **Each receive window grows by decision 49's rule.** When colibri gives credit back, it asks
   how long ago it last gave credit on that window. Less than `window_tune_round_trips` round
   trips, 2, says the window limits the transfer. The window then doubles, up to
   `window_grown_max`, 16 MiB. The connection's window and each stream's window grow apart.
2. **The growth goes out in the WINDOW_UPDATE.** Its increment is the credit given back and the
   growth (RFC 9113 §6.9.1). SETTINGS_INITIAL_WINDOW_SIZE stays 65,535. So the preface does not
   change, and each stream starts as the peer expects.
3. **A WINDOW_UPDATE is due once the credit reaches half the window,** `window_credit_fraction`,
   as QUIC's `flow_credit_fraction`. At 65,535 that is `window_update_threshold`, as before.
4. **The acknowledgment of colibri's SETTINGS times the round trip.** colibri's preface carries a
   SETTINGS frame, which the peer MUST acknowledge (RFC 9113 §6.5.3), and `settings.Pending`
   keeps the instant colibri wrote it. The first acknowledgment sets the round trip from the
   instants that the caller passes. colibri keeps that one sample and sends no frame of its own
   for it. A peer that never acknowledges leaves the round trip unknown, and no window grows.
5. **A program sets no window.** The windows are named constants. A later decision can add a field
   to `server.Config` and `client.Config` once a program needs one.

The model `spec/tla/h2_flow_control` lets a receiver grow its window whenever it has a
WINDOW_UPDATE to send, since time is out of the model. Its configuration `grow` must hold. In
`grow_unrecorded`, a receiver sends the growth and does not count it in its own window. It then
refuses DATA the sender may send, and the configuration must fail.

Cost: each window keeps the size it reached and the instant of its last credit, 24 bytes, and the
connection its round trip: 3,112 bytes of an `h2.Connection`. A peer can still send a stream's
whole window after colibri refuses the request, up to 16 MiB, and colibri reads and drops it.

Alternatives that lost:

- Fixed windows of 1 MiB on a stream and 16 MiB on the connection, or Envoy's 16 MiB and 24 MiB.
  The owner chose growth. A connection that never moves a large body keeps 65,535 this way.
- A field in `server.Config` and `client.Config`. The owner ruled against a new public name now.
- 65,535, as before. One h2 stream gets about 1.25 MiB/s over a path of 50 ms.
- grpc-go's estimate: the bytes that arrive while a PING is out. It needs a PING in each round
  trip of a transfer. Decision 49's rule needs one round trip for each connection, and h2 and
  QUIC then grow by one rule.
- A PING of colibri's own to time the round trip, as the question to the owner put it. It adds a
  frame to each connection that receives more than half a window, and its acknowledgment to
  every peer's work. The SETTINGS frame that colibri already sends gives the same sample.

Amended by the owner on 2026-11-29, who asked: "Why not open the window at 10MB?" The owner added
that links of 1 Gbps are common now, and 5 Gbps in datacenters. A stream moves at most its window
in each round trip, so a link of 1 Gbps at 50 ms needs 6.25 MB of window, and one of 5 Gbps at
50 ms needs 31 MB. From 65,535 bytes a window takes about 7 doublings to reach 10 MiB, and each new
stream starts again. RFC 9113 §6.9.2 keeps 65,535 as the value a peer assumes before it reads any
SETTINGS, and lets each endpoint advertise more. The owner ruled for each role apart:

1. **A client advertises `window_initial_client`, 10 MiB, in SETTINGS_INITIAL_WINDOW_SIZE**, as curl
   does. Each stream it opens starts there and grows as before.
2. **Both roles open the connection window right after the preface.** A WINDOW_UPDATE on stream 0
   follows colibri's SETTINGS and raises the connection window to `window_connection_opened`,
   64 MiB. RFC 9113 §6.9.2 says SETTINGS do not change the connection window, so only a
   WINDOW_UPDATE opens it. nginx and h2o open theirs at the preface too.
3. **A server's streams start at 65,535, and a stream's window opens when its route accepts the
   body.** Once the router accepts a request whose body follows, it calls
   `server.Engine.expect_body`. Over h2 the engine widens the stream's window to what the route
   takes, through `h2.Connection.widen_stream_window`: the least of the request's Content-Length,
   the route's `.request_body_max` and, for a function route, the router's `request_body_bytes`,
   up to `window_grown_max`. A request that the router refuses gets no more than 65,535. h11 has
   no window, and an h3 stream's window grows on its own (decision 49).
   - As amended on 2026-11-30, for the cost of each request: the router passes the least of the
     two bounds a route names, and h2 limits the widen to the stream's content-length, which it
     parsed at the head (RFC 9113 §8.1.1). So the router reads no field. A route whose bound is
     65,535 or less widens nothing, and the router makes no call for it. The window each request
     gets is as before.
4. **`window_grown_max` rises to 64 MiB**, which a link of 5 Gbps fills at about 100 ms.

Cost: colibri's preface carries one more frame of 13 bytes. A download that a client cancels may
still receive up to 10 MiB, which colibri drops. Two public calls are added.

Alternatives that lost:

- 10 MiB on a server's streams too. A client could then still send 10 MiB after colibri refused its
  request at the head, where nginx and h2o send none.
- 10 MiB with no growth, as curl, Envoy and OkHttp. No stream could then pass 10 MiB in a round
  trip.
- 65,535 and growth alone, as step 84 first built it. Each new stream ramped for about 7 round
  trips before it reached 10 MiB.

Amended by [decision 184](0184-a-stream-routes-window-opens-once-it-reads.md) on 2026-12-01: a
stream route with `on_data` gets, at its head, what a function route gets, and its whole bound
once `on_data` reads a byte. A route that keeps every byte of its body then gets no more than
`request_body_bytes` ([#173](https://github.com/c4milo/colibri/issues/173)).
