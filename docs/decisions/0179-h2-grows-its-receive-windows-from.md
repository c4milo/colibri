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
3. **A WINDOW_UPDATE is owed once the credit reaches half the window,** `window_credit_fraction`,
   as QUIC's `flow_credit_fraction`. At 65,535 that is `window_update_threshold`, as before.
4. **The acknowledgment of colibri's SETTINGS times the round trip.** colibri's preface carries a
   SETTINGS frame, which the peer MUST acknowledge (RFC 9113 §6.5.3), and `settings.Pending`
   keeps the instant colibri wrote it. The first acknowledgment sets the round trip from the
   instants that the caller passes. colibri keeps that one sample and sends no frame of its own
   for it. A peer that never acknowledges leaves the round trip unknown, and no window grows.
5. **A program sets no window.** The windows are named constants. A later decision can add a field
   to `server.Config` and `client.Config` once a program needs one.

The model `spec/tla/h2_flow_control` lets a receiver grow its window whenever it owes a
WINDOW_UPDATE, since time is out of the model. Its configuration `grow` must hold. In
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
