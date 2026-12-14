# Decision 189: an advertised stream count keeps its slots in the stream table, and a count of zero admits no stream

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-14, after the nightly run of design §8 step 114 failed on
2026-12-13 (design §8 steps 118 and 120).

`quic` holds the streams of a connection, of all four types, in one table of
`streams_per_connection_max` slots, 128. An endpoint advertises a count of the streams its peer
may open, one for each kind (RFC 9000 §4.6). A peer's frame creates its stream and every
lower-numbered one (§3.2), so an advertised count is a promise to hold that many streams. The
table said so in its comments, and said that a peer's stream cannot find the table full. Three
cases broke that.

1. **The endpoint's own streams took the promised slots.** `open_stream` took each free slot.
   With the table full of the endpoint's own streams, the peer's next stream under the
   advertised count closed the connection with INTERNAL_ERROR.
2. **Each count was held to the table alone.** A caller that advertised 128 streams of each
   kind promised 256 slots. A peer that opened 128 of one kind and 1 of the other, under both
   counts, closed the connection with INTERNAL_ERROR.
3. **A count of zero took one stream.** The table raised a count of 0 to 1, because the count's
   window refuses 0. RFC 9000 §4.6 requires STREAM_LIMIT_ERROR for a stream past the advertised
   limit. After that stream closed, the count owed a MAX_STREAMS frame of 2.

colibri's own endpoints did not reach cases 1 and 2. `src/h3/constants.zig` holds h3's request
streams, the peer's unidirectional streams and h3's own three, 111 streams, to the 128 slots at
compile time. A client that cancelled 128 requests held 106 streams. The driver of the h3
hostile check reached case 1, as a program that calls `quic` itself can (step 118). colibri's h3
client reached case 3. It advertises no bidirectional stream, and a server that opened one read
H3_STREAM_CREATION_ERROR from h3 (RFC 9114 §6.1) in place of STREAM_LIMIT_ERROR. The connection
closed in both cases.

The owner ruled that `quic` keeps the slots, and that a count of zero admits no stream. The
three points below are how step 120 does it. The owner has not ruled on them, and reviews them
on the step's branch.

1. **The table keeps a slot for each stream the peer may still open.** `open_stream` returns
   `error.Full` when the free slots are those slots alone. A count gives a closed stream back
   in a MAX_STREAMS frame ([decision 130](0130-a-quic-connections-client-may-hold.md)), and the
   table owes that slot from the close, before the frame goes. `error.Full` is no limit of the
   peer's, so no STREAMS_BLOCKED frame reports it (§19.14). h3 writes a request's field
   section before it opens the stream. So `h3.Connection.write_request` asks the table first,
   and returns `error.StreamsExhausted` with nothing written.
2. **The two advertised counts stay inside the table together.** The table takes the
   bidirectional count first, and the unidirectional count takes the slots left.
   `quic.Connection.init` writes the two counts that the table holds into
   `local_parameters`, which the caller encodes for the peer (RFC 9000 §18.2). So the peer
   reads the counts that the table holds.
3. **A count of zero admits no stream.** The peer's first stream of that kind is past the
   limit, so QUIC closes the connection with STREAM_LIMIT_ERROR (§4.6), and the count never
   owes a MAX_STREAMS frame. h3's check of RFC 9114 §6.1 stays for a caller that grants a
   server one bidirectional stream or more.

## What it costs

- A program that calls `quic` itself, and opened its own streams into the promised slots, now
  gets `error.Full` from `open_stream`. The error existed, so no public name changes.
- A caller that asks for more than 128 streams across both kinds advertises fewer. Its
  `local_parameters` name the bidirectional count, 128 at most, and the slots it left. Before,
  the peer read both counts as the caller wrote them, and a peer inside both closed the
  connection with INTERNAL_ERROR.
- A program that runs `h3.Connection` over a `quic.Connection` of its own parameters leaves
  three slots for h3's own streams (RFC 9114 §6.2). With more than 125 streams advertised,
  `start` cannot open them and fails the connection. Before, `start` took slots that the two
  counts promised. `server` and `client` advertise 108 streams at most.
- Such a program's client sends fewer requests at once than its table has slots: the slots,
  less the streams it lets the server open, less h3's own three. A client that lets the server
  open 100 bidirectional streams and 8 unidirectional ones sends 17. colibri's `client` lets
  the server open no bidirectional stream, so its count of requests stays.
- A server that opens a bidirectional stream to colibri's h3 client reads STREAM_LIMIT_ERROR,
  0x04, where it read H3_STREAM_CREATION_ERROR, 0x0103.
- No struct grows. `open_stream` reads the two counts once more for each call.

## Alternatives that lost

- **Correct the comments and state the caller's promise.** No behaviour changes, and each
  caller keeps the slots itself, as the driver of step 118 did. A program's calls then still
  close a connection with a code that names an internal error.
- **Refuse the counts when the connection starts.** `init` of the table returns no error, and
  a halt there is a halt that a program's configuration reaches
  ([decision 187](0187-a-hostile-check-drives-each-connection.md)).
- **Split the table evenly between the two kinds.** An h3 server advertises 100 bidirectional
  streams and 8 unidirectional ones, so an even split refuses streams that the table holds.
- **Leave a count of zero at one stream.** h3 then answers a server's bidirectional stream with
  RFC 9114 §6.1's own code. QUIC then admits a stream past the limit it advertised, which RFC
  9000 §4.6 forbids, and a program that advertised no stream receives one.
